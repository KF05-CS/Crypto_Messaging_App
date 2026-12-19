"""The sending side of an instance: verify, handshake, encrypt, deliver.

This is deliberately separate from the UI (so it can be tested with no display)
and from instance_server. The sender verifies the receiver before sending.

Order matters and is the same order the project description asks for:
  1. ask the CA for the other instance's certificate
  2. verify it against our own copy of the CA certificate
  3. only then use its public key to hand over a fresh AES session key
  4. only then encrypt the message
"""

import json
import os
import time
import urllib.error
import urllib.request

import AES
import rsa

ROTATE_EVERY = 10


def post_json(url, payload, timeout=10):
    """POST a JSON body and return (status, decoded answer).

    HTTP error codes are returned, not raised, because the caller has to tell
    404 (unknown session, retry once) apart from 400 (bad request, give up).
    """
    raw = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=raw, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        try:
            return err.code, json.loads(err.read().decode("utf-8"))
        except Exception:
            return err.code, {"ok": False, "error": "HTTP " + str(err.code)}
    except urllib.error.URLError as err:
        raise RuntimeError("cannot reach " + url + " (" + str(err.reason) + ")")


class Messenger:
    """One identity's outbound behaviour."""

    def __init__(self, identity, peers, server, fetch_peer_key):
        self.identity = identity
        self.peers = dict(peers)
        self.server = server
        # Injected so this module never imports the PKI helpers itself.
        self._fetch_peer_key = fetch_peer_key
        # peer -> (session_id, 16-byte key) for the session WE established
        self.active = {}
        # (peer, session_id) -> total messages (sent + received) in that session
        self.session_counts = {}
        # (peer, session_id) -> outbound sequence number (1, 2, 3, ...) for replay protection
        self.send_seq = {}
        # peer -> RSA public key already verified against the CA (fetched once) only 1 ca per-session
        self.peer_keys = {}

    # ---------- sessions ----------

    def sync_sessions(self):
        """Adopt keys other instances handed to us.

        Without this, replying would need a handshake in the reverse direction.
        With it, one key transport covers both directions of the conversation.
        """
        while True:
            try:
                peer, session_id, key = self.server.session_events.get_nowait()
            except Exception:
                return
            self.active[peer] = (session_id, key)
            self.session_counts.setdefault((peer, session_id), 0)
            self.send_seq.setdefault((peer, session_id), 0)

    def _handshake(self, peer, public_key):
        key = AES.generate_key()
        session_id = os.urandom(8).hex()
        wrapped = rsa.encrypt_bytes(key, public_key).hex()

        url = self.peers[peer].rstrip("/") + "/session"
        code, answer = post_json(url, {
            "from": self.identity,
            "session_id": session_id,
            "wrapped_key": wrapped,
        })
        if code != 200:
            raise RuntimeError(answer.get("error", "the other instance refused the session key"))

        self.active[peer] = (session_id, key)
        self.session_counts[(peer, session_id)] = 0
        self.send_seq[(peer, session_id)] = 0
        # Keep our own copy so an incoming reply can be decrypted.
        self.server.remember_session(peer, session_id, key)
        return session_id, key

    # ---------- certificate cache ----------  only 1 ca/session

    def _get_public_key(self, peer, note):
        """Fetch + verify the peer's certificate only the first time."""
        key = self.peer_keys.get(peer)
        if key is not None:
            note("1", "peer certificate already verified", "cached")
            note("2", "verify signature / dates / CN", "cached")
            return key
        note("1", "GET /cert/" + peer, "...")
        key = self._fetch_peer_key(self.identity, peer)
        note("1", "GET /cert/" + peer, "200")
        note("2", "verify signature / dates / CN / not revoked", "OK")
        self.peer_keys[peer] = key
        return key

    # ---------- sending ----------

    def send(self, peer, text, step=None):
        """Send one message. Returns the ciphertext hex that went on the wire.

        `step` is an optional callback (number, detail, status) so the UI can
        show the protocol trace while this runs.
        """
        def note(number, detail="", status=""):
            if step is not None:
                step(number, detail, status)

        if peer not in self.peers:
            raise RuntimeError("no address is configured for " + str(peer))
        if not text:
            raise RuntimeError("the message is empty")

        # 3: key transport, once per session. The public key is fetched once,
        # but revocation is checked on every send so a newly revoked peer
        # cannot keep receiving messages on an old cached certificate.
        session = self.active.get(peer)
        count = 0 if session is None else self.session_counts.get((peer, session[0]), 0)
        if session is None or count >= ROTATE_EVERY:
            public_key = self._get_public_key(peer, note) #only 1 ca/session 
            detail = "POST /session  (rotate AES key)" if session is not None else "POST /session  (RSA-wrapped K0)"
            note("3", detail, "...")
            session_id, key = self._handshake(peer, public_key)
            note("3", detail, "200")
        else:
            session_id, key = session
            note("1", "GET /cert/" + peer + " + /revoked", "...")
            self._fetch_peer_key(self.identity, peer)
            note("1", "GET /cert/" + peer + " + /revoked", "200")
            note("2", "verify signature / dates / CN / not revoked", "OK")
            note("3", "reuse session %s (%d/%d)" % (session_id[:8], count + 1, ROTATE_EVERY), "cached")

        # 4: everything meaningful goes inside the ciphertext, including the
        # recipient, timestamp, and sequence counter, so the wire shows no content
        # and replays are detected.
        def build_and_encrypt(sid, k):
            seq = self.send_seq.get((peer, sid), 0) + 1
            body = {
                "to": peer,
                "text": text,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "ts_epoch": time.time(),
                "seq": seq,
                "msg_id": os.urandom(8).hex(),
            }
            plain = json.dumps(body)
            aad = f"{self.identity}|{peer}|{sid}".encode("utf-8")
            return seq, plain, AES.encrypt_message(plain, k, aad=aad)

        seq, plain, payload = build_and_encrypt(session_id, key)
        note("4", "AES-128-CBC encrypt  %d B -> %d B" % (len(plain.encode("utf-8")), len(payload) // 2), "OK")

        # 5: deliver.
        code, answer = self._deliver(peer, session_id, payload)
        if code == 404:
            # The other side restarted and lost its session table. Hand over a
            # fresh key once rather than making the user retype the message.
            note("3", "receiver has no session, re-handshake", "retry")
            self.peer_keys.pop(peer, None)          # force a fresh, verified cert   only 1 ca/session
            public_key = self._get_public_key(peer, note)
            session_id, key = self._handshake(peer, public_key)
            seq, plain, payload = build_and_encrypt(session_id, key)
            code, answer = self._deliver(peer, session_id, payload)

        if code != 200:
            raise RuntimeError(answer.get("error", "the receiver rejected the message"))
        self.send_seq[(peer, session_id)] = seq
        self.session_counts[(peer, session_id)] = self.session_counts.get((peer, session_id), 0) + 1
        note("5", "POST /message", "200")
        return payload

    def _deliver(self, peer, session_id, payload):
        url = self.peers[peer].rstrip("/") + "/message"
        return post_json(url, {
            "from": self.identity,
            "session_id": session_id,
            "payload": payload,
        })

    # ---------- receiving ----------

    def take_incoming(self):
        """Drain messages the HTTP server already decrypted."""
        messages = []
        while True:
            try:
                msg = self.server.inbox.get_nowait()
            except Exception:
                return messages
            sender = msg.get("from")
            session_id = msg.get("session_id")
            if sender and session_id:
                key = (sender, session_id)
                self.session_counts[key] = self.session_counts.get(key, 0) + 1
            messages.append(msg)