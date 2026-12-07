"""The sending side of an instance: verify, handshake, encrypt, deliver.

This is deliberately separate from the UI (so it can be tested with no display)
and from instance_server (so the receiving side never calls the CA).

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
        # Keep our own copy so an incoming reply can be decrypted.
        self.server.remember_session(peer, session_id, key)
        return session_id, key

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

        # 1 + 2: certificate retrieval and verification, before any key use.
        note("1", "GET /cert/" + peer, "...")
        public_key = self._fetch_peer_key(self.identity, peer)
        note("1", "GET /cert/" + peer, "200")
        note("2", "verify signature / dates / CN", "OK")

        # 3: the key transport, once per session.
        session = self.active.get(peer)
        if session is None:
            note("3", "POST /session  (RSA-wrapped K0)", "...")
            session_id, key = self._handshake(peer, public_key)
            note("3", "POST /session  (RSA-wrapped K0)", "200")
        else:
            session_id, key = session
            note("3", "reuse session " + session_id[:8], "cached")

        # 4: everything meaningful goes inside the ciphertext, including the
        # recipient and the timestamp, so the wire shows no content at all.
        body = {
            "to": peer,
            "text": text,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "msg_id": os.urandom(8).hex(),
        }
        plain = json.dumps(body)
        payload = AES.encrypt_message(plain, key)
        note("4", "AES-128-CBC encrypt  %d B -> %d B" % (len(plain.encode("utf-8")), len(payload) // 2), "OK")

        # 5: deliver.
        code, answer = self._deliver(peer, session_id, payload)
        if code == 404:
            # The other side restarted and lost its session table. Hand over a
            # fresh key once rather than making the user retype the message.
            note("3", "receiver has no session, re-handshake", "retry")
            session_id, key = self._handshake(peer, public_key)
            payload = AES.encrypt_message(plain, key)
            code, answer = self._deliver(peer, session_id, payload)

        if code != 200:
            raise RuntimeError(answer.get("error", "the receiver rejected the message"))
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
                messages.append(self.server.inbox.get_nowait())
            except Exception:
                return messages
