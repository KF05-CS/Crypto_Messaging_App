
import json
import os
import time
import urllib.error
import urllib.request

import AES
import rsa

ROTATE_EVERY = 10


def post_json(url, payload, timeout=10):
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
    def __init__(self, identity, peers, server, fetch_peer_key):
        self.identity = identity
        self.peers = dict(peers)
        self.server = server
        self._fetch_peer_key = fetch_peer_key
        self.active = {}
        self.session_counts = {}
        self.send_seq = {}
        self.peer_keys = {}

    def sync_sessions(self):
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
        self.server.remember_session(peer, session_id, key)
        return session_id, key

    def _get_public_key(self, peer, note):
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

    def send(self, peer, text, step=None):
        def note(number, detail="", status=""):
            if step is not None:
                step(number, detail, status)

        if peer not in self.peers:
            raise RuntimeError("no address is configured for " + str(peer))
        if not text:
            raise RuntimeError("the message is empty")

        session = self.active.get(peer)
        count = 0 if session is None else self.session_counts.get((peer, session[0]), 0)
        if session is None or count >= ROTATE_EVERY:
            public_key = self._get_public_key(peer, note)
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

        code, answer = self._deliver(peer, session_id, payload)
        if code == 404:
            note("3", "receiver has no session, re-handshake", "retry")
            self.peer_keys.pop(peer, None)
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

    def take_incoming(self):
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