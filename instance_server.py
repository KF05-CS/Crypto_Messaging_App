"""The HTTP side of one messaging instance.

This module owns the network endpoints and nothing else:

    POST /session   another instance hands us an AES-128 session key, wrapped
                    with our RSA public key. We unwrap it with our private key.
    POST /message   an encrypted message belonging to an established session.
    GET  /health    small reachability check used by the UI and by tests.

It never touches the UI. The sender still verifies the receiver before sending.
The receiver also checks the sender certificate here, so a revoked instance
cannot keep sending messages.
"""

import json
import os
import queue
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import AES
import rsa

MAX_BODY = 200_000  # a text message, not a file upload
MAX_TIMESTAMP_SKEW = 60  # seconds allowed between sender and receiver clocks


def private_tuple(private_key):
    """Return (n, d) from a cryptography RSA private key, for our own rsa.py."""
    numbers = private_key.private_numbers()
    return (numbers.public_numbers.n, numbers.d)


def is_hex(text):
    """True for a non-empty hex string with an even number of digits."""
    if not isinstance(text, str) or not text or len(text) % 2:
        return False
    try:
        bytes.fromhex(text)
    except ValueError:
        return False
    return True


def send_json(handler, code, data):
    # Every answer is JSON, on success and on failure.
    raw = json.dumps(data).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


def read_json(handler):
    """Return (data, error). The error is a short string for the 400 answer."""
    try:
        length = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        return None, "bad Content-Length"
    if length <= 0 or length > MAX_BODY:
        return None, "missing or oversized body"

    raw = handler.rfile.read(length)
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return None, "body is not valid json"
    if not isinstance(data, dict):
        return None, "body must be a json object"
    return data, None


class InstanceServer:
    """Holds the session keys and the inbox for one identity."""

    def __init__(self, identity, bind_host, bind_port, private_key, verify_sender=None):
        self.identity = identity
        self.bind_host = bind_host
        self.bind_port = bind_port

        self._private_key = private_key
        # Same check the sender uses: fetch the certificate, verify it, reject if revoked.
        self._verify_sender = verify_sender
        self._sessions = {}  # (other_identity, session_id) -> 16-byte AES key
        self._last_seq = {}  # (other_identity, session_id) -> last accepted seq
        self._lock = threading.Lock()

        # The HTTP thread puts decrypted messages here; the UI drains it.
        self.inbox = queue.Queue()
        # The HTTP thread announces newly unwrapped session keys here, so the
        # UI can reply without running a handshake of its own.
        self.session_events = queue.Queue()

        self._httpd = None
        self._thread = None

    # ---------- session table ----------

    def remember_session(self, other, session_id, key):
        with self._lock:
            self._sessions[(other, session_id)] = key

    def session_key(self, other, session_id):
        with self._lock:
            return self._sessions.get((other, session_id))

    def sender_error(self, sender):
        # None means the sender certificate is fine. Otherwise a short error string.
        if self._verify_sender is None:
            return None
        try:
            self._verify_sender(self.identity, sender)
        except Exception as err:
            return str(err)
        return None

    def check_and_advance_seq(self, other, session_id, seq):
        """Return True and record seq if strictly greater than the last seen seq."""
        with self._lock:
            key = (other, session_id)
            last = self._last_seq.get(key, 0)
            if seq <= last:
                return False
            self._last_seq[key] = seq
            return True

    # ---------- lifecycle ----------

    def start(self):
        handler = _make_handler(self)
        self._httpd = ThreadingHTTPServer((self.bind_host, self.bind_port), handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self):
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None

    @property
    def port(self):
        # Real port, useful when the config asks for port 0 in a test.
        if self._httpd is None:
            return self.bind_port
        return self._httpd.server_address[1]


def _make_handler(instance):
    """Build a handler class that is closed over one InstanceServer."""

    class Handler(BaseHTTPRequestHandler):
        server_version = "CryptoMessenger/1.0"

        def log_message(self, fmt, *args):
            print("[%s]" % instance.identity, fmt % args)

        # ---------- GET ----------

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/health":
                send_json(self, 200, {"ok": True, "identity": instance.identity})
                return
            send_json(self, 404, {"ok": False, "error": "unknown path"})

        # ---------- POST ----------

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            try:
                if path == "/session":
                    self.on_session()
                elif path == "/message":
                    self.on_message()
                else:
                    send_json(self, 404, {"ok": False, "error": "unknown path"})
            except Exception as err:
                # Never drop the connection without an answer.
                print("[%s] request failed:" % instance.identity, err)
                send_json(self, 500, {"ok": False, "error": "internal error"})

        # ---------- POST /session ----------

        def on_session(self):
            data, err = read_json(self)
            if err:
                send_json(self, 400, {"ok": False, "error": err})
                return

            sender = data.get("from")
            session_id = data.get("session_id")
            wrapped = data.get("wrapped_key")

            if not (isinstance(sender, str) and sender):
                send_json(self, 400, {"ok": False, "error": "need a 'from' identity"})
                return
            if not is_hex(session_id):
                send_json(self, 400, {"ok": False, "error": "bad session_id"})
                return
            if not is_hex(wrapped):
                send_json(self, 400, {"ok": False, "error": "bad wrapped_key"})
                return

            try:
                key = rsa.decrypt_bytes(bytes.fromhex(wrapped), private_tuple(instance._private_key))
            except Exception:
                send_json(self, 400, {"ok": False, "error": "could not unwrap the session key"})
                return

            if len(key) != 16:
                send_json(self, 400, {"ok": False, "error": "session key is not 128 bits"})
                return

            if instance.session_key(sender, session_id) is not None:
                send_json(self, 409, {"ok": False, "error": "replayed session_id"})
                return

            sender_problem = instance.sender_error(sender)
            if sender_problem:
                send_json(self, 403, {"ok": False, "error": sender_problem})
                return

            instance.remember_session(sender, session_id, key)
            instance.session_events.put((sender, session_id, key))
            send_json(self, 200, {"ok": True, "identity": instance.identity})

        # ---------- POST /message ----------

        def on_message(self):
            data, err = read_json(self)
            if err:
                send_json(self, 400, {"ok": False, "error": err})
                return

            sender = data.get("from")
            session_id = data.get("session_id")
            payload = data.get("payload")

            if not (isinstance(sender, str) and sender):
                send_json(self, 400, {"ok": False, "error": "need a 'from' identity"})
                return
            if not is_hex(session_id):
                send_json(self, 400, {"ok": False, "error": "bad session_id"})
                return
            if not is_hex(payload):
                send_json(self, 400, {"ok": False, "error": "bad payload"})
                return

            key = instance.session_key(sender, session_id)
            if key is None:
                # No key for this session: the sender has to hand one over first.
                send_json(self, 404, {"ok": False, "error": "no session with this id, send /session first"})
                return

            try:
                aad = f"{sender}|{instance.identity}|{session_id}".encode("utf-8")
                plaintext = AES.decrypt_message(payload, key, aad=aad)
                body = json.loads(plaintext)
            except Exception:
                # Wrong key, tampered ciphertext, bad AAD, or bad padding.
                send_json(self, 422, {"ok": False, "error": "could not decrypt this message"})
                return

            if not isinstance(body, dict) or body.get("to") != instance.identity:
                send_json(self, 400, {"ok": False, "error": "message is not addressed to this instance"})
                return

            text = body.get("text")
            if not isinstance(text, str):
                send_json(self, 400, {"ok": False, "error": "message has no text"})
                return

            ts_epoch = body.get("ts_epoch")
            if isinstance(ts_epoch, bool) or not isinstance(ts_epoch, (int, float)):
                send_json(self, 400, {"ok": False, "error": "missing or invalid timestamp"})
                return
            if abs(time.time() - ts_epoch) > MAX_TIMESTAMP_SKEW:
                send_json(self, 409, {"ok": False, "error": "stale timestamp (possible replay)"})
                return

            seq = body.get("seq")
            if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
                send_json(self, 400, {"ok": False, "error": "missing or invalid sequence number"})
                return
            sender_problem = instance.sender_error(sender)
            if sender_problem:
                send_json(self, 403, {"ok": False, "error": sender_problem})
                return

            if not instance.check_and_advance_seq(sender, session_id, seq):
                send_json(self, 409, {"ok": False, "error": "replayed or out-of-order message"})
                return

            instance.inbox.put({
                "from": sender,
                "text": text,
                "ts": body.get("ts") or "",
                "session_id": session_id,
            })
            send_json(self, 200, {"ok": True, "identity": instance.identity})

    return Handler
