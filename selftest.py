"""End-to-end check of the whole system, with no GUI.

    python selftest.py

Starts the CA, enrolls both instances, starts both instances, then checks:

  * A sends to B, B sees the plaintext
  * B replies on the same session, A sees the plaintext
  * someone tampering with the ciphertext is rejected
  * an unknown identity has no certificate at the CA
  * a message claiming a session it does not have is rejected

Every certificate and key it creates is a real one, written to PKI/.
"""

import os
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "PKI", "shared"))
sys.path.insert(0, os.path.join(HERE, "PKI", "instances"))

import cert_utils  # noqa: E402
import client_cert_manager  # noqa: E402
import instance_server  # noqa: E402
from messenger import Messenger, post_json  # noqa: E402

CA_PORT = 8080
PORTS = {"instance_a": 15001, "instance_b": 15002}
TOKENS = {"instance_a": "token-instance-a", "instance_b": "token-instance-b"}

failures = []


def check(name, condition, detail=""):
    if condition:
        print("  OK   " + name)
    else:
        print("  FAIL " + name + ("  (" + detail + ")" if detail else ""))
        failures.append(name)


def wait_for_port(host, port, timeout=30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


class Relay:
    """A TCP middlebox that records what the client sends.

    This is the same evidence Wireshark gives you: the bytes that actually went
    over the network, including the HTTP headers and the JSON body.
    """

    def __init__(self, listen_port, target_port):
        self.target_port = target_port
        self.captured = bytearray()
        self._stop = False
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", listen_port))
        self._sock.listen(5)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._stop:
            try:
                client, _ = self._sock.accept()
            except OSError:
                return
            upstream = socket.create_connection(("127.0.0.1", self.target_port))
            threading.Thread(target=self._pump, args=(client, upstream, True), daemon=True).start()
            threading.Thread(target=self._pump, args=(upstream, client, False), daemon=True).start()

    def _pump(self, source, sink, record):
        try:
            while True:
                data = source.recv(65536)
                if not data:
                    break
                if record:
                    self.captured.extend(data)
                sink.sendall(data)
        except OSError:
            pass
        finally:
            try:
                sink.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def close(self):
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass


def main():
    print("1. starting the CA")
    environment = dict(os.environ)
    environment["CA_BIND_HOST"] = "127.0.0.1"
    environment["CA_PORT"] = str(CA_PORT)
    ca = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "PKI", "ca", "ca_server.py")],
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
    )
    if not wait_for_port("127.0.0.1", CA_PORT):
        print("  FAIL the CA never opened port", CA_PORT)
        ca.terminate()
        return 1
    print("  OK   CA listening on", CA_PORT)

    servers = {}
    messengers = {}
    try:
        print("2. enrolling both instances (real keys, real certificates)")
        client_cert_manager.configure(
            "http://127.0.0.1:%d" % CA_PORT,
            os.path.join(HERE, "PKI", "ca", "certs", "ca_cert.pem"),
        )
        for identity, token in TOKENS.items():
            client_cert_manager.setup(identity, token)
            certificate = cert_utils.load_cert(client_cert_manager.cert_path(identity))
            check(identity + " enrolled as " + str(cert_utils.read_identity(certificate.subject)),
                  cert_utils.read_identity(certificate.subject) == identity)

        print("3. starting both instances")
        for identity, port in PORTS.items():
            private_key = cert_utils.load_private_key(client_cert_manager.key_path(identity))
            server = instance_server.InstanceServer(identity, "127.0.0.1", port, private_key)
            server.start()
            servers[identity] = server
            check(identity + " listening on " + str(port), wait_for_port("127.0.0.1", port, 5))

        for identity, port in PORTS.items():
            other = "instance_b" if identity == "instance_a" else "instance_a"
            messengers[identity] = Messenger(
                identity,
                {other: "http://127.0.0.1:%d" % PORTS[other]},
                servers[identity],
                client_cert_manager.fetch_peer_key,
            )

        print("4. A sends to B")
        payload = messengers["instance_a"].send("instance_b", "hello from A")
        time.sleep(0.3)
        incoming = messengers["instance_b"].take_incoming()
        check("B received exactly one message", len(incoming) == 1, str(len(incoming)))
        check("B decrypted it to the original text",
              bool(incoming) and incoming[0]["text"] == "hello from A",
              str(incoming))
        check("the plaintext is not inside the ciphertext",
              "hello from A" not in payload)
        check("the ciphertext is valid hex of the right shape",
              len(payload) % 32 == 0 and int(payload[32:34], 16) > 0)
        print("     ciphertext on the wire:", payload[:64] + "...")

        print("5. B replies on the same session")
        messengers["instance_b"].sync_sessions()
        messengers["instance_b"].send("instance_a", "hi back from B")
        time.sleep(0.3)
        reply = messengers["instance_a"].take_incoming()
        check("A received the reply", len(reply) == 1, str(len(reply)))
        check("A decrypted it to the original text",
              bool(reply) and reply[0]["text"] == "hi back from B", str(reply))

        print("6. tampering and replay are rejected")
        session_id, _key = messengers["instance_a"].active["instance_b"]
        flipped = payload[:-2] + ("00" if payload[-2:] != "00" else "11")
        status, body = post_json(
            "http://127.0.0.1:%d/message" % PORTS["instance_b"],
            {"from": "instance_a", "session_id": session_id, "payload": flipped},
        )
        check("a modified ciphertext is refused", status == 422, "got HTTP " + str(status))

        status, _body = post_json(
            "http://127.0.0.1:%d/message" % PORTS["instance_b"],
            {"from": "instance_a", "session_id": session_id, "payload": payload},
        )
        check("a replayed message is refused", status == 409, "got HTTP " + str(status))

        print("7. unknown things are refused")
        status, _body = post_json(
            "http://127.0.0.1:%d/session" % PORTS["instance_b"],
            {"from": "instance_c", "session_id": "00" * 8, "wrapped_key": "00" * 128},
        )
        check("a wrapped key that is not ours is refused", status == 400, "got HTTP " + str(status))

        try:
            client_cert_manager.fetch_peer_key("instance_a", "instance_c")
            check("an unknown identity has no certificate", False)
        except RuntimeError:
            check("an unknown identity has no certificate", True)

        status, _body = post_json(
            "http://127.0.0.1:%d/message" % PORTS["instance_b"],
            {"from": "instance_a", "session_id": "aa" * 8, "payload": payload},
        )
        check("a message without a session is refused", status == 404, "got HTTP " + str(status))

        print("8. looking at the bytes on the wire")
        relay = Relay(16002, PORTS["instance_b"])
        time.sleep(0.2)
        try:
            eavesdropper = Messenger(
                "instance_a",
                {"instance_b": "http://127.0.0.1:16002"},
                servers["instance_a"],
                client_cert_manager.fetch_peer_key,
            )
            marker = "WIRECAP-MARKER-1234"
            secret_payload = eavesdropper.send("instance_b", marker)
            time.sleep(0.6)
            captured = bytes(relay.captured)
        finally:
            relay.close()

        check("the capture is not empty", len(captured) > 0, str(len(captured)) + " bytes")
        check("the plaintext never appears in the capture", marker.encode() not in captured)
        check("the ciphertext does appear in the capture",
              secret_payload.encode() in captured)
        print("     captured %d bytes; the request body carried only hex" % len(captured))

    finally:
        print("9. shutting down")
        for server in servers.values():
            server.stop()
        ca.terminate()
        ca.wait(timeout=10)

    print()
    if failures:
        print("FAILED:", len(failures), "check(s):", ", ".join(failures))
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
