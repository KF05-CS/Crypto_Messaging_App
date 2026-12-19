
# First run: create a Root CA, then an Intermediate CA signed by the Root.
# Instance certificates are signed by the Intermediate, not by the Root.
# Then it waits for HTTP requests:
#   POST /enroll          first certificate for an identity
#   POST /renew           renewal when the old certificate expired
#   GET  /cert/<identity> retrieval of the certificate stored for that identity
#   POST /revoke          revoke an issued certificate
#   GET  /revoked         list of revoked certificate serial numbers
#   GET  /intermediate    the intermediate CA certificate
#
# We never send the CA private key, and we refuse a request that contains one.

import hashlib
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

# this file is in PKI/ca, rsa.py is in the project root, helpers are in PKI/shared
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SHARED = os.path.join(os.path.dirname(HERE), "shared")
sys.path.insert(0, ROOT)
sys.path.insert(0, SHARED)

import rsa 
import cert_utils

# The CA listens on all interfaces by default, because the instances run in
# other VMs and have to reach it over the virtual switch. Set CA_BIND_HOST to
# 127.0.0.1 when both instances run on this same computer and you want the CA
# closed to the network.
HOST = os.environ.get("CA_BIND_HOST", "0.0.0.0")
PORT = int(os.environ.get("CA_PORT", "8080"))
CERT_DAYS = 30  # how long an instance certificate stays valid

# folders next to this script
KEY_FILE = os.path.join(HERE, "private", "ca_key.pem")  # root secret, stays here
CERT_FILE = os.path.join(HERE, "certs", "ca_cert.pem")  # root cert, copy this to each instance
INT_KEY_FILE = os.path.join(HERE, "private", "intermediate_key.pem")  # intermediate secret
INT_CERT_FILE = os.path.join(HERE, "certs", "intermediate_cert.pem")  # public intermediate cert
ISSUED_DIR = os.path.join(HERE, "issued")
ALLOW_FILE = os.path.join(HERE, "allowed_identities.json")
REVOKED_FILE = os.path.join(HERE, "revoked.json")
LOG_FILE = os.path.join(HERE, "issuance_log.json")
# used when we do not set CA_KEY_PASSPHRASE
DEFAULT_PASSPHRASE = "demo-ca-pass"

# filled in main() before the server starts
CA_KEY = None
CA_CERT = None
INT_KEY = None
INT_CERT = None
ALLOW = None


def issued_file(identity):
    # one PEM file per instance, for example issued/instance_a.pem
    return os.path.join(ISSUED_DIR, identity + ".pem")


def load_revoked():
    # Serial numbers of certificates the CA has revoked. Missing file = none revoked.
    if not os.path.exists(REVOKED_FILE):
        return []
    with open(REVOKED_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        return []
    return data


def save_revoked(entries):
    with open(REVOKED_FILE, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2)
        f.write("\n")


def ca_passphrase():
    return os.environ.get("CA_KEY_PASSPHRASE", DEFAULT_PASSPHRASE)


def key_is_encrypted(path):
    with open(path, "rb") as f:
        head = f.read(40)
    return b"ENCRYPTED" in head


def load_ca_key(path):
    # old files were plain PEM. encrypt them the first time we load them.
    password = ca_passphrase()
    try:
        if key_is_encrypted(path):
            return cert_utils.load_private_key(path, password)
        key = cert_utils.load_private_key(path)
    except Exception:
        print("could not open", path)
        print("set CA_KEY_PASSPHRASE to the password used when it was saved")
        sys.exit(1)
    if not key_is_encrypted(path):
        cert_utils.save_private_key(key, path, password)
        print("encrypted", path)
    return key


def save_ca_key(key, path):
    cert_utils.save_private_key(key, path, ca_passphrase())


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def token_matches(given, stored):
    # compare the hash, not the token text. compare_digest avoids a timing leak.
    if not isinstance(given, str) or not isinstance(stored, str):
        return False
    digest = hash_token(given)
    if len(digest) != len(stored):
        return False
    return hmac.compare_digest(digest, stored)


def load_allow_list():
    # Which identities are authorized to request a certificate.
    # The file stores SHA-256(token), not the token itself.
    if not os.path.exists(ALLOW_FILE):
        print("missing", ALLOW_FILE)
        sys.exit(1)
    with open(ALLOW_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)

    changed = False
    for identity, value in list(data.items()):
        if isinstance(value, str) and len(value) == 64 and all(ch in "0123456789abcdef" for ch in value):
            continue
        data[identity] = hash_token(str(value))
        changed = True
    if changed:
        with open(ALLOW_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        print("stored identity tokens as SHA-256 hashes")
    return data


def load_log():
    if not os.path.exists(LOG_FILE):
        return []
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        return []
    return data


def append_log(action, identity, serial):
    entries = load_log()
    entries.append({
        "action": action,
        "identity": identity,
        "serial": str(serial),
        "time": cert_utils.utc_now_text(),
    })
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2)
        f.write("\n")


def create_or_load_root():
    # If we already created the root, just load it.
    if os.path.exists(KEY_FILE) and os.path.exists(CERT_FILE):
        print("loading existing root CA key and certificate")
        key = load_ca_key(KEY_FILE)
        cert = cert_utils.load_cert(CERT_FILE)
        return key, cert

    # Otherwise ask rsa.py for a new key pair. This can take a few seconds.
    print("no root CA key yet, calling rsa.generate_keypair()")
    public_tuple, private_tuple = rsa.generate_keypair()
    key = cert_utils.rsa_tuple_to_key(public_tuple, private_tuple)

    # Self-signed root certificate. Instances must already have a copy of this file.
    cert = cert_utils.create_root_certificate(key)

    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    os.makedirs(os.path.dirname(CERT_FILE), exist_ok=True)
    save_ca_key(key, KEY_FILE)  # encrypted, never sent over HTTP
    cert_utils.save_cert(cert, CERT_FILE)
    print("saved root CA certificate at", CERT_FILE)
    return key, cert


def create_or_load_intermediate(root_key, root_cert):
    # The root signs the intermediate once. After that, the intermediate signs instances.
    if os.path.exists(INT_KEY_FILE) and os.path.exists(INT_CERT_FILE):
        print("loading existing intermediate CA key and certificate")
        key = load_ca_key(INT_KEY_FILE)
        cert = cert_utils.load_cert(INT_CERT_FILE)
        return key, cert

    print("no intermediate CA yet, calling rsa.generate_keypair()")
    public_tuple, private_tuple = rsa.generate_keypair()
    key = cert_utils.rsa_tuple_to_key(public_tuple, private_tuple)
    cert = cert_utils.create_intermediate_certificate(key, root_key, root_cert)

    os.makedirs(os.path.dirname(INT_KEY_FILE), exist_ok=True)
    os.makedirs(os.path.dirname(INT_CERT_FILE), exist_ok=True)
    save_ca_key(key, INT_KEY_FILE)
    cert_utils.save_cert(cert, INT_CERT_FILE)
    print("saved intermediate CA certificate at", INT_CERT_FILE)
    return key, cert


def send_json(handler, code, data):
    # Every answer is JSON. On success it includes the certificate text, never a private key.
    raw = json.dumps(data).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


def cert_answer(cert):
    # Small JSON the instance can print and also store.
    return {
        "ok": True,
        "identity": cert_utils.read_identity(cert.subject),
        "issuer": cert_utils.read_identity(cert.issuer),
        "serial": str(cert.serial_number),
        "not_valid_before": cert.not_valid_before_utc.isoformat(),
        "not_valid_after": cert.not_valid_after_utc.isoformat(),
        "certificate_pem": cert_utils.cert_to_text(cert),
    }


class Handler(BaseHTTPRequestHandler):
    # http.server needs a class. do_GET and do_POST are the two request types.

    def log_message(self, fmt, *args):
        print("[CA]", fmt % args)

    def do_GET(self):
        # example: GET /cert/instance_b
        path = self.path.split("?", 1)[0]
        if path == "/revoked":
            send_json(self, 200, {"ok": True, "revoked": load_revoked()})
            return
        if path == "/intermediate":
            send_json(self, 200, {
                "ok": True,
                "identity": cert_utils.read_identity(INT_CERT.subject),
                "issuer": cert_utils.read_identity(INT_CERT.issuer),
                "certificate_pem": cert_utils.cert_to_text(INT_CERT),
            })
            return
        if not path.startswith("/cert/"):
            send_json(self, 404, {"ok": False, "error": "unknown path"})
            return

        identity = path[len("/cert/"):]
        if not cert_utils.valid_identity(identity):
            send_json(self, 400, {"ok": False, "error": "bad identity in the url"})
            return

        path_on_disk = issued_file(identity)
        if not os.path.exists(path_on_disk):
            # missing certificate
            send_json(self, 404, {"ok": False, "error": "no certificate for this identity"})
            return

        try:
            cert = cert_utils.load_cert(path_on_disk)
        except Exception:
            send_json(self, 500, {"ok": False, "error": "could not read the stored certificate"})
            return

        # We still return an expired certificate. The other instance checks the date itself.
        send_json(self, 200, cert_answer(cert))

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/enroll":
            self.issue(renew=False)
            return
        if path == "/renew":
            self.issue(renew=True)
            return
        if path == "/revoke":
            self.revoke()
            return
        send_json(self, 404, {"ok": False, "error": "unknown path"})

    def revoke(self):
        # body is identity + token. we save the current certificate serial.
        length_text = self.headers.get("Content-Length", "0")
        try:
            length = int(length_text)
        except ValueError:
            send_json(self, 400, {"ok": False, "error": "bad Content-Length"})
            return
        if length <= 0 or length > 100000:
            send_json(self, 400, {"ok": False, "error": "bad request body"})
            return

        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            send_json(self, 400, {"ok": False, "error": "body is not json"})
            return
        if not isinstance(data, dict):
            send_json(self, 400, {"ok": False, "error": "json body must be an object"})
            return
        if "identity" not in data or "token" not in data:
            send_json(self, 400, {"ok": False, "error": "need identity and token"})
            return

        identity = data["identity"]
        token = data["token"]
        if not cert_utils.valid_identity(identity):
            send_json(self, 400, {"ok": False, "error": "bad identity"})
            return
        if identity not in ALLOW:
            send_json(self, 403, {"ok": False, "error": "this identity is not allowed"})
            return
        if not token_matches(token, ALLOW[identity]):
            send_json(self, 401, {"ok": False, "error": "wrong token"})
            return

        path_on_disk = issued_file(identity)
        if not os.path.exists(path_on_disk):
            send_json(self, 404, {"ok": False, "error": "no certificate for this identity"})
            return

        try:
            cert = cert_utils.load_cert(path_on_disk)
        except Exception:
            send_json(self, 500, {"ok": False, "error": "could not read the stored certificate"})
            return

        serial = str(cert.serial_number)
        entries = load_revoked()
        already = False
        for entry in entries:
            if isinstance(entry, dict) and str(entry.get("serial")) == serial:
                already = True
                break
        if not already:
            entries.append({
                "identity": identity,
                "serial": serial,
                "revoked_at": cert_utils.utc_now_text(),
            })
            save_revoked(entries)
            print("revoked", identity, "serial", serial)
            append_log("revoke", identity, serial)

        send_json(self, 200, {
            "ok": True,
            "identity": identity,
            "serial": serial,
            "revoked": True,
        })

    def issue(self, renew):
        # ---- read the body ----
        length_text = self.headers.get("Content-Length", "0")
        try:
            length = int(length_text)
        except ValueError:
            send_json(self, 400, {"ok": False, "error": "bad Content-Length"})
            return
        if length <= 0 or length > 100000:
            send_json(self, 400, {"ok": False, "error": "bad request body"})
            return

        raw = self.rfile.read(length)

        # A private key PEM contains this text. Enrollment must send a CSR, not a key.
        if b"PRIVATE KEY" in raw:
            send_json(self, 400, {"ok": False, "error": "do not send a private key"})
            return

        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            send_json(self, 400, {"ok": False, "error": "body is not json"})
            return
        if not isinstance(data, dict):
            send_json(self, 400, {"ok": False, "error": "json body must be an object"})
            return

        # The request is three fields: who they claim to be, their token, and the CSR.
        if "identity" not in data or "token" not in data or "csr_pem" not in data:
            send_json(self, 400, {"ok": False, "error": "need identity, token, and csr_pem"})
            return

        identity = data["identity"]
        token = data["token"]
        csr_pem = data["csr_pem"]

        if not cert_utils.valid_identity(identity):
            send_json(self, 400, {"ok": False, "error": "bad identity"})
            return

        # ---- is this identity authorized? ----
        if identity not in ALLOW:
            send_json(self, 403, {"ok": False, "error": "this identity is not allowed"})
            return
        if not token_matches(token, ALLOW[identity]):
            send_json(self, 401, {"ok": False, "error": "wrong token"})
            return

        if not isinstance(csr_pem, str) or "BEGIN CERTIFICATE REQUEST" not in csr_pem:
            send_json(self, 400, {"ok": False, "error": "csr_pem is not a certificate request"})
            return

        # enrollment is only the first certificate. renewal needs one already on file.
        already = os.path.exists(issued_file(identity))
        if renew and not already:
            send_json(self, 404, {"ok": False, "error": "not enrolled yet, use /enroll"})
            return
        if (not renew) and already:
            send_json(self, 409, {"ok": False, "error": "already enrolled, use /renew"})
            return

        # ---- sign and issue ----
        try:
            cert = cert_utils.sign_csr(csr_pem, INT_KEY, INT_CERT, CERT_DAYS, identity)
        except ValueError as err:
            # bad CSR, bad signature, or the identity inside the CSR does not match
            send_json(self, 400, {"ok": False, "error": str(err)})
            return

        os.makedirs(ISSUED_DIR, exist_ok=True)
        cert_utils.save_cert(cert, issued_file(identity))
        if renew:
            # new cert, new serial, so take this identity off the revoked list
            kept = []
            for entry in load_revoked():
                if isinstance(entry, dict) and entry.get("identity") == identity:
                    continue
                kept.append(entry)
            save_revoked(kept)
            print("renewed", identity)
            append_log("renew", identity, cert.serial_number)
        else:
            print("enrolled", identity)
            append_log("enroll", identity, cert.serial_number)
        send_json(self, 200, cert_answer(cert))


def main():
    global CA_KEY, CA_CERT, INT_KEY, INT_CERT, ALLOW

    os.makedirs(os.path.join(HERE, "private"), exist_ok=True)
    os.makedirs(os.path.join(HERE, "certs"), exist_ok=True)
    os.makedirs(ISSUED_DIR, exist_ok=True)
    if not os.path.exists(REVOKED_FILE):
        save_revoked([])
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, "w", encoding="utf-8") as f:
            f.write("[]\n")

    CA_KEY, CA_CERT = create_or_load_root()
    INT_KEY, INT_CERT = create_or_load_intermediate(CA_KEY, CA_CERT)
    ALLOW = load_allow_list()

    try:
        server = HTTPServer((HOST, PORT), Handler)
    except OSError:
        print("port", PORT, "is already in use")
        sys.exit(1)

    print("CA listening on http://" + HOST + ":" + str(PORT))
    print("copy this root certificate to each instance:", CERT_FILE)
    print("  ... as PKI/instances/<identity>/certs/ca_cert.pem, or point")
    print("      ca_cert_source in config/<identity>.json at it")
    print("root private key stays in", KEY_FILE)
    print("intermediate private key stays in", INT_KEY_FILE)
    print("CA key passphrase is CA_KEY_PASSPHRASE, or the default demo-ca-pass")
    print("issuance log:", LOG_FILE)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("CA stopped")
        server.server_close()


if __name__ == "__main__":
    main()
