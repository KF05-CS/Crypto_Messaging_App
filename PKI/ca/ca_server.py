import hashlib
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SHARED = os.path.join(os.path.dirname(HERE), "shared")
sys.path.insert(0, ROOT)
sys.path.insert(0, SHARED)

import rsa 
import cert_utils

HOST = os.environ.get("CA_BIND_HOST", "0.0.0.0")
PORT = int(os.environ.get("CA_PORT", "8080"))
CERT_DAYS = 30 #Validity period of issued certs.

KEY_FILE = os.path.join(HERE, "private", "ca_key.pem")
CERT_FILE = os.path.join(HERE, "certs", "ca_cert.pem")
INT_KEY_FILE = os.path.join(HERE, "private", "intermediate_key.pem")
INT_CERT_FILE = os.path.join(HERE, "certs", "intermediate_cert.pem")
ISSUED_DIR = os.path.join(HERE, "issued")
ALLOW_FILE = os.path.join(HERE, "allowed_identities.json")
REVOKED_FILE = os.path.join(HERE, "revoked.json")
LOG_FILE = os.path.join(HERE, "issuance_log.json")
DEFAULT_PASSPHRASE = "demo-ca-pass"

#global variables.
CA_KEY = None
CA_CERT = None
INT_KEY = None
INT_CERT = None
ALLOW = None


def main():  #1 CA Server startup.
    global CA_KEY, CA_CERT, INT_KEY, INT_CERT, ALLOW

    os.makedirs(os.path.join(HERE, "private"), exist_ok=True) #CA pvt keys.
    os.makedirs(os.path.join(HERE, "certs"), exist_ok=True) #CA certs.
    os.makedirs(ISSUED_DIR, exist_ok=True) #Issued instances certs.
    if not os.path.exists(REVOKED_FILE):
        save_revoked([])  #creates an empty (list) revoked.json file.  PKI/ca/revoked.json 
        with open(LOG_FILE, "w", encoding="utf-8") as f:
            f.write("[]\n")

    CA_KEY, CA_CERT = create_or_load_root()
    INT_KEY, INT_CERT = create_or_load_intermediate(CA_KEY, CA_CERT)
    ALLOW = load_allow_list() #alloed identities and their tokens.  PKI/ca/allowed_identities.json

    try:
        server = HTTPServer((HOST, PORT), Handler) #port 8080
    except OSError:
        print("port", PORT, "is already in use")
        sys.exit(1)

    print("CA listening on http://" + HOST + ":" + str(PORT))
    print("copy this root certificate to each instance:", CERT_FILE)
    print("root private key stays in", KEY_FILE)
    print("intermediate private key stays in", INT_KEY_FILE)
    print("CA key passphrase is CA_KEY_PASSPHRASE, or the default demo-ca-pass")
    print("issuance log:", LOG_FILE)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("CA stopped")
        server.server_close()


def save_revoked(entries):  #2
    with open(REVOKED_FILE, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2)
        f.write("\n")


def append_log(action, identity, serial):  #3 logging enroll, renew, revoke actions to PKI/ca/issuance_log.json.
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


def load_log():
    if not os.path.exists(LOG_FILE):
        return []  #create an empty log file.
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        return []
    return data


def create_or_load_root():  #4
    if os.path.exists(KEY_FILE) and os.path.exists(CERT_FILE):
        print("loading existing root CA key and certificate")
        key = load_ca_key(KEY_FILE)
        cert = cert_utils.load_cert(CERT_FILE)
        return key, cert

    print("no root CA key yet, calling rsa.generate_keypair()")
    public_tuple, private_tuple = rsa.generate_keypair()
    key = cert_utils.rsa_tuple_to_key(public_tuple, private_tuple) #private/ca_key.pem. private key.

    cert = cert_utils.create_root_certificate(key) #certs/ca_cert.pem. public cert.

    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    os.makedirs(os.path.dirname(CERT_FILE), exist_ok=True)
    save_ca_key(key, KEY_FILE)
    cert_utils.save_cert(cert, CERT_FILE)
    print("saved root CA certificate at", CERT_FILE)
    return key, cert

def load_ca_key(path):  #5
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


def ca_passphrase():  #6
    return os.environ.get("CA_KEY_PASSPHRASE", DEFAULT_PASSPHRASE)


def key_is_encrypted(path):  #7
    with open(path, "rb") as f:
        head = f.read(40)
    return b"ENCRYPTED" in head


def save_ca_key(key, path):
    cert_utils.save_private_key(key, path, ca_passphrase())

#chain of trust: root CA -> intermediate CA -> issued certs.
#The private key of the level above signs the certificate of the level below.
#The public key is only for checking. #show screenshots of issuers.

def create_or_load_intermediate(root_key, root_cert):  #8 EXTRA
    if os.path.exists(INT_KEY_FILE) and os.path.exists(INT_CERT_FILE):
        print("loading existing intermediate CA key and certificate")
        key = load_ca_key(INT_KEY_FILE) 
        cert = cert_utils.load_cert(INT_CERT_FILE) #certs/intermediate_cert.pem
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


def load_allow_list():  #9 ca/allowed_identities.json contains the allowed identities and their tokens.  The tokens are stored as SHA-256 hashes.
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


def hash_token(token):  #10
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

#irl devices are registered to ca. hashes are compared.

def token_matches(given, stored):  #13
    if not isinstance(given, str) or not isinstance(stored, str):
        return False
    digest = hash_token(given)
    if len(digest) != len(stored):
        return False
    return hmac.compare_digest(digest, stored)

#----

def issued_file(identity):  #14
    return os.path.join(ISSUED_DIR, identity + ".pem")


def cert_answer(cert):  #15
    return {
        "ok": True,
        "identity": cert_utils.read_identity(cert.subject),
        "issuer": cert_utils.read_identity(cert.issuer),
        "serial": str(cert.serial_number),
        "not_valid_before": cert.not_valid_before_utc.isoformat(),
        "not_valid_after": cert.not_valid_after_utc.isoformat(),
        "certificate_pem": cert_utils.cert_to_text(cert),
    }


def load_revoked():  #17
    if not os.path.exists(REVOKED_FILE):
        return []
    with open(REVOKED_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        return []
    return data


def send_json(handler, code, data):
    raw = json.dumps(data).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)

#----

class Handler(BaseHTTPRequestHandler):  #handles http requests.

    def do_POST(self):  #11  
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

    def issue(self, renew):  #12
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

        if "identity" not in data or "token" not in data or "csr_pem" not in data:
            send_json(self, 400, {"ok": False, "error": "need identity, token, and csr_pem"})
            return

        identity = data["identity"]
        token = data["token"]
        csr_pem = data["csr_pem"]
        
        #csr_pem is the CSR written as PEM text.
        #PEM just means the request is text, with a header and a footer.
        #A CSR looks like this:
        
        #-----BEGIN CERTIFICATE REQUEST----
        # .........instance name and its public key, and it is signed by the instance private key.
        #-----END CERTIFICATE REQUEST----

        if not cert_utils.valid_identity(identity):
            send_json(self, 400, {"ok": False, "error": "bad identity"})
            return

        if identity not in ALLOW:
            send_json(self, 403, {"ok": False, "error": "this identity is not allowed"})
            return
        if not token_matches(token, ALLOW[identity]):
            send_json(self, 401, {"ok": False, "error": "wrong token"})
            return

        if not isinstance(csr_pem, str) or "BEGIN CERTIFICATE REQUEST" not in csr_pem:
            send_json(self, 400, {"ok": False, "error": "csr_pem is not a certificate request"})
            return

        already = os.path.exists(issued_file(identity))
        if renew and not already:
            send_json(self, 404, {"ok": False, "error": "not enrolled yet, use /enroll"})
            return
        if (not renew) and already: #for enrollment /enroll
            send_json(self, 409, {"ok": False, "error": "already enrolled, use /renew"})
            return

        try:  #for renewal /renew 
            cert = cert_utils.sign_csr(csr_pem, INT_KEY, INT_CERT, CERT_DAYS, identity)
        except ValueError as err:
            send_json(self, 400, {"ok": False, "error": str(err)})
            return

#make dir, save issued cert, and if renew make sure it is not enrolled, log actions.
        os.makedirs(ISSUED_DIR, exist_ok=True)
        cert_utils.save_cert(cert, issued_file(identity))
        if renew:
            kept = []
            for entry in load_revoked(): #remove renewed cert ftom revoked list.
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

    def revoke(self):  #16 by authorized/manager client.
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
        if not already:  #if all checks pass, add the revoked cert to revoked.json and log the action.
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
        
    #retrieval 

    def do_GET(self):  #18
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
            send_json(self, 404, {"ok": False, "error": "no certificate for this identity"})
            return

        try:
            cert = cert_utils.load_cert(path_on_disk)
        except Exception:
            send_json(self, 500, {"ok": False, "error": "could not read the stored certificate"})
            return

        send_json(self, 200, cert_answer(cert))

    def log_message(self, fmt, *args):
        print("[CA]", fmt % args)


if __name__ == "__main__":
    main()
