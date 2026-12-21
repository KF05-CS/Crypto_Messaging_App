import json
import os
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PKI = os.path.dirname(HERE)
ROOT = os.path.dirname(PKI)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(PKI, "shared"))

import rsa  
import cert_utils

CA_URL = "http://127.0.0.1:8080"
CA_CERT_SOURCE = os.path.join(PKI, "ca", "certs", "ca_cert.pem")


def configure(ca_url=None, ca_cert_source=None):
    global CA_URL, CA_CERT_SOURCE
    if ca_url:
        CA_URL = ca_url.rstrip("/")
    if ca_cert_source:
        CA_CERT_SOURCE = ca_cert_source


def key_path(identity):
    return os.path.join(HERE, identity, "keys", identity + "_priv.pem")


def cert_path(identity):
    return os.path.join(HERE, identity, "certs", identity + "_cert.pem")


def ca_path(identity):
    return os.path.join(HERE, identity, "certs", "ca_cert.pem")


def copy_ca_cert(identity):
    dest = ca_path(identity)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if not os.path.exists(CA_CERT_SOURCE):
        raise RuntimeError("start ca_server.py first so it can create " + CA_CERT_SOURCE)
    with open(CA_CERT_SOURCE, "rb") as src:
        data = src.read()
    with open(dest, "wb") as out:
        out.write(data)
    print("copied trusted CA certificate to", dest)


def create_or_load_private_key(identity):
    path = key_path(identity)
    os.makedirs(os.path.dirname(path), exist_ok=True)

    if os.path.exists(path):
        print("loading private key from", path)
        return cert_utils.load_private_key(path)

    print("calling rsa.generate_keypair() for", identity)
    public_tuple, private_tuple = rsa.generate_keypair()
    private_key = cert_utils.rsa_tuple_to_key(public_tuple, private_tuple)
    cert_utils.save_private_key(private_key, path)
    print("saved private key locally. it is not sent to the CA.")
    return private_key


def cert_state(identity):
    path = cert_path(identity)
    if not os.path.exists(path):
        return "missing", None
    cert = cert_utils.load_cert(path)
    if cert_utils.cert_is_current(cert):
        return "valid", cert
    return "expired", cert


def http_json(method, path, payload=None):
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        if b"PRIVATE KEY" in data:
            raise RuntimeError("refusing to send a private key")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(CA_URL + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read()
            code = resp.status
    except urllib.error.HTTPError as err:
        raw = err.read()
        code = err.code
    except urllib.error.URLError as err:
        raise RuntimeError("cannot reach the CA. is ca_server.py running? " + str(err.reason))

    try:
        body = json.loads(raw.decode("utf-8"))
    except Exception:
        raise RuntimeError("CA did not return json")
    return code, body


def send_csr(url_path, identity, token, private_key):
    csr_pem = cert_utils.create_csr(identity, private_key).decode("ascii")
    code, body = http_json("POST", url_path, {
        "identity": identity,
        "token": token,
        "csr_pem": csr_pem,
    })
    if code != 200:
        return code, body.get("error", "CA rejected the request")

    pem = body.get("certificate_pem", "")
    if "BEGIN CERTIFICATE" not in pem:
        raise RuntimeError("CA answer had no certificate")

    cert = cert_utils.cert_from_text(pem)
    root_cert, intermediate_cert = load_chain(identity)
    cert_utils.verify_chain(cert, intermediate_cert, root_cert, identity)

    if not cert_utils.same_public_key(cert.public_key(), private_key.public_key()):
        raise RuntimeError("certificate key does not match our private key")

    os.makedirs(os.path.dirname(cert_path(identity)), exist_ok=True)
    cert_utils.save_cert(cert, cert_path(identity))
    print("saved certificate to", cert_path(identity))
    return 200, "saved"


def setup(identity, token):
    if not cert_utils.valid_identity(identity):
        raise RuntimeError("bad identity")

    copy_ca_cert(identity)
    private_key = create_or_load_private_key(identity)
    state, cert = cert_state(identity)

    if state == "valid" and cert_utils.same_public_key(cert.public_key(), private_key.public_key()):
        if cert_utils.read_identity(cert.issuer) == "SimpleIntermediateCA":
            print("certificate is already valid")
            return
        print("certificate is not from the intermediate CA, renewing")
        code, msg = send_csr("/renew", identity, token, private_key)
        if code != 200:
            raise RuntimeError(msg + " (HTTP " + str(code) + ")")
        return

    if state == "missing":
        print("no certificate, asking the CA to enroll us")
        code, msg = send_csr("/enroll", identity, token, private_key)
        if code == 409:
            print("CA already has a certificate for us, trying renew")
            code, msg = send_csr("/renew", identity, token, private_key)
    else:
        print("certificate needs renewal")
        code, msg = send_csr("/renew", identity, token, private_key)

    if code != 200:
        raise RuntimeError(msg + " (HTTP " + str(code) + ")")


def show_status(identity):
    print("identity:", identity)
    if os.path.exists(key_path(identity)):
        print("private key:", key_path(identity))
    else:
        print("private key: missing")
    if os.path.exists(ca_path(identity)):
        print("trusted CA:", ca_path(identity))
    else:
        print("trusted CA: missing")
    if not os.path.exists(cert_path(identity)):
        print("certificate: missing")
        return

    cert = cert_utils.load_cert(cert_path(identity))
    print("certificate:", cert_path(identity))
    print("certificate identity:", cert_utils.read_identity(cert.subject))
    print("issuer:", cert_utils.read_identity(cert.issuer))
    print("serial:", cert.serial_number)
    print("valid from:", cert.not_valid_before_utc.isoformat())
    print("valid until:", cert.not_valid_after_utc.isoformat())
    print("valid now:", cert_utils.cert_is_current(cert))


def fetch_peer_key(my_identity, peer_identity):
    if not os.path.exists(ca_path(my_identity)):
        raise RuntimeError("no trusted CA certificate. run setup first.")

    code, body = http_json("GET", "/cert/" + peer_identity)
    if code != 200:
        raise RuntimeError(body.get("error", "could not get the certificate") + " (HTTP " + str(code) + ")")

    if "certificate_pem" not in body:
        raise RuntimeError("CA answer had no certificate")

    peer_cert = cert_utils.cert_from_text(body["certificate_pem"])
    root_cert, intermediate_cert = load_chain(my_identity)

    try:
        public_key = cert_utils.verify_chain(peer_cert, intermediate_cert, root_cert, peer_identity)
    except ValueError as err:
        raise RuntimeError("certificate rejected: " + str(err))

    check_not_revoked(peer_cert)
    return cert_utils.key_to_tuple(public_key)


def load_chain(identity):
    if not os.path.exists(ca_path(identity)):
        raise RuntimeError("no trusted CA certificate. run setup first.")

    code, body = http_json("GET", "/intermediate")
    if code != 200:
        raise RuntimeError(body.get("error", "could not get the intermediate certificate") + " (HTTP " + str(code) + ")")
    if "certificate_pem" not in body:
        raise RuntimeError("CA answer had no intermediate certificate")

    root_cert = cert_utils.load_cert(ca_path(identity))
    intermediate_cert = cert_utils.cert_from_text(body["certificate_pem"])
    return root_cert, intermediate_cert


def check_not_revoked(peer_cert):
    code, body = http_json("GET", "/revoked")
    if code != 200:
        raise RuntimeError(body.get("error", "could not get the revocation list") + " (HTTP " + str(code) + ")")
    if cert_utils.cert_is_revoked(peer_cert, body.get("revoked")):
        raise RuntimeError("certificate rejected: revoked")


def revoke(identity, token):
    code, body = http_json("POST", "/revoke", {"identity": identity, "token": token})
    if code != 200:
        raise RuntimeError(body.get("error", "CA refused the revoke request") + " (HTTP " + str(code) + ")")
    print("revoked", identity, "serial", body.get("serial"))
    return body


def verify_peer(my_identity, peer_identity):
    n, e = fetch_peer_key(my_identity, peer_identity)
    print("verified", peer_identity)
    print("public key for rsa.py is (n, e)")
    print("n has", n.bit_length(), "bits, e =", e)
    return (n, e)


def usage():
    print("commands:")
    print("  python PKI/ca/ca_server.py")
    print("  python PKI/instances/client_cert_manager.py setup  <identity> <token>")
    print("  python PKI/instances/client_cert_manager.py enroll <identity> <token>")
    print("  python PKI/instances/client_cert_manager.py renew  <identity> <token>")
    print("  python PKI/instances/client_cert_manager.py status <identity>")
    print("  python PKI/instances/client_cert_manager.py verify <identity> <other_identity>")
    print("  python PKI/instances/client_cert_manager.py revoke <identity> <token>")
    print("tokens in allowed_identities.json: instance_a / token-instance-a, instance_b / token-instance-b")


def main():
    args = sys.argv[1:]
    if len(args) < 2:
        usage()
        return

    cmd = args[0]
    identity = args[1]

    if cmd in ("setup", "enroll", "renew", "revoke") and len(args) < 3:
        usage()
        raise RuntimeError("missing token")
    if cmd == "verify" and len(args) < 3:
        usage()
        raise RuntimeError("missing the other instance identity")

    if cmd == "setup":
        setup(identity, args[2])
        show_status(identity)
        return

    if cmd == "enroll" or cmd == "renew":
        copy_ca_cert(identity)
        key = create_or_load_private_key(identity)
        path = "/enroll" if cmd == "enroll" else "/renew"
        code, msg = send_csr(path, identity, args[2], key)
        if code != 200:
            raise RuntimeError(msg + " (HTTP " + str(code) + ")")
        show_status(identity)
        return

    if cmd == "status":
        show_status(identity)
        return

    if cmd == "verify":
        verify_peer(identity, args[2])
        return

    if cmd == "revoke":
        revoke(identity, args[2])
        return

    usage()
    raise RuntimeError("unknown command")


if __name__ == "__main__":
    try:
        main()
    except Exception as err:
        print("Error:", err)
        sys.exit(1)
