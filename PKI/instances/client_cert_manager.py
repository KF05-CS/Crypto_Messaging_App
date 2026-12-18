# What one messaging instance does with certificates.
#
#   python PKI/instances/client_cert_manager.py setup  instance_a token-instance-a
#   python PKI/instances/client_cert_manager.py setup  instance_b token-instance-b
#   python PKI/instances/client_cert_manager.py verify instance_a instance_b
#   python PKI/instances/client_cert_manager.py status instance_a
#   python PKI/instances/client_cert_manager.py revoke instance_b token-instance-b
#
# setup:
#   1. copy the CA certificate from disk (this is the trusted copy, not an HTTP download)
#   2. create a key with rsa.generate_keypair() if we do not have one
#   3. if we have no certificate, POST /enroll with a CSR
#   4. if our certificate is expired, POST /renew
#
# verify:
#   get the intermediate cert and the other instance's cert.
#   check intermediate with the root, then the instance with the intermediate.
#   also check dates, the name, and the revoked list.
#   if a check fails we stop and do not use that public key.

import json
import os
import sys
import urllib.error
import urllib.request

# this file is in PKI/instances
HERE = os.path.dirname(os.path.abspath(__file__))
PKI = os.path.dirname(HERE)
ROOT = os.path.dirname(PKI)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(PKI, "shared"))

import rsa  
import cert_utils

CA_URL = "http://127.0.0.1:8080"
# the public root certificate the CA wrote. we copy it, we do not download it.
CA_CERT_SOURCE = os.path.join(PKI, "ca", "certs", "ca_cert.pem")


def configure(ca_url=None, ca_cert_source=None):
    """Point this module at the CA. The app calls this from its config file.

    The CA is not always on this computer: each VM talks to the host, so the
    url and the trusted copy of the root certificate have to come from config.
    """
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
    # our own copy of the trusted CA certificate
    return os.path.join(HERE, identity, "certs", "ca_cert.pem")


def copy_ca_cert(identity):
    # The project says the CA certificate is configured in advance.
    # On this computer that means a normal file copy, not GET from the CA.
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

    # First time: the key comes from our rsa.py, not from the CA.
    print("calling rsa.generate_keypair() for", identity)
    public_tuple, private_tuple = rsa.generate_keypair()
    private_key = cert_utils.rsa_tuple_to_key(public_tuple, private_tuple)
    cert_utils.save_private_key(private_key, path)
    print("saved private key locally. it is not sent to the CA.")
    return private_key


def cert_state(identity):
    # "missing", "valid", or "expired"
    path = cert_path(identity)
    if not os.path.exists(path):
        return "missing", None
    cert = cert_utils.load_cert(path)
    if cert_utils.cert_is_current(cert):
        return "valid", cert
    return "expired", cert


def http_json(method, path, payload=None):
    # Talk to the CA. HTTP errors still have a JSON body with "error".
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        # last check: the body must be the CSR, not our private key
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
    # Build the CSR from our key, then send only the CSR + identity + token.
    csr_pem = cert_utils.create_csr(identity, private_key).decode("ascii")
    code, body = http_json("POST", url_path, {
        "identity": identity,
        "token": token,
        "csr_pem": csr_pem,
    })
    if code != 200:
        return code, body.get("error", "CA rejected the request")

    # Even on HTTP 200, check the certificate before we save it.
    pem = body.get("certificate_pem", "")
    if "BEGIN CERTIFICATE" not in pem:
        raise RuntimeError("CA answer had no certificate")

    cert = cert_utils.cert_from_text(pem)
    root_cert, intermediate_cert = load_chain(identity)
    cert_utils.verify_chain(cert, intermediate_cert, root_cert, identity)

    # The certificate must contain the public key that matches our private key.
    if not cert_utils.same_public_key(cert.public_key(), private_key.public_key()):
        raise RuntimeError("certificate key does not match our private key")

    os.makedirs(os.path.dirname(cert_path(identity)), exist_ok=True)
    cert_utils.save_cert(cert, cert_path(identity))
    print("saved certificate to", cert_path(identity))
    return 200, "saved"


def setup(identity, token):
    if not cert_utils.valid_identity(identity):
        raise RuntimeError("bad identity")

    # step 1
    copy_ca_cert(identity)
    # step 2
    private_key = create_or_load_private_key(identity)
    # step 3
    state, cert = cert_state(identity)

    if state == "valid" and cert_utils.same_public_key(cert.public_key(), private_key.public_key()):
        # old certs were signed by the root. renew them so the intermediate is the issuer.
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
        # if we deleted our local file but the CA still has us, renew instead
        if code == 409:
            print("CA already has a certificate for us, trying renew")
            code, msg = send_csr("/renew", identity, token, private_key)
    else:
        # expired, or the certificate does not match the key we have now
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
    # returns (n, e). raises if the cert is missing, bad, or revoked.
    # then the caller has no key and the message is not sent.
    # We use OUR copy of the CA certificate to check the other identity.
    if not os.path.exists(ca_path(my_identity)):
        raise RuntimeError("no trusted CA certificate. run setup first.")

    # retrieval: ask the CA for the other instance's certificate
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
        # verification failed. do not continue to key exchange.
        raise RuntimeError("certificate rejected: " + str(err))

    check_not_revoked(peer_cert)
    return cert_utils.key_to_tuple(public_key)


def load_chain(identity):
    # root cert is the file we copied. intermediate cert comes from the CA.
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
    # a cert can have a good signature and still be revoked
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
    # Same work as fetch_peer_key, with the key printed for the command line.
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

    # setup, enroll, renew and revoke need the token from allowed_identities.json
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
        # same prep as setup, then send one request on purpose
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
