# X.509 certificate helpers for the course project.
# rsa.py creates the keys. We do not generate a second key pair here, and we do not edit rsa.py.
# The cryptography library is only used for the certificate / CSR file format.

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
# These are only used to put OUR (n, e, d) into the shape the certificate builder wants.
from cryptography.hazmat.primitives.asymmetric.rsa import (
    RSAPrivateNumbers,
    RSAPublicNumbers,
    rsa_crt_dmp1,
    rsa_crt_dmq1,
    rsa_crt_iqmp,
    rsa_recover_prime_factors,
)
from cryptography.x509.oid import NameOID


def valid_identity(identity):
    # The identity is also the file name, so we only allow simple characters.
    if not isinstance(identity, str):
        return False
    if len(identity) < 1 or len(identity) > 32:
        return False
    for ch in identity:
        if ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-":
            return False
    return True


def read_identity(x509_name):
    # The project identity is stored in the certificate Common Name field.
    # Example: "instance_a".
    attrs = x509_name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not attrs:
        return None
    return attrs[0].value


def rsa_tuple_to_key(public_key, private_key):
    # public_key is (n, e) and private_key is (n, d), both from rsa.generate_keypair().
    n, e = public_key
    n2, d = private_key

    # They have to be the same key.
    if n != n2:
        raise ValueError("public and private key do not match")

    # rsa.py does not return p and q, and we are not changing that file.
    # The certificate library needs p and q to hold the key, so we recover them
    # from n, e and d. p * q is still this same n. This is not a new key.
    p, q = rsa_recover_prime_factors(n, e, d)

    # The library also wants these three values. They are just d split across p and q.
    dmp1 = rsa_crt_dmp1(d, p)  # d mod (p - 1)
    dmq1 = rsa_crt_dmq1(d, q)  # d mod (q - 1)
    iqmp = rsa_crt_iqmp(p, q)  # inverse of q modulo p

    public_numbers = RSAPublicNumbers(e, n)
    private_numbers = RSAPrivateNumbers(p, q, d, dmp1, dmq1, iqmp, public_numbers)
    return private_numbers.private_key()


def key_to_tuple(public_key):
    # Turn the certificate public key back into (n, e) for rsa.encrypt_bytes.
    numbers = public_key.public_numbers()
    return (numbers.n, numbers.e)


def save_private_key(private_key, filepath, password=None):
    # PEM text. password is only for the CA key files.
    # The library uses PBKDF2 and AES. Instance keys pass no password.
    if password:
        if isinstance(password, str):
            password = password.encode("utf-8")
        algorithm = serialization.BestAvailableEncryption(password)
    else:
        algorithm = serialization.NoEncryption()
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=algorithm,
    )
    with open(filepath, "wb") as f:
        f.write(pem)


def load_private_key(filepath, password=None):
    # no password means the file was saved in the clear
    if isinstance(password, str):
        password = password.encode("utf-8")
    with open(filepath, "rb") as f:
        pem = f.read()
    return serialization.load_pem_private_key(pem, password=password)


def save_cert(cert, filepath):
    # Write the certificate as PEM text.
    pem = cert.public_bytes(serialization.Encoding.PEM)
    with open(filepath, "wb") as f:
        f.write(pem)


def load_cert(filepath):
    with open(filepath, "rb") as f:
        pem = f.read()
    return x509.load_pem_x509_certificate(pem)


def cert_to_text(cert):
    # Used when we put the certificate inside a JSON HTTP response.
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def cert_from_text(pem_text):
    return x509.load_pem_x509_certificate(pem_text.strip().encode("ascii"))


def create_root_certificate(ca_private_key, ca_identity="SimpleRootCA", days=365):
    # The CA key already came from rsa.generate_keypair(). We only create the certificate.
    ca_public_key = ca_private_key.public_key()

    # A root certificate is signed by itself, so subject and issuer are the same identity.
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ca_identity)])
    now = datetime.now(timezone.utc)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)  # the CA identity
        .issuer_name(subject)  # signed by the CA itself
        .public_key(ca_public_key)  # the CA public key instances will use for checks
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))  # start 1 minute ago, avoids clock problems
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)  # root may sign the intermediate
        .sign(ca_private_key, hashes.SHA256(), rsa_padding=padding.PKCS1v15())
    )
    return cert


def create_intermediate_certificate(intermediate_private_key, root_private_key, root_cert, days=365):
    # signed by the root, not by itself. path_length=0: it can sign instances only.
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SimpleIntermediateCA")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(root_cert.subject)
        .public_key(intermediate_private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root_private_key, hashes.SHA256(), rsa_padding=padding.PKCS1v15())
    )
    return cert


def cert_is_ca(cert):
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except Exception:
        return False


def create_csr(identity, private_key):
    # A CSR asks the CA to sign our identity + public key.
    # The private key signs the request so the CA can see we own that public key.
    # The private key itself is not written into the CSR.
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identity)]))
        .sign(private_key, hashes.SHA256(), rsa_padding=padding.PKCS1v15())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def sign_csr(csr_pem, ca_private_key, ca_cert, days, expected_identity):
    # csr_pem is the enrollment or renewal request. Turn it back into an object.
    if isinstance(csr_pem, str):
        csr_pem = csr_pem.encode("utf-8")
    try:
        csr = x509.load_pem_x509_csr(csr_pem)
    except Exception:
        raise ValueError("could not read the CSR")

    # The CSR signature must be valid. Otherwise the public key is not really theirs.
    if not csr.is_signature_valid:
        raise ValueError("CSR signature is not valid")

    # The identity inside the CSR must be the identity they asked to enroll.
    if read_identity(csr.subject) != expected_identity:
        raise ValueError("CSR identity does not match the requested identity")

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)  # copy the instance identity from the CSR
        .issuer_name(ca_cert.subject)  # we (the CA) are the issuer
        .public_key(csr.public_key())  # copy their public key from the CSR
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)  # normal instance, not a CA
        .sign(ca_private_key, hashes.SHA256(), rsa_padding=padding.PKCS1v15())  # sign with the CA private key
    )
    return cert


def cert_is_current(cert):
    # True when the current time is inside the certificate validity period.
    now = datetime.now(timezone.utc)
    return cert.not_valid_before_utc <= now <= cert.not_valid_after_utc


def utc_now_text():
    return datetime.now(timezone.utc).isoformat()


def cert_is_revoked(cert, revoked_entries):
    # the list stores dicts: identity, serial, revoked_at
    serial = str(cert.serial_number)
    for entry in revoked_entries or []:
        if str(entry.get("serial")) == serial:
            return True
    return False


def same_public_key(key_a, key_b):
    # Same key means same n and same e.
    a = key_a.public_numbers()
    b = key_b.public_numbers()
    return a.n == b.n and a.e == b.e


def verify_cert(cert, ca_cert, expected_identity):
    # 1) Check the CA signature with the trusted CA public key.
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,  # the exact bytes that were signed
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except InvalidSignature:
        raise ValueError("bad CA signature")

    # 2) Check the validity period.
    if not cert_is_current(cert):
        raise ValueError("certificate is expired or not valid yet")

    # 3) Check the identity is the instance we meant to talk to.
    cert_identity = read_identity(cert.subject)
    if cert_identity != expected_identity:
        raise ValueError("expected " + str(expected_identity) + " but certificate says " + str(cert_identity))

    # All three checks passed, so the public key in the certificate can be used.
    return cert.public_key()


def verify_chain(cert, intermediate_cert, root_cert, expected_identity):
    # first the intermediate against our root copy, then the instance against the intermediate
    if not cert_is_ca(intermediate_cert):
        raise ValueError("intermediate certificate is not a CA")
    verify_cert(intermediate_cert, root_cert, "SimpleIntermediateCA")
    return verify_cert(cert, intermediate_cert, expected_identity)
