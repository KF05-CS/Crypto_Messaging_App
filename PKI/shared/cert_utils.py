from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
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
    if not isinstance(identity, str):
        return False
    if len(identity) < 1 or len(identity) > 32:
        return False
    for ch in identity:
        if ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-":
            return False
    return True


def read_identity(x509_name):
    attrs = x509_name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not attrs:
        return None
    return attrs[0].value


def rsa_tuple_to_key(public_key, private_key):
    n, e = public_key
    n2, d = private_key

    if n != n2:
        raise ValueError("public and private key do not match")

    p, q = rsa_recover_prime_factors(n, e, d)

    dmp1 = rsa_crt_dmp1(d, p)
    dmq1 = rsa_crt_dmq1(d, q)
    iqmp = rsa_crt_iqmp(p, q)

    public_numbers = RSAPublicNumbers(e, n)
    private_numbers = RSAPrivateNumbers(p, q, d, dmp1, dmq1, iqmp, public_numbers)
    return private_numbers.private_key()


def key_to_tuple(public_key):
    numbers = public_key.public_numbers()
    return (numbers.n, numbers.e)


def save_private_key(private_key, filepath, password=None):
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
    if isinstance(password, str):
        password = password.encode("utf-8")
    with open(filepath, "rb") as f:
        pem = f.read()
    return serialization.load_pem_private_key(pem, password=password)


def save_cert(cert, filepath):
    pem = cert.public_bytes(serialization.Encoding.PEM)
    with open(filepath, "wb") as f:
        f.write(pem)


def load_cert(filepath):
    with open(filepath, "rb") as f:
        pem = f.read()
    return x509.load_pem_x509_certificate(pem)


def cert_to_text(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def cert_from_text(pem_text):
    return x509.load_pem_x509_certificate(pem_text.strip().encode("ascii"))


def create_root_certificate(ca_private_key, ca_identity="SimpleRootCA", days=365):
    ca_public_key = ca_private_key.public_key()

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ca_identity)])
    now = datetime.now(timezone.utc)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(ca_private_key, hashes.SHA256(), rsa_padding=padding.PKCS1v15())
    )
    return cert


def create_intermediate_certificate(intermediate_private_key, root_private_key, root_cert, days=365):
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
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identity)]))
        .sign(private_key, hashes.SHA256(), rsa_padding=padding.PKCS1v15())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def sign_csr(csr_pem, ca_private_key, ca_cert, days, expected_identity):
    if isinstance(csr_pem, str):
        csr_pem = csr_pem.encode("utf-8")
    try:
        csr = x509.load_pem_x509_csr(csr_pem)
    except Exception:
        raise ValueError("could not read the CSR")

    if not csr.is_signature_valid:
        raise ValueError("CSR signature is not valid")

    if read_identity(csr.subject) != expected_identity:
        raise ValueError("CSR identity does not match the requested identity")

    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_private_key, hashes.SHA256(), rsa_padding=padding.PKCS1v15())
    )
    return cert


def cert_is_current(cert):
    now = datetime.now(timezone.utc)
    return cert.not_valid_before_utc <= now <= cert.not_valid_after_utc


def utc_now_text():
    return datetime.now(timezone.utc).isoformat()


def cert_is_revoked(cert, revoked_entries):
    serial = str(cert.serial_number)
    for entry in revoked_entries or []:
        if str(entry.get("serial")) == serial:
            return True
    return False


def same_public_key(key_a, key_b):
    a = key_a.public_numbers()
    b = key_b.public_numbers()
    return a.n == b.n and a.e == b.e


def verify_cert(cert, ca_cert, expected_identity):
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except InvalidSignature:
        raise ValueError("bad CA signature")

    if not cert_is_current(cert):
        raise ValueError("certificate is expired or not valid yet")

    cert_identity = read_identity(cert.subject)
    if cert_identity != expected_identity:
        raise ValueError("expected " + str(expected_identity) + " but certificate says " + str(cert_identity))

    return cert.public_key()


def verify_chain(cert, intermediate_cert, root_cert, expected_identity):
    if not cert_is_ca(intermediate_cert):
        raise ValueError("intermediate certificate is not a CA")
    verify_cert(intermediate_cert, root_cert, "SimpleIntermediateCA")
    return verify_cert(cert, intermediate_cert, expected_identity)
