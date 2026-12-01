"""
RSA implementation from scratch (no external crypto libraries).

Scope: RSA only, per project requirements:
- Random 1024-bit key generation: two random 512-bit primes (Miller-Rabin),
  e = 65537, d = modular inverse.
- Encrypt / decrypt small payloads (sized to carry a 128-bit AES key,
  since RSA is used here only for key exchange; messages use AES).
- Sign / verify (SHA-256), included because the CA signs certificates and
  endpoints verify CA signatures. Only the RSA math is ours; hashing uses
  Python's built-in hashlib, which is not one of the "core encryption"
  algorithms the project requires us to implement.

Note: this is textbook RSA for a course project. Production systems use
padded schemes (OAEP for encryption, PSS for signatures).
"""

import secrets
import hashlib


# ---------- prime generation ----------

def is_prime(n, rounds=40):
    """Miller-Rabin primality test. True means 'probably prime'."""
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    # write n - 1 as 2^r * d with d odd
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits):
    """Random prime of exactly `bits` bits (top and bottom bits set)."""
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(candidate):
            return candidate


# ---------- key generation ----------

def _mod_inverse(a, m):
    """Extended Euclidean algorithm: x such that a*x = 1 (mod m)."""
    old_r, r = a, m
    old_s, s = 1, 0
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    return old_s % m


def generate_keypair(bits=1024):
    """
    Generate an RSA keypair. p and q are random, distinct, each half the
    key size (512 bits each for a 1024-bit key). Returns:
        (n, e)  public key  -> share via the certificate
        (n, d)  private key -> never leaves this instance
    """
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue
        # p and q must not be too close (Fermat factoring risk)
        if abs(p - q) < (1 << (half - 8)):
            continue
        n = p * q
        if n.bit_length() != bits:  # keep the modulus exactly `bits` bits
            continue
        phi = (p - 1) * (q - 1)
        e = 65537
        if phi % e == 0:
            continue
        d = _mod_inverse(e, phi)
        return (n, e), (n, d)


# ---------- encryption / decryption ----------

def encrypt_int(m, public_key):
    """c = m^e mod n. Requires 0 <= m < n."""
    n, e = public_key
    if not 0 <= m < n:
        raise ValueError("message integer out of range for this modulus")
    return pow(m, e, n)


def decrypt_int(c, private_key):
    """m = c^d mod n."""
    n, d = private_key
    return pow(c, d, n)


def encrypt_bytes(data, public_key):
    """
    Encrypt a small byte string (e.g. a 16-byte AES-128 key).
    Layout before encryption: 2-byte big-endian length + data, so the
    original length is recoverable after decryption.
    """
    n, _ = public_key
    max_len = (n.bit_length() - 8) // 8 - 2
    if len(data) > max_len:
        raise ValueError(f"payload too large for this key ({len(data)} > {max_len} bytes)")
    m = int.from_bytes(len(data).to_bytes(2, "big") + data, "big")
    c = encrypt_int(m, public_key)
    return c.to_bytes((n.bit_length() + 7) // 8, "big")


def decrypt_bytes(ciphertext, private_key):
    """Inverse of encrypt_bytes."""
    n, _ = private_key
    m = decrypt_int(int.from_bytes(ciphertext, "big"), private_key)
    raw = m.to_bytes(max((m.bit_length() + 7) // 8, 2), "big")
    length = int.from_bytes(raw[:2], "big")
    if len(raw) - 2 == length:
        return raw[2:]
    # the leading zero of the 2-byte length prefix was stripped in conversion
    length = raw[0]
    return raw[1:1 + length]


# ---------- signatures (for the CA / certificate side) ----------

def sign(message, private_key):
    """RSA signature over SHA-256(message)."""
    n, d = private_key
    h = int.from_bytes(hashlib.sha256(message).digest(), "big")
    return pow(h, d, n)


def verify(message, signature, public_key):
    """True if `signature` is a valid RSA signature of `message`."""
    n, e = public_key
    h = int.from_bytes(hashlib.sha256(message).digest(), "big")
    return pow(signature, e, n) == h


# ---------- demo ----------

if __name__ == "__main__":
    print("Generating 1024-bit keypair (two random 512-bit primes)...")
    public_key, private_key = generate_keypair(1024)
    n, e = public_key
    print(f"n is {n.bit_length()} bits, e = {e}")
    print(f"public key: {public_key}")

    # RSA's only job in this project: transport a 128-bit AES key
    aes_key = secrets.token_bytes(16)  # 128 bits
    ciphertext = encrypt_bytes(aes_key, public_key)
    recovered = decrypt_bytes(ciphertext, private_key)
    assert recovered == aes_key
    print("AES-128 key round-trip through RSA: OK")

    sig = sign(aes_key, private_key)
    assert verify(aes_key, sig, public_key)
    print("Signature sign/verify: OK")
