import secrets


def is_prime(n, rounds=40):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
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
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(candidate):
            return candidate


def _mod_inverse(a, m):
    old_r, r = a, m
    old_s, s = 1, 0
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    return old_s % m


def generate_keypair(bits=1024):
    half = bits // 2
    while True:
        p = generate_prime(half)
        q = generate_prime(half)
        if p == q:
            continue
        if abs(p - q) < (1 << (half - 8)):
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        e = 65537
        if phi % e == 0:
            continue
        d = _mod_inverse(e, phi)
        return (n, e), (n, d)


def encrypt_int(m, public_key):
    n, e = public_key
    if not 0 <= m < n:
        raise ValueError("message integer out of range for this modulus")
    return pow(m, e, n)


def decrypt_int(c, private_key):
    n, d = private_key
    return pow(c, d, n)


def encrypt_bytes(data, public_key):
    n, _ = public_key
    max_len = (n.bit_length() - 8) // 8 - 2
    if len(data) > max_len:
        raise ValueError(f"payload too large for this key ({len(data)} > {max_len} bytes)")
    m = int.from_bytes(len(data).to_bytes(2, "big") + data, "big")
    c = encrypt_int(m, public_key)
    return c.to_bytes((n.bit_length() + 7) // 8, "big")


def decrypt_bytes(ciphertext, private_key):
    n, _ = private_key
    m = decrypt_int(int.from_bytes(ciphertext, "big"), private_key)
    raw = m.to_bytes(max((m.bit_length() + 7) // 8, 2), "big")
    length = int.from_bytes(raw[:2], "big")
    if len(raw) - 2 == length:
        return raw[2:]
    length = raw[0]
    return raw[1:1 + length]
