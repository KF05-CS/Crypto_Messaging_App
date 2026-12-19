import os
from sha256_hmac import sha256, hmac_sha256, constant_time_equal

S_BOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

INVERSE_S_BOX = (
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D,
)


RCON = (
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
)


def galois_multiplication(a: int, b: int) -> int:
    """Multiplying 2 bytes in GF(2^8) mod 11B"""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        high_bit_set = a & 0x80
        a = (a << 1) & 0xFF
        if high_bit_set:
            a ^= 0x1B
        b >>= 1
    return p

#Key Generation and Expansion

def generate_key() -> bytes:
    return os.urandom(16) #random function from OS 

def rotate_word(word: list[int]) -> list[int]:
    return word[1:] + word[:1]


def sub_word(word: list[int]) -> list[int]:
    return [S_BOX[b] for b in word]


def xor_words(w1: list[int], w2: list[int]) -> list[int]:
    return [a ^ b for a, b in zip(w1, w2)] #zip pairs up matching elements from two byte lists so it can XOR bytes into a new list.


def expand_key(key: bytes) -> list[list[list[int]]]:
    if len(key) != 16:
        raise ValueError(f"AES-128 requires a 16-byte key, got {len(key)} bytes.")

    #Load the initial 4 words from the key
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]

    #Expand to 44 words total
    for i in range(4, 44):
        temp = words[i - 1]
        if i % 4 == 0:
            temp = sub_word(rotate_word(temp))
            temp[0] ^= RCON[(i // 4) - 1]
        words.append(xor_words(words[i - 4], temp))

    #Group into 11 round keys, each with 4 cols
    round_keys = [words[i:i + 4] for i in range(0, 44, 4)]
    return round_keys



#String to/from Bytes to/from Hexa Helper functions
def text_to_bytes(text: str) -> bytes:
    return text.encode("utf-8") #encodes string into bytes using UTF-8


def bytes_to_text(data: bytes) -> str:
    return data.decode("utf-8") #decodes bytes back to string using UTF-8


def bytes_to_hex(data: bytes) -> str:
    return data.hex() #transforms bytes into a hexadecimal strings


def hex_to_bytes(hex_str: str) -> bytes:
    return bytes.fromhex(hex_str) #transforms hexadecimal string back into bytes

def bytes_to_state(block: bytes) -> list[list[int]]:
    return [list(block[i:i + 4]) for i in range(0, 16, 4)] #groups the bytes into a 4x4 matrix


def state_to_bytes(state: list[list[int]]) -> bytes:
    return bytes(b for col in state for b in col) #flattens the 4x4 matrix into 16 bytes to return as a single object

#####################################################

def add_round_key(state: list[list[int]], round_key: list[list[int]]) -> list[list[int]]:
    return [
        [state[col][row] ^ round_key[col][row] for row in range(4)]
        for col in range(4)
    ]


def sub_bytes(state: list[list[int]]) -> list[list[int]]:
    return [[S_BOX[state[col][row]] for row in range(4)] for col in range(4)]


def inverse_sub_bytes(state: list[list[int]]) -> list[list[int]]:
    return [[INVERSE_S_BOX[state[col][row]] for row in range(4)] for col in range(4)]


def shift_rows(state: list[list[int]]) -> list[list[int]]:
    new_state = [[0] * 4 for _ in range(4)]
    for row in range(4):
        for col in range(4):
            new_state[col][row] = state[(col + row) % 4][row]
    return new_state


def inverse_shift_rows(state: list[list[int]]) -> list[list[int]]:
    new_state = [[0] * 4 for _ in range(4)]
    for row in range(4):
        for col in range(4):
            new_state[col][row] = state[(col - row) % 4][row]
    return new_state


def mix_columns(state: list[list[int]]) -> list[list[int]]:
    new_state = [[0] * 4 for _ in range(4)]
    for col in range(4):
        s0, s1, s2, s3 = state[col]
        new_state[col][0] = galois_multiplication(0x02, s0) ^ galois_multiplication(0x03, s1) ^ s2 ^ s3
        new_state[col][1] = s0 ^ galois_multiplication(0x02, s1) ^ galois_multiplication(0x03, s2) ^ s3
        new_state[col][2] = s0 ^ s1 ^ galois_multiplication(0x02, s2) ^ galois_multiplication(0x03, s3)
        new_state[col][3] = galois_multiplication(0x03, s0) ^ s1 ^ s2 ^ galois_multiplication(0x02, s3)
    return new_state


def inverse_mix_columns(state: list[list[int]]) -> list[list[int]]:
    new_state = [[0] * 4 for _ in range(4)]
    for col in range(4):
        s0, s1, s2, s3 = state[col]
        new_state[col][0] = galois_multiplication(0x0E, s0) ^ galois_multiplication(0x0B, s1) ^ galois_multiplication(0x0D, s2) ^ galois_multiplication(0x09, s3)
        new_state[col][1] = galois_multiplication(0x09, s0) ^ galois_multiplication(0x0E, s1) ^ galois_multiplication(0x0B, s2) ^ galois_multiplication(0x0D, s3)
        new_state[col][2] = galois_multiplication(0x0D, s0) ^ galois_multiplication(0x09, s1) ^ galois_multiplication(0x0E, s2) ^ galois_multiplication(0x0B, s3)
        new_state[col][3] = galois_multiplication(0x0B, s0) ^ galois_multiplication(0x0D, s1) ^ galois_multiplication(0x09, s2) ^ galois_multiplication(0x0E, s3)
    return new_state


#Block Encryption & Decryption

def encrypt_block(block: bytes, round_keys: list[list[list[int]]]) -> bytes:
    if len(block) != 16:
        raise ValueError(f"Block must be exactly 16 bytes, got {len(block)} bytes.")

    state = bytes_to_state(block)

    #Initial round
    state = add_round_key(state, round_keys[0])

    #Rounds 1 - 9
    for r in range(1, 10):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[r])

    #Final round (no MixColumns)
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[10])

    return state_to_bytes(state)


def decrypt_block(block: bytes, round_keys: list[list[list[int]]]) -> bytes:
    if len(block) != 16:
        raise ValueError(f"Block must be exactly 16 bytes, got {len(block)} bytes.")

    state = bytes_to_state(block)

    #Initial round (round 10 reverse)
    state = add_round_key(state, round_keys[10])

    #Rounds 9 - 1
    for r in range(9, 0, -1):
        state = inverse_shift_rows(state)
        state = inverse_sub_bytes(state)
        state = add_round_key(state, round_keys[r])
        state = inverse_mix_columns(state)

    #Round 10 (reverse of initial round)
    state = inverse_shift_rows(state)
    state = inverse_sub_bytes(state)
    state = add_round_key(state, round_keys[0])

    return state_to_bytes(state)

#PKCS#7 Padding & CBC Mode

def xor_bytes(b1: bytes, b2: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(b1, b2)) #xor sequences of equal length and return the result as sequence


def pad_pkcs7(data: bytes) -> bytes:
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len) #padding bytes added to end to make it a multiple of 16 bytes


def unpad_pkcs7(data: bytes) -> bytes:
    if not data or len(data) % 16 != 0:
        raise ValueError("Invalid padded data length.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16 or data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid PKCS#7 padding (corrupted ciphertext or wrong key).") 
    return data[:-pad_len] #validate and strip padding


TAG_LEN = 32  # HMAC-SHA256 tag length in bytes


def derive_keys(master_key: bytes) -> tuple[bytes, bytes]:
    """Derive separate 16-byte AES key and 32-byte HMAC key from session key K0."""
    if len(master_key) != 16:
        raise ValueError(f"Expected 16-byte session key, got {len(master_key)} bytes.")
    enc_key = sha256(b"enc" + master_key)[:16]
    mac_key = sha256(b"mac" + master_key)
    return enc_key, mac_key


# ---------- Authenticated AES-128-CBC (Encrypt-then-MAC) ----------

def encrypt_message(plaintext: str, key: bytes, aad: bytes = b"") -> str:
    """Encrypt-then-MAC: IV (16 B) || Ciphertext (N * 16 B) || HMAC-SHA256 Tag (32 B)."""
    enc_key, mac_key = derive_keys(key)
    round_keys = expand_key(enc_key)
    raw_bytes = text_to_bytes(plaintext)
    padded_data = pad_pkcs7(raw_bytes)

    iv = os.urandom(16)
    prev_block = iv
    ciphertext_blocks = []

    for i in range(0, len(padded_data), 16):
        block = padded_data[i:i + 16]
        xored_block = xor_bytes(block, prev_block)
        encrypted_block = encrypt_block(xored_block, round_keys)
        ciphertext_blocks.append(encrypted_block)
        prev_block = encrypted_block

    iv_and_ct = iv + b"".join(ciphertext_blocks)
    tag = hmac_sha256(mac_key, aad + iv_and_ct)
    return bytes_to_hex(iv_and_ct + tag)


def decrypt_message(cipher_hex: str, key: bytes, aad: bytes = b"") -> str:
    """Verify HMAC-SHA256 BEFORE decrypting or unpadding."""
    enc_key, mac_key = derive_keys(key)
    full_payload = hex_to_bytes(cipher_hex)

    # Minimum valid size: 16 (IV) + 16 (1 block) + 32 (HMAC tag) = 64 bytes
    if len(full_payload) < 32 + TAG_LEN or (len(full_payload) - TAG_LEN) % 16 != 0:
        raise ValueError("Invalid ciphertext length.")

    iv_and_ct = full_payload[:-TAG_LEN]
    received_tag = full_payload[-TAG_LEN:]

    # 1. Verify integrity first
    expected_tag = hmac_sha256(mac_key, aad + iv_and_ct)
    if not constant_time_equal(received_tag, expected_tag):
        raise ValueError("HMAC verification failed: message was tampered with or key is wrong.")

    # 2. Safe to decrypt and unpad
    iv = iv_and_ct[:16]
    ciphertext = iv_and_ct[16:]
    round_keys = expand_key(enc_key)

    prev_block = iv
    decrypted_blocks = []

    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i + 16]
        decrypted_block = decrypt_block(block, round_keys)
        plaintext_block = xor_bytes(decrypted_block, prev_block)
        decrypted_blocks.append(plaintext_block)
        prev_block = block

    unpadded_data = unpad_pkcs7(b"".join(decrypted_blocks))
    return bytes_to_text(unpadded_data)



if __name__ == "__main__":
    # Verify AES-128 NIST vector
    nist_key = hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c")
    nist_pt = hex_to_bytes("3243f6a8885a308d313198a2e0370734")
    nist_ct = hex_to_bytes("3925841d02dc09fbdc118597196a0b32")
    assert encrypt_block(nist_pt, expand_key(nist_key)) == nist_ct
    assert decrypt_block(nist_ct, expand_key(nist_key)) == nist_pt

    # Verify SHA-256 test vectors
    assert sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert sha256(b"").hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    print("[OK] Core AES-128 & SHA-256 vectors passed.\n")

    # Interactive test
    original_text = input("Enter a message to encrypt: ")
    k0 = generate_key()
    print(f"\nGenerated Key K0 (hex):  {bytes_to_hex(k0)}")

    encrypted_hex = encrypt_message(original_text, k0)
    print(f"Encrypted Payload (hex): {encrypted_hex}")

    decrypted_text = decrypt_message(encrypted_hex, k0)
    print(f"Decrypted Message:       {decrypted_text}")

    assert original_text == decrypted_text
    print("\n[SUCCESS] Decrypted output matches the original text!")

    # Tamper test: flip 1 bit in the IV/ciphertext
    tampered = bytearray(hex_to_bytes(encrypted_hex))
    tampered[0] ^= 0x01
    try:
        decrypt_message(bytes_to_hex(bytes(tampered)), k0)
        print("[ERROR] Tampered message was accepted!")
    except ValueError as err:
        print(f"[SUCCESS] Tampering blocked: {err}")