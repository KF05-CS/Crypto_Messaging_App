import os

#from altair import Step

# Step 1: AES-128 Constants and Lookup Tables

# Forward Substitution Box (16x16 flattened to 256 bytes)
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

# Inverse Substitution Box (for decryption)
INV_S_BOX = (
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

# Round Constants for 10 rounds of AES-128 Key Expansion
RCON = (
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36
)
# Step 2: Galois Field GF(2^8) Multiplication

def gmul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11B)."""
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
# Step 3: AES-128 Key Generation and Expansion

def generate_key() -> bytes:
    """Generate a cryptographically secure random 16-byte (128-bit) AES key (K0)."""
    return os.urandom(16)

def rot_word(word: list[int]) -> list[int]:
    """Cyclic left shift on a 4-byte word: [b0, b1, b2, b3] -> [b1, b2, b3, b0]."""
    return word[1:] + word[:1]


def sub_word(word: list[int]) -> list[int]:
    """Apply S_BOX substitution to each byte of a 4-byte word."""
    return [S_BOX[b] for b in word]


def xor_words(w1: list[int], w2: list[int]) -> list[int]:
    """XOR two 4-byte words together."""
    return [a ^ b for a, b in zip(w1, w2)]


def expand_key(key: bytes) -> list[list[list[int]]]:
    """
    Expand a 16-byte (128-bit) key into 11 round keys.
    Each round key is returned as a list of four 4-byte columns:
    round_keys[round_idx][col][row]
    """
    if len(key) != 16:
        raise ValueError(f"AES-128 requires a 16-byte key, got {len(key)} bytes.")

    # Step 1: Load the initial 4 words (16 bytes) from the master key
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]

    # Step 2: Expand to 44 words total (11 round keys * 4 words each)
    for i in range(4, 44):
        temp = words[i - 1]
        if i % 4 == 0:
            temp = sub_word(rot_word(temp))
            temp[0] ^= RCON[(i // 4) - 1]
        words.append(xor_words(words[i - 4], temp))

    # Step 3: Group into 11 round keys, each containing 4 columns of 4 bytes
    round_keys = [words[i:i + 4] for i in range(0, 44, 4)]
    return round_keys

# Step 4: State Helpers & Core Round Transformations

# String <-> Bytes <-> Hex Helpers

def text_to_bytes(text: str) -> bytes:
    """Convert a UTF-8 text message into raw bytes for encryption."""
    return text.encode("utf-8")


def bytes_to_text(data: bytes) -> str:
    """Convert decrypted raw bytes back into a UTF-8 text message."""
    return data.decode("utf-8")


def bytes_to_hex(data: bytes) -> str:
    """Convert raw bytes into a hexadecimal string (useful for HTTP transmission or display)."""
    return data.hex()


def hex_to_bytes(hex_str: str) -> bytes:
    """Convert a hexadecimal string back into raw bytes."""
    return bytes.fromhex(hex_str)

def bytes_to_state(block: bytes) -> list[list[int]]:
    """Convert a 16-byte block into a 4x4 column-major state matrix: state[col][row]."""
    return [list(block[i:i + 4]) for i in range(0, 16, 4)]


def state_to_bytes(state: list[list[int]]) -> bytes:
    """Flatten a 4x4 column-major state matrix back into 16 bytes."""
    return bytes(b for col in state for b in col)


# 1. AddRoundKey (its own inverse since XOR is reversible)
def add_round_key(state: list[list[int]], round_key: list[list[int]]) -> list[list[int]]:
    """XOR every byte in the state with the corresponding byte in the round key."""
    return [
        [state[col][row] ^ round_key[col][row] for row in range(4)]
        for col in range(4)
    ]


# 2. SubBytes & InvSubBytes
def sub_bytes(state: list[list[int]]) -> list[list[int]]:
    """Substitute each byte in the state using the forward S-Box."""
    return [[S_BOX[state[col][row]] for row in range(4)] for col in range(4)]


def inv_sub_bytes(state: list[list[int]]) -> list[list[int]]:
    """Substitute each byte in the state using the inverse S-Box."""
    return [[INV_S_BOX[state[col][row]] for row in range(4)] for col in range(4)]


# 3. ShiftRows & InvShiftRows
def shift_rows(state: list[list[int]]) -> list[list[int]]:
    """Cyclically shift row r to the left by r positions."""
    new_state = [[0] * 4 for _ in range(4)]
    for row in range(4):
        for col in range(4):
            new_state[col][row] = state[(col + row) % 4][row]
    return new_state


def inv_shift_rows(state: list[list[int]]) -> list[list[int]]:
    """Cyclically shift row r to the right by r positions."""
    new_state = [[0] * 4 for _ in range(4)]
    for row in range(4):
        for col in range(4):
            new_state[col][row] = state[(col - row) % 4][row]
    return new_state


# 4. MixColumns & InvMixColumns
def mix_columns(state: list[list[int]]) -> list[list[int]]:
    """Mix each 4-byte column using GF(2^8) matrix multiplication."""
    new_state = [[0] * 4 for _ in range(4)]
    for col in range(4):
        s0, s1, s2, s3 = state[col]
        new_state[col][0] = gmul(0x02, s0) ^ gmul(0x03, s1) ^ s2 ^ s3
        new_state[col][1] = s0 ^ gmul(0x02, s1) ^ gmul(0x03, s2) ^ s3
        new_state[col][2] = s0 ^ s1 ^ gmul(0x02, s2) ^ gmul(0x03, s3)
        new_state[col][3] = gmul(0x03, s0) ^ s1 ^ s2 ^ gmul(0x02, s3)
    return new_state


def inv_mix_columns(state: list[list[int]]) -> list[list[int]]:
    """Reverse MixColumns using the inverse GF(2^8) matrix."""
    new_state = [[0] * 4 for _ in range(4)]
    for col in range(4):
        s0, s1, s2, s3 = state[col]
        new_state[col][0] = gmul(0x0E, s0) ^ gmul(0x0B, s1) ^ gmul(0x0D, s2) ^ gmul(0x09, s3)
        new_state[col][1] = gmul(0x09, s0) ^ gmul(0x0E, s1) ^ gmul(0x0B, s2) ^ gmul(0x0D, s3)
        new_state[col][2] = gmul(0x0D, s0) ^ gmul(0x09, s1) ^ gmul(0x0E, s2) ^ gmul(0x0B, s3)
        new_state[col][3] = gmul(0x0B, s0) ^ gmul(0x0D, s1) ^ gmul(0x09, s2) ^ gmul(0x0E, s3)
    return new_state


# aes.py - Step 5: Single 16-Byte Block Encryption & Decryption

def encrypt_block(block: bytes, round_keys: list[list[list[int]]]) -> bytes:
    """Encrypt a single 16-byte block using pre-expanded AES-128 round keys."""
    if len(block) != 16:
        raise ValueError(f"Block must be exactly 16 bytes, got {len(block)} bytes.")

    state = bytes_to_state(block)

    # Initial round
    state = add_round_key(state, round_keys[0])

    # Rounds 1 to 9
    for r in range(1, 10):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[r])

    # Final round (round 10 - no MixColumns)
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[10])

    return state_to_bytes(state)


def decrypt_block(block: bytes, round_keys: list[list[list[int]]]) -> bytes:
    """Decrypt a single 16-byte block using pre-expanded AES-128 round keys."""
    if len(block) != 16:
        raise ValueError(f"Block must be exactly 16 bytes, got {len(block)} bytes.")

    state = bytes_to_state(block)

    # Initial round (reverse of round 10)
    state = add_round_key(state, round_keys[10])

    # Rounds 9 down to 1
    for r in range(9, 0, -1):
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = add_round_key(state, round_keys[r])
        state = inv_mix_columns(state)

    # Final round (reverse of initial round)
    state = inv_shift_rows(state)
    state = inv_sub_bytes(state)
    state = add_round_key(state, round_keys[0])

    return state_to_bytes(state)

#Step 6: PKCS#7 Padding & CBC Mode for Arbitrary-Length Messages

def xor_bytes(b1: bytes, b2: bytes) -> bytes:
    """XOR two equal-length byte sequences."""
    return bytes(a ^ b for a, b in zip(b1, b2))


def pad_pkcs7(data: bytes) -> bytes:
    """Pad data to a multiple of 16 bytes using PKCS#7."""
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len] * pad_len)


def unpad_pkcs7(data: bytes) -> bytes:
    """Validate and strip PKCS#7 padding."""
    if not data or len(data) % 16 != 0:
        raise ValueError("Invalid padded data length.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16 or data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid PKCS#7 padding (corrupted ciphertext or wrong key).")
    return data[:-pad_len]


def encrypt_message(plaintext: str, key: bytes) -> str:
    """
    Encrypt a UTF-8 string using AES-128-CBC and return a hex string (IV + Ciphertext).
    """
    round_keys = expand_key(key)
    raw_bytes = text_to_bytes(plaintext)
    padded_data = pad_pkcs7(raw_bytes)

    # Generate a random 16-byte Initialization Vector (IV)
    iv = os.urandom(16)
    prev_block = iv
    ciphertext_blocks = []

    for i in range(0, len(padded_data), 16):
        block = padded_data[i:i + 16]
        xored_block = xor_bytes(block, prev_block)
        encrypted_block = encrypt_block(xored_block, round_keys)
        ciphertext_blocks.append(encrypted_block)
        prev_block = encrypted_block

    # Prepend IV so the receiver can extract it for decryption
    full_payload = iv + b"".join(ciphertext_blocks)
    return bytes_to_hex(full_payload)


def decrypt_message(cipher_hex: str, key: bytes) -> str:
    """
    Decrypt a hex string (IV + Ciphertext) using AES-128-CBC and return the UTF-8 string.
    """
    round_keys = expand_key(key)
    full_payload = hex_to_bytes(cipher_hex)

    if len(full_payload) < 32 or len(full_payload) % 16 != 0:
        raise ValueError("Invalid ciphertext length.")

    # Extract the 16-byte IV and the encrypted blocks
    iv = full_payload[:16]
    ciphertext = full_payload[16:]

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
    # 1. Run silent self-checks on math & NIST test vector first
    nist_key = hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c")
    nist_pt = hex_to_bytes("3243f6a8885a308d313198a2e0370734")
    nist_ct = hex_to_bytes("3925841d02dc09fbdc118597196a0b32")
    assert encrypt_block(nist_pt, expand_key(nist_key)) == nist_ct
    assert decrypt_block(nist_ct, expand_key(nist_key)) == nist_pt
    print("[OK] Core AES-128 math & NIST FIPS-197 vector passed.\n")

    # 2. Interactive test with your own text
    original_text = input("Enter a message to encrypt: ")

    # Generate random 128-bit session key (K0)
    k0 = generate_key()
    print(f"\nGenerated Key K0 (hex): {bytes_to_hex(k0)}")

    # Encrypt string -> hex
    encrypted_hex = encrypt_message(original_text, k0)
    print(f"Encrypted Payload (hex): {encrypted_hex}")

    # Decrypt hex -> string
    decrypted_text = decrypt_message(encrypted_hex, k0)
    print(f"Decrypted Message:       {decrypted_text}")

    # Verify match
    if original_text == decrypted_text:
        print("\n[SUCCESS] Decrypted output matches the original text!")
    else:
        print("\n[ERROR] Output did not match!")