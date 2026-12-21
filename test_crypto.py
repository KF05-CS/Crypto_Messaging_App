import AES

key = AES.generate_key()
message = "hello, integrity test!"

payload_hex = AES.encrypt_message(message, key)
assert AES.decrypt_message(payload_hex, key) == message
print("[OK] Normal round-trip passed.")

raw = bytearray(AES.hex_to_bytes(payload_hex))

bad_iv = bytearray(raw)
bad_iv[0] ^= 0x01
try:
    AES.decrypt_message(AES.bytes_to_hex(bytes(bad_iv)), key)
    raise AssertionError("Tampered IV was accepted!")
except ValueError:
    print("[OK] Tampered IV rejected.")

bad_ct = bytearray(raw)
bad_ct[16] ^= 0x01
try:
    AES.decrypt_message(AES.bytes_to_hex(bytes(bad_ct)), key)
    raise AssertionError("Tampered ciphertext was accepted!")
except ValueError:
    print("[OK] Tampered ciphertext rejected.")

bad_tag = bytearray(raw)
bad_tag[-1] ^= 0x01
try:
    AES.decrypt_message(AES.bytes_to_hex(bytes(bad_tag)), key)
    raise AssertionError("Tampered HMAC tag was accepted!")
except ValueError:
    print("[OK] Tampered HMAC tag rejected.")

try:
    AES.decrypt_message(AES.bytes_to_hex(bytes(raw[:-1])), key)
    raise AssertionError("Truncated payload was accepted!")
except ValueError:
    print("[OK] Truncated payload rejected.")

wrong_key = AES.generate_key()
try:
    AES.decrypt_message(payload_hex, wrong_key)
    raise AssertionError("Wrong key was accepted!")
except ValueError:
    print("[OK] Wrong key rejected.")

print("\nAll checks passed!")