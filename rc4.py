"""Pure-Python implementation of the RC4 (ARC4) stream cipher."""

from __future__ import annotations

import secrets


def _ksa(key: bytes) -> list[int]:
    """Key Scheduling Algorithm (KSA) initializing the 256-byte S-box."""
    if not (1 <= len(key) <= 256):
        raise ValueError("RC4 key length must be between 1 and 256 bytes.")
    s = list(range(256))
    j = 0
    key_len = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % key_len]) & 0xFF
        s[i], s[j] = s[j], s[i]
    return s


def _prga(s: list[int], length: int, drop_n: int = 0) -> bytes:
    """Pseudo-Random Generation Algorithm (PRGA) producing `length` keystream bytes."""
    if drop_n < 0:
        raise ValueError("drop_n must be >= 0.")
    i = 0
    j = 0
    for _ in range(drop_n):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]

    out = bytearray(length)
    for k in range(length):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[k] = s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def generate_key(length: int = 16) -> bytes:
    """Generate a random RC4 key of `length` bytes (default 128-bit / 16 bytes)."""
    if not (1 <= length <= 256):
        raise ValueError("RC4 key length must be between 1 and 256 bytes.")
    return secrets.token_bytes(length)


def crypt(data: bytes, key: bytes, drop_n: int = 0) -> bytes:
    """Encrypt or decrypt `data` using RC4 (XOR with PRGA keystream)."""
    s = _ksa(key)
    keystream = _prga(s, len(data), drop_n=drop_n)
    return bytes(d ^ k for d, k in zip(data, keystream))


def encrypt(plaintext: bytes, key: bytes, drop_n: int = 0) -> bytes:
    """Encrypt `plaintext` using RC4."""
    return crypt(plaintext, key, drop_n=drop_n)


def decrypt(ciphertext: bytes, key: bytes, drop_n: int = 0) -> bytes:
    """Decrypt `ciphertext` using RC4."""
    return crypt(ciphertext, key, drop_n=drop_n)


def _self_test() -> None:
    vectors = [
        (b"Key", b"Plaintext", "bbf316e8d940af0ad3"),
        (b"Wiki", b"pedia", "1021bf0420"),
        (b"Secret", b"Attack at dawn", "45a01f645fc35b383552544b9bf5"),
    ]
    for key, pt, expected_hex in vectors:
        ct = encrypt(pt, key)
        assert ct.hex() == expected_hex, f"RC4 mismatch: {ct.hex()} != {expected_hex}"
        assert decrypt(ct, key) == pt, "RC4 roundtrip failed"
    print("RC4 self-test passed.")


if __name__ == "__main__":
    _self_test()
