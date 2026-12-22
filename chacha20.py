"""Pure-Python implementation of ChaCha20 (RFC 8439)."""

from __future__ import annotations

import secrets
import struct

_CONSTANTS = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)  # "expand 32-byte k"


def _rotl32(v: int, c: int) -> int:
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 16)

    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 12)

    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 8)

    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """Generate a single 64-byte ChaCha20 keystream block."""
    if len(key) != 32:
        raise ValueError("ChaCha20 key must be exactly 32 bytes (256 bits).")
    if len(nonce) != 12:
        raise ValueError("ChaCha20 nonce must be exactly 12 bytes (96 bits).")
    if not (0 <= counter <= 0xFFFFFFFF):
        raise ValueError("ChaCha20 counter must fit in an unsigned 32-bit integer.")

    key_words = struct.unpack("<8I", key)
    nonce_words = struct.unpack("<3I", nonce)
    initial = [
        *_CONSTANTS,
        *key_words,
        counter & 0xFFFFFFFF,
        *nonce_words,
    ]
    working = initial.copy()

    for _ in range(10):
        # Column rounds
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        # Diagonal rounds
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)

    out_words = [(working[i] + initial[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out_words)


def generate_key() -> bytes:
    """Generate a random 32-byte (256-bit) ChaCha20 key."""
    return secrets.token_bytes(32)


def generate_nonce() -> bytes:
    """Generate a random 12-byte (96-bit) ChaCha20 nonce."""
    return secrets.token_bytes(12)


def crypt(data: bytes, key: bytes, nonce: bytes, counter: int = 1) -> bytes:
    """Encrypt or decrypt `data` with ChaCha20 (RFC 8439)."""
    out = bytearray(len(data))
    block_count = (len(data) + 63) // 64
    for idx in range(block_count):
        keystream = chacha20_block(key, (counter + idx) & 0xFFFFFFFF, nonce)
        start = idx * 64
        chunk = data[start : start + 64]
        for j, b in enumerate(chunk):
            out[start + j] = b ^ keystream[j]
    return bytes(out)


def encrypt(plaintext: bytes, key: bytes, nonce: bytes, counter: int = 1) -> bytes:
    """Encrypt `plaintext` using ChaCha20."""
    return crypt(plaintext, key, nonce, counter=counter)


def decrypt(ciphertext: bytes, key: bytes, nonce: bytes, counter: int = 1) -> bytes:
    """Decrypt `ciphertext` using ChaCha20."""
    return crypt(ciphertext, key, nonce, counter=counter)


def _self_test() -> None:
    # RFC 8439 Section 2.4.2 test vector
    key = bytes(range(0x00, 0x20))
    nonce = bytes.fromhex("000000000000004a00000000")
    counter = 1
    pt = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you "
        b"only one tip for the future, sunscreen would be it."
    )
    expected = bytes.fromhex(
        "6e2e359a2568f98041ba0728dd0d6981"
        "e97e7aec1d4360c20a27afccfd9fae0b"
        "f91b65c5524733ab8f593dabcd62b357"
        "1639d624e65152ab8f530c359f0861d8"
        "07ca0dbf500d6a6156a38e088a22b65e"
        "52bc514d16ccf806818ce91ab7793736"
        "5af90bbf74a35be6b40b8eedf2785e42"
        "874d"
    )
    ct = encrypt(pt, key, nonce, counter=counter)
    assert ct == expected, f"ChaCha20 RFC 8439 mismatch:\n{ct.hex()}\n!=\n{expected.hex()}"
    assert decrypt(ct, key, nonce, counter=counter) == pt, "ChaCha20 roundtrip failed"
    print("ChaCha20 self-test passed.")


if __name__ == "__main__":
    _self_test()
