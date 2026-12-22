"""Pure-Python implementation of SHA-1 (FIPS 180-4)."""

from __future__ import annotations

import struct
from typing import Union

_INITIAL_H = (
    0x67452301,
    0xEFCDAB89,
    0x98BADCFE,
    0x10325476,
    0xC3D2E1F0,
)


def _rotl32(value: int, bits: int) -> int:
    """Rotate a 32-bit integer left by `bits` positions."""
    return ((value << bits) | (value >> (32 - bits))) & 0xFFFFFFFF


def _pad_message(data: bytes) -> bytes:
    """Apply FIPS 180-4 padding to a byte message."""
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0x00)
    padded.extend(struct.pack(">Q", bit_len))
    return bytes(padded)


def sha1_bytes(data: Union[bytes, bytearray, str]) -> bytes:
    """Compute the 20-byte SHA-1 digest of `data`."""
    if isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = bytes(data)

    padded = _pad_message(raw)
    h0, h1, h2, h3, h4 = _INITIAL_H

    for offset in range(0, len(padded), 64):
        block = padded[offset : offset + 64]
        w = list(struct.unpack(">16I", block))
        for i in range(16, 80):
            w.append(_rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1))

        a, b, c, d, e = h0, h1, h2, h3, h4

        for i in range(80):
            if i < 20:
                f = (b & c) | ((~b) & d)
                k = 0x5A827999
            elif i < 40:
                f = b ^ c ^ d
                k = 0x6ED9EBA1
            elif i < 60:
                f = (b & c) | (b & d) | (c & d)
                k = 0x8F1BBCDC
            else:
                f = b ^ c ^ d
                k = 0xCA62C1D6

            temp = (_rotl32(a, 5) + f + e + k + w[i]) & 0xFFFFFFFF
            e = d
            d = c
            c = _rotl32(b, 30)
            b = a
            a = temp

        h0 = (h0 + a) & 0xFFFFFFFF
        h1 = (h1 + b) & 0xFFFFFFFF
        h2 = (h2 + c) & 0xFFFFFFFF
        h3 = (h3 + d) & 0xFFFFFFFF
        h4 = (h4 + e) & 0xFFFFFFFF

    return struct.pack(">5I", h0, h1, h2, h3, h4)


def sha1_hex(data: Union[bytes, bytearray, str], uppercase: bool = False) -> str:
    """Compute the 40-character hexadecimal SHA-1 digest of `data`."""
    digest = sha1_bytes(data).hex()
    return digest.upper() if uppercase else digest


def sha1_verify(data: Union[bytes, bytearray, str], expected_hex: str) -> bool:
    """Verify `data` against an expected hexadecimal SHA-1 digest."""
    cleaned = expected_hex.strip().lower().replace(" ", "")
    return sha1_hex(data) == cleaned


def _self_test() -> None:
    vectors = {
        b"": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        b"abc": "a9993e364706816aba3e25717850c26c9cd0d89d",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq": (
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        ),
    }
    for msg, expected in vectors.items():
        actual = sha1_hex(msg)
        assert actual == expected, f"SHA-1 mismatch for {msg!r}: {actual} != {expected}"
    print("SHA-1 self-test passed.")


if __name__ == "__main__":
    _self_test()
