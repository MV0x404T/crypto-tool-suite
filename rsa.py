"""Pure-Python implementation of RSA (PKCS#1 v1.5, OAEP-SHA256/SHA1, Raw) with PEM & Hex keys."""

from __future__ import annotations

import base64
import math
import secrets
import struct
from dataclasses import dataclass
from typing import Callable, Tuple

from sha1 import sha1_bytes

# Small primes for rapid candidate filtering before Miller-Rabin
_SMALL_PRIMES = (
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
    79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157,
    163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239,
    241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331,
    337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509,
    521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613,
)

# Pure-Python SHA-256 constants (FIPS 180-4) for OAEP (SHA-256)
_SHA256_H = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

_SHA256_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _sha256_bytes(data: bytes) -> bytes:
    """Pure-Python SHA-256 digest used for RSA-OAEP (SHA-256)."""
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while len(padded) % 64 != 56:
        padded.append(0x00)
    padded.extend(struct.pack(">Q", bit_len))

    h = list(_SHA256_H)
    for offset in range(0, len(padded), 64):
        w = list(struct.unpack(">16I", padded[offset : offset + 64]))
        for i in range(16, 64):
            s0 = _rotr32(w[i - 15], 7) ^ _rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = _rotr32(w[i - 2], 17) ^ _rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)

        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            s1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (hh + s1 + ch + _SHA256_K[i] + w[i]) & 0xFFFFFFFF
            s0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (s0 + maj) & 0xFFFFFFFF

            hh = g
            g = f
            f = e
            e = (d + temp1) & 0xFFFFFFFF
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & 0xFFFFFFFF

        for idx, val in enumerate((a, b, c, d, e, f, g, hh)):
            h[idx] = (h[idx] + val) & 0xFFFFFFFF

    return struct.pack(">8I", *h)


@dataclass
class RSAPublicKey:
    n: int
    e: int

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()

    @property
    def byte_length(self) -> int:
        return (self.bit_length + 7) // 8

    def to_pem(self) -> str:
        """Encode as PKCS#8 SubjectPublicKeyInfo PEM (`-----BEGIN PUBLIC KEY-----`)."""
        rsa_pub_seq = _der_seq(_der_int(self.n), _der_int(self.e))
        # OID 1.2.840.113549.1.1.1 (rsaEncryption) + NULL
        alg_id = _der_seq(
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01",
            b"\x05\x00",
        )
        bit_str = _der_tag(0x03, b"\x00" + rsa_pub_seq)
        spki = _der_seq(alg_id, bit_str)
        return _wrap_pem("PUBLIC KEY", spki)

    def to_hex(self) -> str:
        """Encode as readable Hex parameters `n` and `e`."""
        return f"n={hex(self.n)[2:]}\ne={hex(self.e)[2:]}"


@dataclass
class RSAPrivateKey:
    n: int
    e: int
    d: int
    p: int = 0
    q: int = 0

    @property
    def bit_length(self) -> int:
        return self.n.bit_length()

    @property
    def byte_length(self) -> int:
        return (self.bit_length + 7) // 8

    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(n=self.n, e=self.e)

    def to_pem(self) -> str:
        """Encode as PKCS#1 RSAPrivateKey PEM (`-----BEGIN RSA PRIVATE KEY-----`)."""
        dp = self.d % (self.p - 1) if self.p > 1 else 0
        dq = self.d % (self.q - 1) if self.q > 1 else 0
        qinv = pow(self.q, -1, self.p) if (self.p > 1 and self.q > 1) else 0
        seq = _der_seq(
            _der_int(0),
            _der_int(self.n),
            _der_int(self.e),
            _der_int(self.d),
            _der_int(self.p),
            _der_int(self.q),
            _der_int(dp),
            _der_int(dq),
            _der_int(qinv),
        )
        return _wrap_pem("RSA PRIVATE KEY", seq)

    def to_hex(self) -> str:
        """Encode as readable Hex parameters `n`, `e`, `d`."""
        return f"n={hex(self.n)[2:]}\ne={hex(self.e)[2:]}\nd={hex(self.d)[2:]}"


# --- Minimal Pure-Python ASN.1 DER helpers for real PEM support ---

def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der_tag(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_seq(*items: bytes) -> bytes:
    return _der_tag(0x30, b"".join(items))


def _der_int(value: int) -> bytes:
    if value == 0:
        return _der_tag(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tag(0x02, raw)


def _wrap_pem(label: str, der: bytes) -> str:
    b64 = base64.encodebytes(der).decode("ascii").replace("\n", "")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----"


def _der_read_tlv(data: bytes, offset: int = 0) -> Tuple[int, bytes, int]:
    tag = data[offset]
    offset += 1
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes
    value = data[offset : offset + length]
    return tag, value, offset + length


def _der_parse_ints(seq_bytes: bytes) -> list[int]:
    ints: list[int] = []
    pos = 0
    while pos < len(seq_bytes):
        tag, val, pos = _der_read_tlv(seq_bytes, pos)
        if tag != 0x02:
            raise ValueError("Expected ASN.1 INTEGER in RSA key structure.")
        ints.append(int.from_bytes(val, "big"))
    return ints


def parse_public_key(key_text: str) -> RSAPublicKey:
    """Parse an RSA public key from PEM (SPKI or PKCS#1) or Hex (`n=...\\ne=...`)."""
    cleaned = key_text.strip()
    if "BEGIN PUBLIC KEY" in cleaned:
        b64 = "".join(
            line for line in cleaned.splitlines() if not line.startswith("-----")
        )
        der = base64.b64decode(b64)
        tag, spki_val, _ = _der_read_tlv(der, 0)
        if tag != 0x30:
            raise ValueError("Invalid SubjectPublicKeyInfo PEM.")
        _, _, pos = _der_read_tlv(spki_val, 0)  # AlgorithmIdentifier
        tag_bs, bit_val, _ = _der_read_tlv(spki_val, pos)
        if tag_bs != 0x03 or len(bit_val) < 2:
            raise ValueError("Invalid BIT STRING in public key PEM.")
        tag_rsa, rsa_seq, _ = _der_read_tlv(bit_val[1:], 0)
        if tag_rsa != 0x30:
            raise ValueError("Invalid RSAPublicKey inside PEM.")
        ints = _der_parse_ints(rsa_seq)
        return RSAPublicKey(n=ints[0], e=ints[1])

    if "BEGIN RSA PUBLIC KEY" in cleaned:
        b64 = "".join(
            line for line in cleaned.splitlines() if not line.startswith("-----")
        )
        der = base64.b64decode(b64)
        tag, rsa_seq, _ = _der_read_tlv(der, 0)
        if tag != 0x30:
            raise ValueError("Invalid PKCS#1 public key PEM.")
        ints = _der_parse_ints(rsa_seq)
        return RSAPublicKey(n=ints[0], e=ints[1])

    # Hex key-value or comma/whitespace separated `n`, `e`
    kv: dict[str, int] = {}
    for line in cleaned.splitlines():
        line = line.strip()
        if not line:
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip().lower()] = int(v.strip().removeprefix("0x"), 16)
    if "n" in kv and "e" in kv:
        return RSAPublicKey(n=kv["n"], e=kv["e"])

    parts = [p.strip() for p in cleaned.replace(",", " ").split() if p.strip()]
    if len(parts) == 2:
        n_val = int(parts[0].removeprefix("0x"), 16)
        e_val = int(parts[1].removeprefix("0x"), 16)
        return RSAPublicKey(n=n_val, e=e_val)

    raise ValueError("Could not parse RSA public key. Provide PEM or Hex (`n=...` and `e=...`).")


def parse_private_key(key_text: str) -> RSAPrivateKey:
    """Parse an RSA private key from PKCS#1/PKCS#8 PEM or Hex (`n=...\\ne=...\\nd=...`)."""
    cleaned = key_text.strip()
    if "BEGIN RSA PRIVATE KEY" in cleaned:
        b64 = "".join(
            line for line in cleaned.splitlines() if not line.startswith("-----")
        )
        der = base64.b64decode(b64)
        tag, seq_val, _ = _der_read_tlv(der, 0)
        if tag != 0x30:
            raise ValueError("Invalid PKCS#1 private key PEM.")
        ints = _der_parse_ints(seq_val)
        if len(ints) < 4:
            raise ValueError("Incomplete PKCS#1 private key.")
        p = ints[4] if len(ints) > 4 else 0
        q = ints[5] if len(ints) > 5 else 0
        return RSAPrivateKey(n=ints[1], e=ints[2], d=ints[3], p=p, q=q)

    if "BEGIN PRIVATE KEY" in cleaned:
        b64 = "".join(
            line for line in cleaned.splitlines() if not line.startswith("-----")
        )
        der = base64.b64decode(b64)
        tag, pkcs8_seq, _ = _der_read_tlv(der, 0)
        if tag != 0x30:
            raise ValueError("Invalid PKCS#8 private key PEM.")
        _, _, pos = _der_read_tlv(pkcs8_seq, 0)  # version
        _, _, pos = _der_read_tlv(pkcs8_seq, pos)  # AlgorithmIdentifier
        tag_oct, oct_val, _ = _der_read_tlv(pkcs8_seq, pos)
        if tag_oct != 0x04:
            raise ValueError("Invalid PKCS#8 OCTET STRING.")
        _, rsa_seq, _ = _der_read_tlv(oct_val, 0)
        ints = _der_parse_ints(rsa_seq)
        p = ints[4] if len(ints) > 4 else 0
        q = ints[5] if len(ints) > 5 else 0
        return RSAPrivateKey(n=ints[1], e=ints[2], d=ints[3], p=p, q=q)

    kv: dict[str, int] = {}
    for line in cleaned.splitlines():
        line = line.strip()
        if not line:
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip().lower()] = int(v.strip().removeprefix("0x"), 16)
    if "n" in kv and "d" in kv:
        return RSAPrivateKey(n=kv["n"], e=kv.get("e", 65537), d=kv["d"])

    parts = [p.strip() for p in cleaned.replace(",", " ").split() if p.strip()]
    if len(parts) in (2, 3):
        n_val = int(parts[0].removeprefix("0x"), 16)
        if len(parts) == 2:
            d_val = int(parts[1].removeprefix("0x"), 16)
            return RSAPrivateKey(n=n_val, e=65537, d=d_val)
        e_val = int(parts[1].removeprefix("0x"), 16)
        d_val = int(parts[2].removeprefix("0x"), 16)
        return RSAPrivateKey(n=n_val, e=e_val, d=d_val)

    raise ValueError("Could not parse RSA private key. Provide PEM or Hex (`n=...` and `d=...`).")


# --- Prime generation & Keygen ---

def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False

    d = n - 1
    r = 0
    while (d & 1) == 0:
        d >>= 1
        r += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(candidate):
            return candidate


def generate_keypair(bits: int = 2048, e: int = 65537) -> Tuple[RSAPublicKey, RSAPrivateKey]:
    """Generate an RSA keypair of `bits` bits."""
    if bits < 512:
        raise ValueError("RSA key size must be at least 512 bits.")
    half = bits // 2
    other = bits - half
    while True:
        p = _generate_prime(half)
        q = _generate_prime(other)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            n = p * q
            if n.bit_length() == bits:
                d = pow(e, -1, phi)
                return RSAPublicKey(n=n, e=e), RSAPrivateKey(n=n, e=e, d=d, p=p, q=q)


# --- Padding schemes (RFC 8017) ---

def _mgf1(seed: bytes, mask_len: int, hash_fn: Callable[[bytes], bytes]) -> bytes:
    t = bytearray()
    counter = 0
    while len(t) < mask_len:
        c_bytes = struct.pack(">I", counter)
        t.extend(hash_fn(seed + c_bytes))
        counter += 1
    return bytes(t[:mask_len])


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _oaep_encode(msg: bytes, k: int, hash_fn: Callable[[bytes], bytes]) -> bytes:
    h_len = len(hash_fn(b""))
    max_len = k - 2 * h_len - 2
    if len(msg) > max_len:
        raise ValueError(
            f"Plaintext too long for RSA-OAEP ({len(msg)} bytes > max {max_len} bytes for {k * 8}-bit key)."
        )
    l_hash = hash_fn(b"")
    ps = b"\x00" * (k - len(msg) - 2 * h_len - 2)
    db = l_hash + ps + b"\x01" + msg
    seed = secrets.token_bytes(h_len)
    db_mask = _mgf1(seed, k - h_len - 1, hash_fn)
    masked_db = _xor_bytes(db, db_mask)
    seed_mask = _mgf1(masked_db, h_len, hash_fn)
    masked_seed = _xor_bytes(seed, seed_mask)
    return b"\x00" + masked_seed + masked_db


def _oaep_decode(em: bytes, k: int, hash_fn: Callable[[bytes], bytes]) -> bytes:
    h_len = len(hash_fn(b""))
    if len(em) != k or k < 2 * h_len + 2:
        raise ValueError("RSA-OAEP decryption error: invalid block length.")
    y = em[0]
    masked_seed = em[1 : 1 + h_len]
    masked_db = em[1 + h_len :]
    seed_mask = _mgf1(masked_db, h_len, hash_fn)
    seed = _xor_bytes(masked_seed, seed_mask)
    db_mask = _mgf1(seed, k - h_len - 1, hash_fn)
    db = _xor_bytes(masked_db, db_mask)
    l_hash = hash_fn(b"")
    if y != 0 or db[:h_len] != l_hash:
        raise ValueError("RSA-OAEP decryption error (wrong key, padding scheme, or corrupted ciphertext).")
    idx = h_len
    while idx < len(db) and db[idx] == 0:
        idx += 1
    if idx >= len(db) or db[idx] != 1:
        raise ValueError("RSA-OAEP decryption error: malformed separator.")
    return db[idx + 1 :]


def _pkcs1_v15_encode(msg: bytes, k: int) -> bytes:
    max_len = k - 11
    if len(msg) > max_len:
        raise ValueError(
            f"Plaintext too long for PKCS#1 v1.5 ({len(msg)} bytes > max {max_len} bytes for {k * 8}-bit key)."
        )
    ps_len = k - len(msg) - 3
    ps = bytearray()
    while len(ps) < ps_len:
        b = secrets.randbelow(255) + 1  # Non-zero random padding bytes
        ps.append(b)
    return b"\x00\x02" + bytes(ps) + b"\x00" + msg


def _pkcs1_v15_decode(em: bytes, k: int) -> bytes:
    if len(em) != k or em[:2] != b"\x00\x02":
        raise ValueError("RSA PKCS#1 v1.5 decryption error: invalid header.")
    sep = em.find(b"\x00", 2)
    if sep < 10:
        raise ValueError("RSA PKCS#1 v1.5 decryption error: invalid padding.")
    return em[sep + 1 :]


def max_plaintext_bytes(key_bits: int, padding: str) -> int:
    """Return maximum plaintext byte length for a single RSA block."""
    k = (key_bits + 7) // 8
    pad = padding.upper()
    if "OAEP" in pad and "256" in pad:
        return max(0, k - 2 * 32 - 2)
    if "OAEP" in pad and "SHA-1" in pad:
        return max(0, k - 2 * 20 - 2)
    if "PKCS" in pad:
        return max(0, k - 11)
    return max(0, k - 1)


def encrypt(plaintext: bytes, public_key: RSAPublicKey, padding: str = "OAEP (SHA-256)") -> bytes:
    """Encrypt `plaintext` with `public_key` using the selected padding scheme."""
    k = public_key.byte_length
    pad = padding.upper()

    if "OAEP" in pad and "256" in pad:
        em = _oaep_encode(plaintext, k, _sha256_bytes)
    elif "OAEP" in pad and "SHA-1" in pad:
        em = _oaep_encode(plaintext, k, sha1_bytes)
    elif "PKCS" in pad:
        em = _pkcs1_v15_encode(plaintext, k)
    elif "RAW" in pad or "TEXTBOOK" in pad:
        m_int = int.from_bytes(plaintext, "big")
        if m_int >= public_key.n:
            raise ValueError("Raw RSA plaintext integer must be strictly smaller than modulus n.")
        c_int = pow(m_int, public_key.e, public_key.n)
        return c_int.to_bytes(k, "big")
    else:
        raise ValueError(f"Unsupported RSA padding scheme: {padding}")

    m_int = int.from_bytes(em, "big")
    c_int = pow(m_int, public_key.e, public_key.n)
    return c_int.to_bytes(k, "big")


def decrypt(ciphertext: bytes, private_key: RSAPrivateKey, padding: str = "OAEP (SHA-256)") -> bytes:
    """Decrypt `ciphertext` with `private_key` using the selected padding scheme."""
    k = private_key.byte_length
    if len(ciphertext) != k:
        raise ValueError(f"RSA ciphertext length ({len(ciphertext)} bytes) must equal key size ({k} bytes).")

    c_int = int.from_bytes(ciphertext, "big")
    if c_int >= private_key.n:
        raise ValueError("RSA ciphertext integer must be < modulus n.")

    m_int = pow(c_int, private_key.d, private_key.n)
    em = m_int.to_bytes(k, "big")
    pad = padding.upper()

    if "OAEP" in pad and "256" in pad:
        return _oaep_decode(em, k, _sha256_bytes)
    if "OAEP" in pad and "SHA-1" in pad:
        return _oaep_decode(em, k, sha1_bytes)
    if "PKCS" in pad:
        return _pkcs1_v15_decode(em, k)
    if "RAW" in pad or "TEXTBOOK" in pad:
        return em.lstrip(b"\x00") or b"\x00"
    raise ValueError(f"Unsupported RSA padding scheme: {padding}")


def _self_test() -> None:
    pub, priv = generate_keypair(bits=1024)
    pub_rt = parse_public_key(pub.to_pem())
    priv_rt = parse_private_key(priv.to_pem())
    assert pub_rt.n == pub.n and pub_rt.e == pub.e
    assert priv_rt.n == priv.n and priv_rt.d == priv.d

    msg = b"CryptoTool RSA OAEP & PKCS#1 v1.5 test!"
    for scheme in ("OAEP (SHA-256)", "OAEP (SHA-1)", "PKCS#1 v1.5", "Raw (Textbook)"):
        ct = encrypt(msg, pub_rt, padding=scheme)
        pt = decrypt(ct, priv_rt, padding=scheme)
        assert pt == msg, f"RSA roundtrip failed for {scheme}"
    print("RSA self-test passed.")


if __name__ == "__main__":
    _self_test()
