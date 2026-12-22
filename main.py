"""Unified entry point and engine connecting DES, SHA-1, RSA, RC4, and ChaCha20."""

from __future__ import annotations

import base64
import sys
import time
from dataclasses import dataclass
from typing import Any, Dict

import chacha20
import des
import rc4
import rsa
import sha1


SUPPORTED_ALGORITHMS = ("DES", "SHA-1", "RSA", "RC4", "ChaCha20")

ALGORITHM_INFO: Dict[str, Dict[str, str]] = {
    "DES": {
        "category": "Block Cipher",
        "key_spec": "64-bit (56 effective)",
        "block_spec": "64-bit (8 bytes)",
        "description": "Classic 16-round Feistel block cipher supporting ECB and CBC modes.",
    },
    "SHA-1": {
        "category": "Hash Function",
        "key_spec": "Keyless (160-bit digest)",
        "block_spec": "512-bit blocks, 80 rounds",
        "description": "Cryptographic hash function producing a 160-bit (20-byte) message digest.",
    },
    "RSA": {
        "category": "Asymmetric Cipher",
        "key_spec": "1024 / 2048 / 4096-bit",
        "block_spec": "Modular exponentiation",
        "description": "Public-key cryptosystem with OAEP (SHA-256 / SHA-1), PKCS#1 v1.5, and Raw modes.",
    },
    "RC4": {
        "category": "Stream Cipher",
        "key_spec": "8 to 2048-bit (1-256 B)",
        "block_spec": "Byte-oriented KSA+PRGA",
        "description": "Fast stream cipher with optional RC4-drop[N] initial keystream discard.",
    },
    "ChaCha20": {
        "category": "Stream Cipher",
        "key_spec": "256-bit key + 96-bit nonce",
        "block_spec": "512-bit keystream, 20 ARX rounds",
        "description": "Modern RFC 8439 ARX stream cipher designed for speed and resistance to timing attacks.",
    },
}


@dataclass
class OperationResult:
    """Result returned by `CryptoWorkbench.execute`."""

    algorithm: str
    mode: str
    output_bytes: bytes
    elapsed_ms: float
    verified: bool | None = None
    details: str = ""

    def format_output(self, encoding: str) -> str:
        enc = encoding.upper()
        if enc == "HEX":
            return self.output_bytes.hex()
        if enc in ("HEX (UPPER)", "HEX UPPERCASE"):
            return self.output_bytes.hex().upper()
        if enc == "BASE64":
            return base64.b64encode(self.output_bytes).decode("ascii")
        if enc in ("UTF-8", "UTF-8 TEXT", "TEXT"):
            try:
                return self.output_bytes.decode("utf-8")
            except UnicodeDecodeError:
                return (
                    "[Binary output cannot be decoded as UTF-8 — showing Hex]\n"
                    + self.output_bytes.hex()
                )
        return self.output_bytes.hex()


def decode_input(text: str, encoding: str) -> bytes:
    """Decode user input string from UTF-8 Text, Hex, or Base64 into raw bytes."""
    enc = encoding.upper()
    if enc in ("UTF-8", "UTF-8 TEXT", "TEXT"):
        return text.encode("utf-8")
    if enc == "HEX":
        cleaned = "".join(text.split()).removeprefix("0x").removeprefix("0X")
        if not cleaned:
            return b""
        return bytes.fromhex(cleaned)
    if enc == "BASE64":
        cleaned = "".join(text.split())
        return base64.b64decode(cleaned, validate=True)
    raise ValueError(f"Unsupported input encoding: {encoding}")


def parse_key_material(value: str, expected_len: int | None = None, label: str = "Key") -> bytes:
    """Parse key/IV/nonce input flexibly: accepts Hex (when exact hex length or 0x-prefixed) or UTF-8."""
    raw_str = value.strip()
    if not raw_str:
        raise ValueError(f"{label} cannot be empty.")

    if raw_str.lower().startswith("0x"):
        hex_part = raw_str[2:].replace(" ", "")
        data = bytes.fromhex(hex_part)
    else:
        hex_candidate = raw_str.replace(" ", "")
        is_hex = len(hex_candidate) % 2 == 0 and all(
            c in "0123456789abcdefABCDEF" for c in hex_candidate
        )
        if expected_len is not None and is_hex and len(hex_candidate) == expected_len * 2:
            data = bytes.fromhex(hex_candidate)
        elif expected_len is None and is_hex and len(hex_candidate) >= 8:
            # Prefer UTF-8 unless explicitly hex-formatted; use UTF-8 if ASCII text length differs
            data = raw_str.encode("utf-8")
        else:
            data = raw_str.encode("utf-8")

    if expected_len is not None and len(data) != expected_len:
        raise ValueError(
            f"{label} must be {expected_len} bytes ({expected_len * 2} hex chars or {expected_len} ASCII chars), "
            f"got {len(data)} bytes."
        )
    return data


def parse_hex_or_text(value: str, force_hex: bool = False, label: str = "Value") -> bytes:
    """Parse value as Hex if `force_hex` or `0x`-prefixed, otherwise UTF-8."""
    raw = value.strip()
    if not raw:
        raise ValueError(f"{label} cannot be empty.")
    if force_hex or raw.lower().startswith("0x"):
        cleaned = raw.removeprefix("0x").removeprefix("0X").replace(" ", "")
        return bytes.fromhex(cleaned)
    return raw.encode("utf-8")


class CryptoWorkbench:
    """Unified facade connecting all five cryptographic algorithm modules."""

    def execute(self, algorithm: str, mode: str, data: bytes, params: Dict[str, Any]) -> OperationResult:
        t0 = time.perf_counter()
        alg = algorithm.upper()
        op = mode.upper()

        if alg == "SHA-1":
            digest = sha1.sha1_bytes(data)
            elapsed = (time.perf_counter() - t0) * 1000.0
            if op == "VERIFY":
                expected = str(params.get("expected_hash", "")).strip()
                if not expected:
                    raise ValueError("Please provide an Expected SHA-1 Digest to verify against.")
                ok = sha1.sha1_verify(data, expected)
                return OperationResult(
                    algorithm="SHA-1",
                    mode="Verify",
                    output_bytes=digest,
                    elapsed_ms=elapsed,
                    verified=ok,
                    details="Digest matches expected value." if ok else "Digest does NOT match expected value.",
                )
            return OperationResult(
                algorithm="SHA-1",
                mode="Hash",
                output_bytes=digest,
                elapsed_ms=elapsed,
                details="160-bit (20-byte) FIPS 180-4 SHA-1 digest computed.",
            )

        if alg == "DES":
            key = parse_key_material(str(params.get("key", "")), expected_len=8, label="DES Key")
            cipher_mode = str(params.get("cipher_mode", "ECB"))
            padding = str(params.get("padding", "PKCS7"))
            iv = None
            if cipher_mode.upper() == "CBC":
                iv = parse_key_material(str(params.get("iv", "")), expected_len=8, label="DES IV")

            if op == "ENCRYPT":
                out = des.encrypt(data, key, mode=cipher_mode, padding=padding, iv=iv)
            elif op == "DECRYPT":
                out = des.decrypt(data, key, mode=cipher_mode, padding=padding, iv=iv)
            else:
                raise ValueError(f"Unsupported DES mode: {mode}")

            elapsed = (time.perf_counter() - t0) * 1000.0
            return OperationResult(
                algorithm="DES",
                mode=op.title(),
                output_bytes=out,
                elapsed_ms=elapsed,
                details=f"DES-{cipher_mode.upper()} ({padding}) completed.",
            )

        if alg == "RC4":
            key_is_hex = bool(params.get("key_is_hex", False))
            key = parse_hex_or_text(str(params.get("key", "")), force_hex=key_is_hex, label="RC4 Key")
            drop_n = int(params.get("drop_n", 0))
            if op == "ENCRYPT":
                out = rc4.encrypt(data, key, drop_n=drop_n)
            elif op == "DECRYPT":
                out = rc4.decrypt(data, key, drop_n=drop_n)
            else:
                raise ValueError(f"Unsupported RC4 mode: {mode}")

            elapsed = (time.perf_counter() - t0) * 1000.0
            return OperationResult(
                algorithm="RC4",
                mode=op.title(),
                output_bytes=out,
                elapsed_ms=elapsed,
                details=f"RC4 (drop={drop_n}, key={len(key)} bytes) completed.",
            )

        if alg == "CHACHA20":
            key = parse_key_material(str(params.get("key", "")), expected_len=32, label="ChaCha20 Key")
            nonce = parse_key_material(str(params.get("nonce", "")), expected_len=12, label="ChaCha20 Nonce")
            counter = int(params.get("counter", 1))
            if op == "ENCRYPT":
                out = chacha20.encrypt(data, key, nonce, counter=counter)
            elif op == "DECRYPT":
                out = chacha20.decrypt(data, key, nonce, counter=counter)
            else:
                raise ValueError(f"Unsupported ChaCha20 mode: {mode}")

            elapsed = (time.perf_counter() - t0) * 1000.0
            return OperationResult(
                algorithm="ChaCha20",
                mode=op.title(),
                output_bytes=out,
                elapsed_ms=elapsed,
                details=f"ChaCha20 RFC 8439 (counter={counter}) completed.",
            )

        if alg == "RSA":
            padding = str(params.get("padding", "OAEP (SHA-256)"))
            if op == "ENCRYPT":
                pub_text = str(params.get("public_key", "")).strip()
                if not pub_text:
                    raise ValueError("RSA encryption requires a Public Key (PEM or Hex).")
                pub_key = rsa.parse_public_key(pub_text)
                out = rsa.encrypt(data, pub_key, padding=padding)
                elapsed = (time.perf_counter() - t0) * 1000.0
                return OperationResult(
                    algorithm="RSA",
                    mode="Encrypt",
                    output_bytes=out,
                    elapsed_ms=elapsed,
                    details=f"RSA-{pub_key.bit_length} {padding} encryption completed.",
                )
            if op == "DECRYPT":
                priv_text = str(params.get("private_key", "")).strip()
                if not priv_text:
                    raise ValueError("RSA decryption requires a Private Key (PEM or Hex).")
                priv_key = rsa.parse_private_key(priv_text)
                out = rsa.decrypt(data, priv_key, padding=padding)
                elapsed = (time.perf_counter() - t0) * 1000.0
                return OperationResult(
                    algorithm="RSA",
                    mode="Decrypt",
                    output_bytes=out,
                    elapsed_ms=elapsed,
                    details=f"RSA-{priv_key.bit_length} {padding} decryption completed.",
                )
            raise ValueError(f"Unsupported RSA mode: {mode}")

        raise ValueError(f"Unknown algorithm: {algorithm}")

    def run_benchmarks(self, payload_bytes: int = 1024) -> list[dict[str, Any]]:
        """Run quick timed benchmarks across all 5 pure-Python modules."""
        sample = b"A" * payload_bytes
        results: list[dict[str, Any]] = []

        # SHA-1
        t0 = time.perf_counter()
        sha1.sha1_bytes(sample)
        results.append({"algorithm": "SHA-1", "detail": f"{payload_bytes} B digest", "ms": (time.perf_counter() - t0) * 1000.0})

        # DES
        des_key = des.generate_key()
        t0 = time.perf_counter()
        des.encrypt(sample, des_key, mode="ECB", padding="PKCS7")
        results.append({"algorithm": "DES", "detail": f"{payload_bytes} B ECB", "ms": (time.perf_counter() - t0) * 1000.0})

        # RC4
        rc4_key = rc4.generate_key(16)
        t0 = time.perf_counter()
        rc4.encrypt(sample, rc4_key)
        results.append({"algorithm": "RC4", "detail": f"{payload_bytes} B stream", "ms": (time.perf_counter() - t0) * 1000.0})

        # ChaCha20
        cc_key = chacha20.generate_key()
        cc_nonce = chacha20.generate_nonce()
        t0 = time.perf_counter()
        chacha20.encrypt(sample, cc_key, cc_nonce)
        results.append({"algorithm": "ChaCha20", "detail": f"{payload_bytes} B RFC 8439", "ms": (time.perf_counter() - t0) * 1000.0})

        # RSA (1024-bit single block encrypt + decrypt)
        pub, priv = rsa.generate_keypair(1024)
        rsa_sample = b"Benchmark RSA-1024 OAEP payload"
        t0 = time.perf_counter()
        ct = rsa.encrypt(rsa_sample, pub, padding="OAEP (SHA-256)")
        rsa.decrypt(ct, priv, padding="OAEP (SHA-256)")
        results.append({"algorithm": "RSA-1024", "detail": "OAEP enc+dec", "ms": (time.perf_counter() - t0) * 1000.0})

        return results


def run_all_self_tests() -> None:
    """Execute built-in test vectors for every module."""
    sha1._self_test()
    des._self_test()
    rc4._self_test()
    chacha20._self_test()
    rsa._self_test()


def main() -> None:
    if "--test" in sys.argv:
        run_all_self_tests()
        return

    from gui import launch_gui

    workbench = CryptoWorkbench()
    launch_gui(workbench)


if __name__ == "__main__":
    main()
