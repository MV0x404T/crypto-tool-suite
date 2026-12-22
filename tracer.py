"""Step-by-step cryptographic execution tracer for DES, SHA-1, RSA, RC4, and ChaCha20."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List

import chacha20
import des
import rc4
import rsa
import sha1
from main import parse_hex_or_text, parse_key_material


@dataclass
class TraceStep:
    """One observable step in an algorithm's execution trace."""

    step_num: int
    stage: str
    registers: str
    key_param: str
    operation: str
    intermediate: str
    visual_state: Dict[str, Any] = field(default_factory=dict)


@dataclass
class TraceSession:
    """Complete execution trace + final output bytes for an algorithm run."""

    algorithm: str
    mode: str
    steps: List[TraceStep]
    final_bytes: bytes
    verified: bool | None = None


def _short_hex(data: bytes, max_chars: int = 24) -> str:
    h = data.hex().upper()
    if len(h) <= max_chars:
        return h
    return h[: max_chars - 3] + "..."


def build_des_trace(data: bytes, mode: str, params: Dict[str, Any]) -> TraceSession:
    key = parse_key_material(str(params.get("key", "")), expected_len=8, label="DES Key")
    cipher_mode = str(params.get("cipher_mode", "CBC")).upper()
    padding = str(params.get("padding", "PKCS7"))
    iv = parse_key_material(str(params.get("iv", "")), expected_len=8, label="DES IV") if cipher_mode == "CBC" else None

    is_enc = mode.upper() == "ENCRYPT"
    if is_enc:
        final_bytes = des.encrypt(data, key, mode=cipher_mode, padding=padding, iv=iv)
        padded = des._pad(data, padding)
        first_block = padded[:8]
        if cipher_mode == "CBC" and iv is not None:
            first_block = des._xor_bytes(first_block, iv)
        subkeys = des._generate_subkeys(key)
    else:
        final_bytes = des.decrypt(data, key, mode=cipher_mode, padding=padding, iv=iv)
        first_block = data[:8]
        subkeys = list(reversed(des._generate_subkeys(key)))

    steps: List[TraceStep] = []
    block_int = int.from_bytes(first_block, "big")
    ip_val = des._permute(block_int, des._IP, 64)
    left = (ip_val >> 32) & 0xFFFFFFFF
    right = ip_val & 0xFFFFFFFF

    steps.append(
        TraceStep(
            step_num=0,
            stage="Init / IP",
            registers=f"L0={left:08X}  R0={right:08X}",
            key_param=f"Key={key.hex().upper()}",
            operation=f"64-bit Initial Permutation (IP) [{cipher_mode}]",
            intermediate=first_block.hex().upper(),
            visual_state={"kind": "DES", "round": 0, "L": left, "R": right, "f": 0, "K": 0, "block_hex": first_block.hex().upper()},
        )
    )

    for rnd, k_sub in enumerate(subkeys, start=1):
        f_val = des._feistel(right, k_sub)
        new_left = right
        new_right = left ^ f_val
        left, right = new_left, new_right
        steps.append(
            TraceStep(
                step_num=rnd,
                stage=f"Round {rnd:02d}/16",
                registers=f"L{rnd}={left:08X}  R{rnd}={right:08X}",
                key_param=f"K{rnd}={k_sub:012X}",
                operation=f"L{rnd}=R{rnd-1}, R{rnd}=L{rnd-1} XOR f(R{rnd-1}, K{rnd})",
                intermediate=f"f={f_val:08X} -> {left:08X}{right:08X}",
                visual_state={"kind": "DES", "round": rnd, "L": left, "R": right, "f": f_val, "K": k_sub},
            )
        )

    pre_out = (right << 32) | left
    fp_bytes = des._permute(pre_out, des._FP, 64).to_bytes(8, "big")
    steps.append(
        TraceStep(
            step_num=17,
            stage="Final Perm (FP)",
            registers=f"R16||L16={pre_out:016X}",
            key_param=f"Padding={padding}",
            operation="32-bit Swap + Inverse Initial Permutation (FP)",
            intermediate=_short_hex(final_bytes, 36),
            visual_state={"kind": "DES", "round": 17, "L": left, "R": right, "fp": fp_bytes.hex().upper(), "final": _short_hex(final_bytes, 32)},
        )
    )
    return TraceSession(algorithm="DES", mode=mode, steps=steps, final_bytes=final_bytes)


def build_sha1_trace(data: bytes, mode: str, params: Dict[str, Any]) -> TraceSession:
    padded = sha1._pad_message(data)
    h0, h1, h2, h3, h4 = sha1._INITIAL_H

    steps: List[TraceStep] = [
        TraceStep(
            step_num=0,
            stage="Pad & Init",
            registers=f"H0={h0:08X} H1={h1:08X} H2={h2:08X} H3={h3:08X} H4={h4:08X}",
            key_param=f"Input={len(data)} B -> {len(padded)} B",
            operation="Append 0x80 + zero pad + 64-bit length",
            intermediate=_short_hex(padded, 32),
            visual_state={"kind": "SHA-1", "phase": "Init", "regs": (h0, h1, h2, h3, h4), "round": 0, "k": 0},
        )
    ]

    # Trace compression of first block (and compute full digest over all blocks)
    step_idx = 1
    for blk_idx, offset in enumerate(range(0, len(padded), 64)):
        block = padded[offset : offset + 64]
        w = list(struct.unpack(">16I", block))
        for i in range(16, 80):
            w.append(sha1._rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1))

        a, b, c, d, e = h0, h1, h2, h3, h4
        milestones = {0, 19, 20, 39, 40, 59, 60, 79}
        for i in range(80):
            if i < 20:
                f = (b & c) | ((~b) & d)
                k = 0x5A827999
                phase = "Ch (0..19)"
            elif i < 40:
                f = b ^ c ^ d
                k = 0x6ED9EBA1
                phase = "Parity (20..39)"
            elif i < 60:
                f = (b & c) | (b & d) | (c & d)
                k = 0x8F1BBCDC
                phase = "Maj (40..59)"
            else:
                f = b ^ c ^ d
                k = 0xCA62C1D6
                phase = "Parity (60..79)"

            temp = (sha1._rotl32(a, 5) + f + e + k + w[i]) & 0xFFFFFFFF
            e, d, c, b, a = d, c, sha1._rotl32(b, 30), a, temp

            if blk_idx == 0 and i in milestones:
                steps.append(
                    TraceStep(
                        step_num=step_idx,
                        stage=f"Round {i:02d}/79",
                        registers=f"A={a:08X} B={b:08X} C={c:08X} D={d:08X} E={e:08X}",
                        key_param=f"K={k:08X} W[{i}]={w[i]:08X}",
                        operation=f"{phase}: T = ROTL5(A)+f+E+K+W[{i}]",
                        intermediate=f"A={a:08X}",
                        visual_state={"kind": "SHA-1", "phase": phase, "regs": (a, b, c, d, e), "round": i, "k": k},
                    )
                )
                step_idx += 1

        h0 = (h0 + a) & 0xFFFFFFFF
        h1 = (h1 + b) & 0xFFFFFFFF
        h2 = (h2 + c) & 0xFFFFFFFF
        h3 = (h3 + d) & 0xFFFFFFFF
        h4 = (h4 + e) & 0xFFFFFFFF

    final_bytes = struct.pack(">5I", h0, h1, h2, h3, h4)
    verified: bool | None = None
    if mode.upper() == "VERIFY":
        expected = str(params.get("expected_hash", "")).strip()
        if not expected:
            raise ValueError("Please provide an Expected SHA-1 Digest to verify against.")
        verified = sha1.sha1_verify(data, expected)

    steps.append(
        TraceStep(
            step_num=step_idx,
            stage="Final Digest",
            registers=f"H0={h0:08X} H1={h1:08X} H2={h2:08X} H3={h3:08X} H4={h4:08X}",
            key_param=f"{len(padded)//64} block(s)",
            operation="Add working vars to H0..H4 & pack 160-bit digest",
            intermediate=final_bytes.hex().upper(),
            visual_state={"kind": "SHA-1", "phase": "Digest Ready", "regs": (h0, h1, h2, h3, h4), "round": 80, "k": 0, "final": final_bytes.hex().upper()},
        )
    )
    return TraceSession(algorithm="SHA-1", mode=mode, steps=steps, final_bytes=final_bytes, verified=verified)


def build_rsa_trace(data: bytes, mode: str, params: Dict[str, Any]) -> TraceSession:
    padding = str(params.get("padding", "OAEP (SHA-256)"))
    is_enc = mode.upper() == "ENCRYPT"

    if is_enc:
        pub_text = str(params.get("public_key", "")).strip()
        if not pub_text:
            raise ValueError("RSA encryption requires a Public Key.")
        pub = rsa.parse_public_key(pub_text)
        k = pub.byte_length
        pad_u = padding.upper()
        if "OAEP" in pad_u and "256" in pad_u:
            em = rsa._oaep_encode(data, k, rsa._sha256_bytes)
        elif "OAEP" in pad_u and "SHA-1" in pad_u:
            em = rsa._oaep_encode(data, k, rsa.sha1_bytes)
        elif "PKCS" in pad_u:
            em = rsa._pkcs1_v15_encode(data, k)
        else:
            em = data

        m_int = int.from_bytes(em, "big")
        if m_int >= pub.n:
            raise ValueError("Plaintext integer exceeds modulus n.")
        c_int = pow(m_int, pub.e, pub.n)
        final_bytes = c_int.to_bytes(k, "big")

        steps = [
            TraceStep(
                0,
                "1. Load Public Key",
                f"Modulus={pub.bit_length}-bit",
                f"e={pub.e} (0x{pub.e:X})",
                "Parse PEM/Hex Public Key (n, e)",
                f"n={hex(pub.n)[2:26].upper()}...",
                {"kind": "RSA", "stage": 0, "mode": "Encrypt", "bits": pub.bit_length, "padding": padding},
            ),
            TraceStep(
                1,
                "2. Padding Encode",
                f"Msg={len(data)} B -> EM={len(em)} B",
                padding,
                f"Apply {padding} randomized padding",
                _short_hex(em, 28),
                {"kind": "RSA", "stage": 1, "mode": "Encrypt", "em_hex": _short_hex(em, 22), "padding": padding},
            ),
            TraceStep(
                2,
                "3. ModExp (M^e mod n)",
                f"M_int={hex(m_int)[2:18].upper()}...",
                f"e={pub.e}",
                "Compute C = M^e mod n via Square-and-Multiply",
                f"C={hex(c_int)[2:20].upper()}...",
                {"kind": "RSA", "stage": 2, "mode": "Encrypt", "formula": "C = Pad(M)^e mod n"},
            ),
            TraceStep(
                3,
                "4. Ciphertext Output",
                f"Out={len(final_bytes)} B",
                f"RSA-{pub.bit_length}",
                "Serialize big-endian ciphertext block",
                _short_hex(final_bytes, 30),
                {"kind": "RSA", "stage": 3, "mode": "Encrypt", "out_hex": _short_hex(final_bytes, 24)},
            ),
        ]
        return TraceSession(algorithm="RSA", mode=mode, steps=steps, final_bytes=final_bytes)

    priv_text = str(params.get("private_key", "")).strip()
    if not priv_text:
        raise ValueError("RSA decryption requires a Private Key.")
    priv = rsa.parse_private_key(priv_text)
    k = priv.byte_length
    if len(data) != k:
        raise ValueError(f"RSA ciphertext length ({len(data)} B) must match key size ({k} B).")
    c_int = int.from_bytes(data, "big")
    m_int = pow(c_int, priv.d, priv.n)
    em = m_int.to_bytes(k, "big")
    final_bytes = rsa.decrypt(data, priv, padding=padding)

    steps = [
        TraceStep(
            0,
            "1. Load Private Key",
            f"Modulus={priv.bit_length}-bit",
            f"d={hex(priv.d)[2:18].upper()}...",
            "Parse PEM/Hex Private Key (n, d)",
            f"C={_short_hex(data, 24)}",
            {"kind": "RSA", "stage": 0, "mode": "Decrypt", "bits": priv.bit_length, "padding": padding},
        ),
        TraceStep(
            1,
            "2. ModExp (C^d mod n)",
            f"C_int={hex(c_int)[2:18].upper()}...",
            "Private Exponent d",
            "Compute M = C^d mod n",
            _short_hex(em, 28),
            {"kind": "RSA", "stage": 1, "mode": "Decrypt", "formula": "M = C^d mod n"},
        ),
        TraceStep(
            2,
            "3. Unpad & Verify",
            f"EM={len(em)} B -> Out={len(final_bytes)} B",
            padding,
            f"Decode & verify {padding} structure",
            _short_hex(final_bytes, 28),
            {"kind": "RSA", "stage": 2, "mode": "Decrypt", "em_hex": _short_hex(em, 22)},
        ),
        TraceStep(
            3,
            "4. Plaintext Output",
            f"Recovered={len(final_bytes)} B",
            f"RSA-{priv.bit_length}",
            "Output verified plaintext bytes",
            _short_hex(final_bytes, 30),
            {"kind": "RSA", "stage": 3, "mode": "Decrypt", "out_hex": _short_hex(final_bytes, 24)},
        ),
    ]
    return TraceSession(algorithm="RSA", mode=mode, steps=steps, final_bytes=final_bytes)


def build_rc4_trace(data: bytes, mode: str, params: Dict[str, Any]) -> TraceSession:
    key_is_hex = bool(params.get("key_is_hex", False))
    key = parse_hex_or_text(str(params.get("key", "")), force_hex=key_is_hex, label="RC4 Key")
    drop_n = int(params.get("drop_n", 0))

    s = list(range(256))
    steps: List[TraceStep] = [
        TraceStep(
            0,
            "Init S-Box",
            "S[0..255] = 0..255",
            f"Key={len(key)} B",
            "Initialize 256-byte identity permutation",
            "00 01 02 03 ... FE FF",
            {"kind": "RC4", "phase": "Init", "s": s.copy(), "i": 0, "j": 0, "ks": []},
        )
    ]

    j = 0
    key_len = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % key_len]) & 0xFF
        s[i], s[j] = s[j], s[i]
        if i in (63, 127, 191, 255):
            steps.append(
                TraceStep(
                    len(steps),
                    f"KSA i={i}",
                    f"i={i} j={j}",
                    f"Swap S[{i}]<->S[{j}]",
                    "Key Scheduling Algorithm mixing S-box",
                    f"S[0..5]={bytes(s[:6]).hex().upper()}",
                    {"kind": "RC4", "phase": f"KSA ({i+1}/256)", "s": s.copy(), "i": i, "j": j, "ks": []},
                )
            )

    # PRGA
    i = 0
    j = 0
    for _ in range(drop_n):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]

    out = bytearray(len(data))
    ks_bytes: list[int] = []
    step_limit = min(len(data), 8)
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        k_byte = s[(s[i] + s[j]) & 0xFF]
        out[idx] = b ^ k_byte
        ks_bytes.append(k_byte)
        if idx < step_limit:
            steps.append(
                TraceStep(
                    len(steps),
                    f"PRGA Byte #{idx}",
                    f"i={i} j={j} K={k_byte:02X}",
                    f"In={b:02X} XOR {k_byte:02X}",
                    f"Output byte[{idx}] = {out[idx]:02X}",
                    bytes(out[: idx + 1]).hex().upper(),
                    {"kind": "RC4", "phase": f"PRGA Byte #{idx}", "s": s.copy(), "i": i, "j": j, "ks": ks_bytes.copy()},
                )
            )

    final_bytes = bytes(out)
    if len(data) > step_limit or len(data) == 0:
        steps.append(
            TraceStep(
                len(steps),
                "Complete Stream",
                f"Processed {len(data)} bytes",
                f"Drop-N={drop_n}",
                "Finished RC4 XOR stream generation",
                _short_hex(final_bytes, 30),
                {"kind": "RC4", "phase": "Complete", "s": s.copy(), "i": i, "j": j, "ks": ks_bytes[:16]},
            )
        )
    return TraceSession(algorithm="RC4", mode=mode, steps=steps, final_bytes=final_bytes)


def build_chacha20_trace(data: bytes, mode: str, params: Dict[str, Any]) -> TraceSession:
    key = parse_key_material(str(params.get("key", "")), expected_len=32, label="ChaCha20 Key")
    nonce = parse_key_material(str(params.get("nonce", "")), expected_len=12, label="ChaCha20 Nonce")
    counter = int(params.get("counter", 1))

    key_words = struct.unpack("<8I", key)
    nonce_words = struct.unpack("<3I", nonce)
    initial = [*chacha20._CONSTANTS, *key_words, counter & 0xFFFFFFFF, *nonce_words]
    working = initial.copy()

    steps: List[TraceStep] = [
        TraceStep(
            0,
            "Init 4x4 Matrix",
            f"State[0]={working[0]:08X} Counter={counter}",
            "256b Key + 96b Nonce",
            "Load constants, key, counter, and nonce into 4x4 matrix",
            f"Nonce={nonce.hex().upper()}",
            {"kind": "ChaCha20", "phase": "Initial 4x4 State", "matrix": working.copy(), "highlight": (0, 1, 2, 3)},
        )
    ]

    for dbl in range(1, 11):
        # Column rounds
        for cols in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)):
            chacha20._quarter_round(working, *cols)
        if dbl in (1, 2, 5, 10):
            steps.append(
                TraceStep(
                    len(steps),
                    f"DoubleRnd {dbl} (Col)",
                    f"x0={working[0]:08X} x5={working[5]:08X}",
                    "QR on Columns 0..3",
                    "4x Quarter-Round (Add-Rotate-XOR) on columns",
                    f"x12={working[12]:08X}",
                    {"kind": "ChaCha20", "phase": f"Round {dbl*2-1}/20 (Columns)", "matrix": working.copy(), "highlight": (0, 4, 8, 12)},
                )
            )
        # Diagonal rounds
        for diags in ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            chacha20._quarter_round(working, *diags)
        if dbl in (1, 2, 5, 10):
            steps.append(
                TraceStep(
                    len(steps),
                    f"DoubleRnd {dbl} (Diag)",
                    f"x0={working[0]:08X} x10={working[10]:08X}",
                    "QR on Diagonals",
                    "4x Quarter-Round (Add-Rotate-XOR) on diagonals",
                    f"x15={working[15]:08X}",
                    {"kind": "ChaCha20", "phase": f"Round {dbl*2}/20 (Diagonals)", "matrix": working.copy(), "highlight": (0, 5, 10, 15)},
                )
            )

    added = [(working[i] + initial[i]) & 0xFFFFFFFF for i in range(16)]
    keystream_blk0 = struct.pack("<16I", *added)
    final_bytes = chacha20.crypt(data, key, nonce, counter=counter)

    steps.append(
        TraceStep(
            len(steps),
            "Add + XOR Stream",
            f"Block0={keystream_blk0[:8].hex().upper()}...",
            f"Payload={len(data)} B",
            "Add initial state + XOR keystream with input",
            _short_hex(final_bytes, 30),
            {"kind": "ChaCha20", "phase": "Final Matrix + XOR", "matrix": added, "highlight": tuple(range(16))},
        )
    )
    return TraceSession(algorithm="ChaCha20", mode=mode, steps=steps, final_bytes=final_bytes)


def build_trace(algorithm: str, mode: str, data: bytes, params: Dict[str, Any]) -> TraceSession:
    """Build a complete step-by-step execution trace for any supported algorithm."""
    alg = algorithm.upper()
    if alg == "DES":
        return build_des_trace(data, mode, params)
    if alg == "SHA-1":
        return build_sha1_trace(data, mode, params)
    if alg == "RSA":
        return build_rsa_trace(data, mode, params)
    if alg == "RC4":
        return build_rc4_trace(data, mode, params)
    if alg == "CHACHA20":
        return build_chacha20_trace(data, mode, params)
    raise ValueError(f"Unsupported algorithm: {algorithm}")
