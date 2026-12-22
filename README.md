# CryptoTool Suite

**CryptoTool Suite v1.5.0** is a pure-Python guided cryptographic workbench with a step-by-step execution tracer and a modern dark-themed desktop GUI.

Designed for **education, algorithm inspection, and hands-on cryptography learning**, it implements five classic and modern cryptographic primitives from scratch with zero third-party dependencies.

## Supported Algorithms

| Algorithm | Category | Key / Digest Spec | Details |
| :--- | :--- | :--- | :--- |
| **DES** | Block Cipher | 64-bit key (56 effective), 64-bit block | 16-round Feistel network, ECB & CBC modes, PKCS#7 padding |
| **SHA-1** | Hash Function | Keyless, 160-bit digest | 512-bit message blocks, 80 compression rounds, digest verification |
| **RSA** | Asymmetric Cipher | 1024 / 2048 / 4096-bit keys | PEM & Hex keys, OAEP (SHA-256 / SHA-1), PKCS#1 v1.5, and Raw modes |
| **RC4** | Stream Cipher | 8–2048-bit key (1–256 bytes) | KSA + PRGA with configurable `RC4-drop[N]` initial keystream discard |
| **ChaCha20** | Stream Cipher | 256-bit key + 96-bit nonce | RFC 8439 ARX stream cipher, 512-bit keystream, 20 rounds |

## Features

- **Unified Cryptographic Engine (`main.py`)**: Clean API (`CryptoWorkbench`) supporting UTF-8, Hex, and Base64 input/output encodings, key parsing, self-tests, and built-in performance benchmarks.
- **Step-by-Step Execution Tracer (`tracer.py`)**: Captures internal intermediate states and transformations for interactive playback.
- **Guided Desktop GUI (`gui.py`)**: Built with Tkinter (dark charcoal theme with emerald-to-gold accents), offering a guided wizard workflow, instant execution, key generation, and round-trip encryption/decryption.
- **Zero External Dependencies**: Runs purely on the Python standard library.
- **End-to-End Verification Suite (`test_workbench.py`)**: Tests algorithm correctness, trace parity, benchmarks, and GUI wizard flows.

## Quick Start

### Requirements
- Python 3.10+ (with Tkinter included for the GUI)

### Run the GUI
```bash
python gui.py
```

### Run the Self-Tests & Verification Suite
```bash
python test_workbench.py
```

### Programmatic Usage
```python
from main import CryptoWorkbench

wb = CryptoWorkbench()

# SHA-1 hashing
res = wb.execute("SHA-1", "Hash", b"abc", {})
print(res.format_output("Hex"))
# a9993e364706816aba3e25717850c26c9cd0d89d
```

## Project Structure

```text
crypto-tool-suite/
├── chacha20.py          # RFC 8439 ChaCha20 stream cipher implementation
├── des.py               # DES 16-round Feistel block cipher (ECB/CBC)
├── rc4.py               # RC4 stream cipher with RC4-drop[N] support
├── rsa.py               # RSA key generation, PEM/Hex, OAEP/PKCS#1 v1.5
├── sha1.py              # SHA-1 hash function implementation
├── main.py              # Unified CryptoWorkbench engine & self-tests
├── tracer.py            # Step-by-step internal state tracer
├── gui.py               # Guided Tkinter desktop GUI workbench
├── test_workbench.py    # End-to-end verification suite
├── LICENSE              # MIT License
└── README.md            # Project documentation
```

## Educational Disclaimer

This project is intended for **educational and inspection purposes**. For production security systems, always use audited cryptographic libraries such as OpenSSL or `cryptography`.

## License

MIT License — see [LICENSE](LICENSE) for details.
