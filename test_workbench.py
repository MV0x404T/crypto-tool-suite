"""End-to-end verification suite for CryptoTool Suite."""

from __future__ import annotations

import tkinter as tk

import chacha20
import des
import rc4
import rsa
from gui import CryptoToolApp
from main import CryptoWorkbench, decode_input, run_all_self_tests
from tracer import build_trace


def test_workbench_and_traces() -> None:
    wb = CryptoWorkbench()

    # 1. SHA-1
    res_hash = wb.execute("SHA-1", "Hash", b"abc", {})
    assert res_hash.format_output("Hex") == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert build_trace("SHA-1", "Hash", b"abc", {}).final_bytes == res_hash.output_bytes
    assert wb.execute("SHA-1", "Verify", b"abc", {"expected_hash": res_hash.format_output("Hex")}).verified is True
    assert wb.execute("SHA-1", "Verify", b"abc", {"expected_hash": "0" * 40}).verified is False

    # 2. DES
    k_des = des.generate_key().hex()
    iv_des = des.generate_iv().hex()
    for mode in ("ECB", "CBC"):
        params = {"key": k_des, "cipher_mode": mode, "padding": "PKCS7", "iv": iv_des}
        ct = wb.execute("DES", "Encrypt", b"Hello DES 123!", params)
        assert build_trace("DES", "Encrypt", b"Hello DES 123!", params).final_bytes == ct.output_bytes
        pt = wb.execute("DES", "Decrypt", ct.output_bytes, params)
        assert pt.output_bytes == b"Hello DES 123!"

    # 3. RC4
    for drop in (0, 768):
        params = {"key": "MySecretKey", "drop_n": drop}
        ct = wb.execute("RC4", "Encrypt", b"Stream cipher payload", params)
        assert build_trace("RC4", "Encrypt", b"Stream cipher payload", params).final_bytes == ct.output_bytes
        pt = wb.execute("RC4", "Decrypt", ct.output_bytes, params)
        assert pt.output_bytes == b"Stream cipher payload"

    # 4. ChaCha20
    cc_k = chacha20.generate_key().hex()
    cc_n = chacha20.generate_nonce().hex()
    params_cc = {"key": cc_k, "nonce": cc_n, "counter": 1}
    ct = wb.execute("ChaCha20", "Encrypt", b"ChaCha20 RFC 8439 test", params_cc)
    assert build_trace("ChaCha20", "Encrypt", b"ChaCha20 RFC 8439 test", params_cc).final_bytes == ct.output_bytes
    pt = wb.execute("ChaCha20", "Decrypt", ct.output_bytes, params_cc)
    assert pt.output_bytes == b"ChaCha20 RFC 8439 test"

    # 5. RSA
    pub, priv = rsa.generate_keypair(1024)
    for fmt in ("PEM", "Hex"):
        pub_s = pub.to_pem() if fmt == "PEM" else pub.to_hex()
        priv_s = priv.to_pem() if fmt == "PEM" else priv.to_hex()
        for pad in ("OAEP (SHA-256)", "OAEP (SHA-1)", "PKCS#1 v1.5", "Raw (Textbook)"):
            ct = wb.execute("RSA", "Encrypt", b"RSA test msg", {"public_key": pub_s, "padding": pad})
            pt = wb.execute("RSA", "Decrypt", ct.output_bytes, {"private_key": priv_s, "padding": pad})
            assert pt.output_bytes == b"RSA test msg"
    assert len(build_trace("RSA", "Encrypt", b"RSA trace", {"public_key": pub.to_pem(), "padding": "PKCS#1 v1.5"}).steps) == 4

    assert len(wb.run_benchmarks(256)) == 5
    assert decode_input("414243", "Hex") == b"ABC"
    assert decode_input("QUJD", "Base64") == b"ABC"
    print("Workbench and trace tests passed.")


def test_gui_smoke() -> None:
    root = tk.Tk()
    root.withdraw()
    wb = CryptoWorkbench()
    app = CryptoToolApp(root, wb)

    pub, priv = rsa.generate_keypair(1024)
    app.alg_state["RSA"]["key_size"] = 1024
    app.alg_state["RSA"]["public_key"] = pub.to_pem()
    app.alg_state["RSA"]["private_key"] = priv.to_pem()

    for alg in ("DES", "SHA-1", "RSA", "RC4", "ChaCha20"):
        app.select_algorithm(alg)
        app.reset_wizard()
        assert app.step_by_alg[alg] == 1
        app.next_step()  # -> 2
        app.next_step()  # -> 3
        app.prev_step()  # -> 2
        app.next_step()  # -> 3
        app.next_step()  # -> 4
        app.next_step()  # -> executes & goes to 5
        assert app.step_by_alg[alg] == 5
        assert app.alg_state[alg]["result"] is not None, f"Execution failed for {alg}"

    # Verify RSA roundtrip decrypt
    app.select_algorithm("RSA")
    orig_text = app.alg_state["RSA"]["input_text"]
    app.run_instant()
    res_enc = app.alg_state["RSA"]["result"]
    assert res_enc is not None
    app._use_output_for_decrypt("RSA", res_enc)
    app.run_instant()
    res_dec = app.alg_state["RSA"]["result"]
    assert res_dec is not None and res_dec.output_bytes == orig_text.encode("utf-8")

    # Test auto-play toggle & utilities & animations
    app.select_algorithm("DES")
    app.toggle_run_auto()
    assert app.auto_running is True
    app._on_auto_step()
    app.stop_auto()
    for view in ("keygen", "benchmarks", "settings", "wizard"):
        app.switch_view(view)
    app._on_benchmarks_done(wb.run_benchmarks(128))
    for _ in range(12):
        app._tick_animations()
    app.switch_view("wizard")
    for _ in range(12):
        app._tick_animations()

    root.update_idletasks()
    app._on_close()
    print("GUI smoke test passed.")


if __name__ == "__main__":
    run_all_self_tests()
    test_workbench_and_traces()
    test_gui_smoke()
