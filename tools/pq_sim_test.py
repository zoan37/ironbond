#!/usr/bin/env python3
"""End-to-end Post-Quantum simulator protocol test.

Starts build/host/sim --serve approve (and reject), exercises ML-DSA-65 (FIPS 204)
and SLH-DSA-SHA2-128s (FIPS 205) over the Ironbond TLV protocol + chunked MSG_DOWNLOAD,
and independently verifies every ML-DSA-65 signature in pure Python (tools/mldsa65.py).
"""
import hashlib
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIM = os.path.join(ROOT, "build", "host", "sim")
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ironbond as ib  # noqa: E402
import mldsa65  # noqa: E402
import sign_firmware as sf  # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    if cond:
        print(f"ok    {msg}")
    else:
        print(f"FAIL  {msg}")
        fails += 1


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_sim(mode):
    port = free_port()
    env = dict(os.environ, IRONBOND_SIM_PORT=str(port))
    p = subprocess.Popen([SIM, "--serve", mode], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            return p, ib.Device(f"tcp:127.0.0.1:{port}")
        except OSError:
            time.sleep(0.05)
    p.kill()
    raise RuntimeError("sim failed to start")


def main():
    # ---- Approve mode ----
    p, dev = start_sim("approve")
    try:
        info = ib.result(dev.request(ib.MSG_INFO))
        check(info["status"] == "ok" and "ironbond 0.2-pq" in info.get("message", ""), f"info: {info.get('message')}")

        # 1. ML-DSA-65 pubkey & address (silent + on-screen confirm)
        path_ml = ib.pq_path("mldsa65", 0, 0)
        out, pk_ml = ib.pq_get_pubkey(dev, path_ml, show=False)
        check(out["status"] == "ok" and out["algorithm"] == "ML-DSA-65" and len(pk_ml) == 1952,
              f"ML-DSA-65 pubkey ({len(pk_ml) if pk_ml else 0} B), addr={out.get('address')}")
        check(out.get("address", "").startswith("ibpq1p"), "ML-DSA-65 Bech32m address prefix")

        out_show, pk_show = ib.pq_get_pubkey(dev, path_ml, show=True)
        check(out_show["status"] == "ok" and pk_show == pk_ml and out_show["address"] == out["address"],
              "ML-DSA-65 address shown on screen and confirmed")

        # 2. SLH-DSA-128s pubkey & address
        path_slh = ib.pq_path("slh128s", 0, 0)
        out_s, pk_slh = ib.pq_get_pubkey(dev, path_slh, show=False)
        check(out_s["status"] == "ok" and out_s["algorithm"] == "SLH-DSA-128s" and len(pk_slh) == 32,
              f"SLH-DSA-128s pubkey ({len(pk_slh) if pk_slh else 0} B), addr={out_s.get('address')}")
        check(out_s.get("address", "").startswith("ibpq1z"), "SLH-DSA-128s Bech32m address prefix")

        # 3. ML-DSA-65 clear-sign message + independent Python FIPS 204 verification
        msg = "Login to Ironbond PQ Vault at 2026-12-03"
        r_msg, sig_msg = ib.pq_sign_message(dev, path_ml, msg)
        check(r_msg["status"] == "ok" and len(sig_msg) == 3309, f"ML-DSA-65 message signed ({len(sig_msg)} B)")
        check(mldsa65.verify(pk_ml, msg.encode(), sig_msg, ctx=b"ironbond/pq-msg/v1"),
              "ML-DSA-65 message signature verified by independent Python FIPS 204 oracle")
        check(not mldsa65.verify(pk_ml, msg.encode(), sig_msg, ctx=b"wrong-ctx"),
              "wrong context rejected")

        # 4. ML-DSA-65 clear-sign PQ Smart-Account Vault transfer (with verifying vault replay domain) + Python verify
        vault_addr = "0x1111111111111111111111111111111111111111"
        r_v, sig_v = ib.pq_sign_vault(dev, path_ml, "Ethereum", vault_addr,
                                      "0x7a16ff8270133f063aab6c9977183d9e72835428", "ETH", "1.25", 7)
        check(r_v["status"] == "ok" and len(sig_v) == 3309, "ML-DSA-65 PQ vault transfer signed")
        canon = (f"v=1|chain=Ethereum|vault={vault_addr}|"
                 "to=0x7a16ff8270133f063aab6c9977183d9e72835428|asset=ETH|amount=1.25|nonce=7").encode()
        check(mldsa65.verify(pk_ml, canon, sig_v, ctx=b"ironbond/pq-vault/v1"),
              "ML-DSA-65 PQ vault signature verified by Python oracle")

        # 5. ML-DSA-65 Firmware Release Signing from canonical 68-byte IBFW v2 header prefix (on-device hash!)
        fw_payload = b"ironbond release 0.2.0 firmware binary bytes"
        fw_commit = bytes.fromhex("0123456789abcdef0123456789abcdef01234567")
        fw_img = sf.create(fw_payload, sf.parse_version("0.2.0"), fw_commit)
        fw_digest = sf.signing_hash(fw_img)
        r_fw, sig_fw = ib.pq_sign_fw(dev, path_ml, fw_img[:68])
        check(r_fw["status"] == "ok" and len(sig_fw) == 3309, "ML-DSA-65 firmware release signed (hold-to-confirm)")
        check(mldsa65.verify(pk_ml, fw_digest, sig_fw, ctx=b"ironbond/fw/v2"),
              "ML-DSA-65 firmware release signature matches sign_firmware.signing_hash()")

        # 6. SLH-DSA-128s clear-sign message (pure SHA-256 hash-based, 7856 B signature!)
        r_slh, sig_slh = ib.pq_sign_message(dev, path_slh, "Pure hash-based backup signature")
        check(r_slh["status"] == "ok" and len(sig_slh) == 7856,
              f"SLH-DSA-128s message signed ({len(sig_slh) if sig_slh else 0} B, self-verified on device)")

        # 7. Refusals: blind-sign binary bytes, control chars (\n), bad FW prefix, invalid path, unknown kind
        r_bin, _ = ib.pq_sign_message(dev, path_ml, b"\xde\xad\x00\xff")
        check(r_bin["status"] == "refused", f"binary PQ blind-sign refused: {r_bin.get('message')}")
        r_nl, _ = ib.pq_sign_message(dev, path_ml, "ABCD\nEFGH")
        check(r_nl["status"] == "refused", f"control-char PQ message refused: {r_nl.get('message')}")
        bad_fw = bytearray(fw_img[:68])
        bad_fw[5] = 1  # non-zero sig_mask in canonical prefix
        r_badfw, _ = ib.pq_sign_fw(dev, path_ml, bytes(bad_fw))
        check(r_badfw["status"] == "refused", f"non-canonical FW header refused: {r_badfw.get('message')}")
        r_path, _ = ib.pq_get_pubkey(dev, "m/44'/60'/0'/0/0")
        check(r_path["status"] == "refused", f"non-PQ path refused: {r_path.get('message')}")
        r_bad = ib.result(dev.request(ib.MSG_PQ_SIGN, ib.tlv(ib.T_PATH, path_ml) + ib.tlv(ib.T_PQ_KIND, b"\x99")))
        check(r_bad["status"] == "refused", f"unknown PQ kind refused: {r_bad.get('message')}")
    finally:
        p.terminate()
        p.wait()

    # ---- Reject mode ----
    p, dev = start_sim("reject")
    try:
        r_rej, sig_rej = ib.pq_sign_message(dev, ib.pq_path("mldsa65", 0, 0), "Do not sign this")
        check(r_rej["status"] == "rejected" and sig_rej is None, "PQ signing rejected on device -> no signature")
        r_addr, pk_rej = ib.pq_get_pubkey(dev, ib.pq_path("mldsa65", 0, 0), show=True)
        check(r_addr["status"] == "rejected" and pk_rej is None, "PQ address mismatch rejected on device")
    finally:
        p.terminate()
        p.wait()

    print(f"{'PASS' if fails == 0 else 'FAIL'} ({fails} failures)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
