#!/usr/bin/env python3
"""End-to-end Monero test (addresses, subaddresses, view-key export) through the simulator.

    python3 tools/xmr_sim_test.py     (needs build/host/sim; vectors from firmware/tests/xmr_vectors.h)
"""
import os
import random
import re
import struct
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True
import cswallet as cw  # noqa: E402

failures = 0


def check(cond, msg):
    global failures
    print(("ok    " if cond else "FAIL  ") + msg)
    failures += 0 if cond else 1


v = open(os.path.join(ROOT, "firmware/tests/xmr_vectors.h")).read()
addr, view, sub25 = re.search(r'xmr_test_seed\[3\] = \{"(\w+)", "(\w+)", "(\w+)"\}', v).groups()
port = random.randint(19000, 19900)
sim = subprocess.Popen([os.path.join(ROOT, "build/host/sim"), "--serve", "approve"],
                       env={**os.environ, "CLEARSIGN_SIM_PORT": str(port)}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        try:
            dev = cw.Device(f"tcp:127.0.0.1:{port}")
            break
        except OSError:
            time.sleep(0.05)
    path = cw.tlv(cw.T_PATH, "m/44'/128'/0'")
    r = cw.result(dev.request(cw.MSG_GET_ADDRESS, path))
    check(r.get("address") == addr, f"primary address = monero-python's ({r.get('address', '')[:12]}...)")
    r = cw.result(dev.request(cw.MSG_SHOW_ADDRESS, path + cw.tlv(cw.T_XMR_SUB, struct.pack("<II", 2, 5))))
    check(r["status"] == "ok" and r.get("address") == sub25, "subaddress 2/5 shown on the device and confirmed")
    resp = dev.request(cw.MSG_XMR_WATCH_KEY, path)
    check(cw.result(resp)["status"] == "ok" and resp.get(cw.T_XMR_VIEW, b"").hex() == view,
          "view key exported after the hold-to-confirm, matches monero-python")
    r = cw.result(dev.request(cw.MSG_GET_ADDRESS, cw.tlv(cw.T_PATH, "m/44'/128'/0'/0/0")))
    check(r["status"] == "bad request", "non-standard Monero path refused")
    r = cw.result(dev.request(cw.MSG_GET_ADDRESS, path + cw.tlv(cw.T_XMR_SUB, b"\x01")))
    check(r["status"] == "bad request", "malformed subaddress index refused")
finally:
    sim.kill()
print("FAIL (%d)" % failures if failures else "PASS")
sys.exit(1 if failures else 0)
