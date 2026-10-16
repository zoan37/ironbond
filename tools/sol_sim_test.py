#!/usr/bin/env python3
"""End-to-end Solana test: messages through the simulator, checked with solders.

    /tmp/vec/bin/python tools/sol_sim_test.py     (solders==0.29.0; needs build/host/sim)
"""
import os
import random
import re
import subprocess
import sys
import time

from solders.message import Message, from_bytes_versioned
from solders.pubkey import Pubkey
from solders.signature import Signature
from solders.transaction import Transaction, VersionedTransaction

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True
import cswallet as cw  # noqa: E402

failures = 0


def check(cond, msg):
    global failures
    print(("ok    " if cond else "FAIL  ") + msg)
    failures += 0 if cond else 1


text = open(os.path.join(ROOT, "firmware/tests/sol_vectors.h")).read()
vectors = re.findall(r'\{"(\w+)", "([0-9a-f]+)", "(\w+)", "([^"]*)", "([0-9a-f]*)", "([0-9a-f]*)"\}', text)
addr0 = re.search(r'sol_address0\[\] = "(\w+)"', text).group(1)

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
    r = cw.result(dev.request(cw.MSG_GET_ADDRESS, cw.tlv(cw.T_PATH, cw.SOL_PATH)))
    check(r.get("address") == addr0, f"Solana address = Phantom's for the test seed ({r.get('address')})")
    r = cw.result(dev.request(cw.MSG_SHOW_ADDRESS, cw.tlv(cw.T_PATH, "m/44'/501'/3'/0'")))
    check(r["status"] == "ok", f"account 3 address shown on device: {r.get('address')}")
    r = cw.result(dev.request(cw.MSG_GET_ADDRESS, cw.tlv(cw.T_PATH, "m/44'/501'/0'")))
    check(r["status"] == "bad request", "non-standard Solana path refused")
    me = Pubkey.from_string(addr0)

    for name, mhex, expect, why, want, owners in vectors:
        msg = bytes.fromhex(mhex)
        out, sig = cw.sign_sol(dev, msg, owners=bytes.fromhex(owners))
        if expect == "REFUSE":
            check(out["status"] == "refused" and why in out.get("message", ""), f"{name} refused: {out.get('message')}")
            continue
        check(out["status"] == "ok" and sig.hex() == want, f"{name} ({expect}): signature matches solders")
        check(Signature.from_bytes(sig).verify(me, msg), f"{name}: signature verifies for the account")
        # The whole signed transaction, as a wallet would broadcast it.
        if msg[0] & 0x80:
            tx = VersionedTransaction.populate(from_bytes_versioned(msg), [Signature.from_bytes(sig)])
            ok = tx.verify_with_results() == [True]
        else:
            tx = Transaction.populate(Message.from_bytes(msg), [Signature.from_bytes(sig)])
            ok = tx.verify() is None
        check(ok, f"{name}: assembled transaction verifies in solders")
    r = cw.result(dev.request(cw.MSG_SIGN_SOL, cw.tlv(cw.T_PATH, cw.SOL_PATH) + cw.tlv(cw.T_RAW, b"\x01\x00")))
    check(r["status"] == "refused", f"truncated message refused: {r.get('message')}")
finally:
    sim.kill()
print("FAIL (%d)" % failures if failures else "PASS")
sys.exit(1 if failures else 0)
