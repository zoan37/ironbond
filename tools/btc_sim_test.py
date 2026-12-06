#!/usr/bin/env python3
"""End-to-end Bitcoin test: PSBTs through the simulator, checked with embit.

    /tmp/vec/bin/python tools/btc_sim_test.py     (embit==0.8.0; needs build/host/sim)

Covers: signatures match embit's and verify under embit's sighash; refusals;
BIP84 xpub; chunked upload; anti-exfil per input (nonce commitments checked here).
"""
import hashlib
import os
import random
import re
import socket
import struct
import subprocess
import sys
import time

from embit import ec
from embit.psbt import PSBT

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ironbond as cw  # noqa: E402

T_AE_COMMIT, T_AE_DATA, T_AE_R0, MSG_AE_REVEAL = 0x40, 0x41, 0x42, 0x13
failures = 0


def check(cond, msg):
    global failures
    print(("ok    " if cond else "FAIL  ") + msg)
    failures += 0 if cond else 1


# secp256k1, verification only (public data).
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    lam = (3 * a[0] * a[0] * pow(2 * a[1], -1, P) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, P)) % P
    x = (lam * lam - a[0] - b[0]) % P
    return x, (lam * (a[0] - x) - a[1]) % P


def mul(pt, k):
    r = None
    while k:
        if k & 1:
            r = add(r, pt)
        pt, k = add(pt, pt), k >> 1
    return r


def parse33(b):
    x = int.from_bytes(b[1:], "big")
    y = pow((x ** 3 + 7) % P, (P + 1) // 4, P)
    return x, (y if y % 2 == b[0] - 2 else P - y)


def ser33(pt):
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def tagged(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def vectors():
    text = open(os.path.join(ROOT, "firmware/tests/btc_vectors.h")).read()
    out = []
    for m in re.finditer(r'\{"(\w+)", "([0-9a-f]+)", "(\w+)", "([^"]*)", (\d), \{([^}]*)\}\}', text):
        name, hx, expect, why, n, sigs = m.groups()
        out.append((name, bytes.fromhex(hx), expect, why, re.findall(r'"([0-9a-f]*)"', sigs)[:int(n)]))
    return out


def embit_verify(psbt_bytes, sigs):
    """Every signature verifies under embit's own sighash (BIP143 / BIP341 / legacy)."""
    ps = PSBT.parse(psbt_bytes)
    for i, sg in enumerate(sigs):
        inp = ps.inputs[i]
        if sg[0] == "tr":
            _, sig, sighash = sg
            utxos = [ps.utxo(k) for k in range(len(ps.inputs))]
            h = ps.tx.sighash_taproot(i, script_pubkeys=[u.script_pubkey for u in utxos], values=[u.value for u in utxos],
                                      sighash=sighash)
            q = inp.witness_utxo.script_pubkey.data[2:]
            if not ec.PublicKey.from_xonly(q).schnorr_verify(ec.SchnorrSig.parse(sig), h):
                return False
            continue
        _, pub, r, s = sg
        utxo = inp.non_witness_utxo.vout[ps.tx.vin[i].vout]
        from embit.script import Script
        if utxo.script_pubkey.data[0] == 0x76:  # P2PKH (Dogecoin): legacy sighash
            h = ps.tx.sighash_legacy(i, utxo.script_pubkey)
        else:  # P2WPKH: BIP143 with the P2PKH script code
            pkh_script = bytes.fromhex("76a914") + utxo.script_pubkey.data[2:] + bytes.fromhex("88ac")
            h = ps.tx.sighash_segwit(i, Script(pkh_script), utxo.value)
        sig = ec.Signature.parse(cw._der(r, s))
        if not ec.PublicKey.parse(pub).verify(sig, h):
            return False
    return True


port = random.randint(19000, 19900)
sim = subprocess.Popen([os.path.join(ROOT, "build/host/sim"), "--serve", "approve"],
                       env={**os.environ, "IRONBOND_SIM_PORT": str(port)}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(100):
        try:
            dev = cw.Device(f"tcp:127.0.0.1:{port}")
            break
        except OSError:
            time.sleep(0.05)
    resp = dev.request(cw.MSG_GET_XPUB, cw.tlv(cw.T_PATH, "m/84'/0'/0'"))
    bip84 = re.search(r'bip84_account0_xpub\[\] = "(\w+)"', open(os.path.join(ROOT, "firmware/tests/btc_vectors.h")).read()).group(1)
    check(resp[cw.T_XPUB].decode() == bip84 and resp[cw.T_FINGERPRINT].hex() == "73c5da0a", "xpub = BIP84 account 0, fingerprint 73c5da0a")
    r = cw.result(dev.request(cw.MSG_GET_ADDRESS, cw.tlv(cw.T_PATH, "m/84'/0'/0'/0/0")))
    check(r.get("address") == "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", f"BIP84 first address {r.get('address')}")
    r = cw.result(dev.request(cw.MSG_SHOW_ADDRESS, cw.tlv(cw.T_PATH, "m/84'/1'/0'/1/3")))
    check(r["status"] == "ok" and r["address"].startswith("tb1q"), f"testnet change address shown on device: {r['address']}")
    r = cw.result(dev.request(cw.MSG_GET_ADDRESS, cw.tlv(cw.T_PATH, "m/84'/0'/0'/2/0")))
    check(r["status"] == "bad request", "address on a non-standard branch refused")

    for name, psbt, expect, why, want in vectors():
        try:
            out, signed = cw.sign_psbt(dev, psbt, chunk=100 if name == "two_inputs_tr_and_legacy" else 900)
        except ValueError as e:
            if expect == "REFUSE":
                check(True, f"{name} refused before signing: {e}")
                continue
            raise
        if expect == "REFUSE":
            check(out["status"] == "refused" and why in out.get("message", ""), f"{name} refused: {out.get('message')}")
            continue
        if signed is None:
            check(False, f"{name}: {out}")
            continue
        # Read our signatures back out of the PSBT that ironbond wrote.
        found = []
        for inp in PSBT.parse(signed).inputs:
            if b"\x13" in inp.unknown:  # PSBT_IN_TAP_KEY_SIG (embit 0.8 keeps it as an unknown field)
                sig = inp.unknown[b"\x13"]
                found.append(("tr", sig[:64], sig[64] if len(sig) == 65 else 0))
                continue
            (pub, der), = inp.partial_sigs.items()
            der = der[:-1]
            rl = der[3]
            r_ = int.from_bytes(der[4:4 + rl], "big")
            s_ = int.from_bytes(der[6 + rl:6 + rl + der[5 + rl]], "big")
            found.append(("ecdsa", pub.sec(), r_.to_bytes(32, "big"), s_.to_bytes(32, "big")))
        check(out["status"] == "ok" and len(found) == len(want),
              f"{name} ({len(psbt)} bytes{', 7 chunks' if name == 'two_inputs_tr_and_legacy' else ''}, {len(want)} inputs): signed ok")
        check(embit_verify(psbt, found), f"{name}: signatures verify under embit's sighash")

    # Anti-exfil, one commitment per input.
    name, psbt, _, _, want = next(v for v in vectors() if v[0] == "two_inputs_tr_and_legacy")
    for off in range(0, len(psbt), 900):
        dev.request(cw.MSG_UPLOAD, cw.tlv(cw.T_OFFSET, struct.pack("<Q", off)) + cw.tlv(cw.T_DATA, psbt[off:off + 900]))
    host = [os.urandom(32) for _ in want]
    commits = b"".join(tagged("s2c/ecdsa/data", h) for h in host)
    resp = dev.request(cw.MSG_SIGN_PSBT, cw.tlv(cw.T_LEN, struct.pack("<Q", len(psbt))) +
                       cw.tlv(cw.T_HASH, hashlib.sha256(psbt).digest()) + cw.tlv(T_AE_COMMIT, commits))
    r0s = resp.get(T_AE_R0, b"")
    check(cw.result(resp)["status"] == "ok" and len(r0s) == 33 * len(want), "anti-exfil: one nonce commitment per input")
    resp = dev.request(MSG_AE_REVEAL, cw.tlv(T_AE_DATA, b"".join(host)))
    ok = cw.result(resp)["status"] == "ok"
    sigs = []
    for k in range(len(want)):
        resp = dev.request(cw.MSG_PSBT_SIG, cw.tlv(cw.T_INDEX, bytes([k])))
        sigs.append(("ecdsa", resp[cw.T_PUBKEY], resp[cw.T_R], resp[cw.T_S]))
    for k, (_, pub, r_, s_) in enumerate(sigs):
        R0 = parse33(r0s[33 * k:33 * k + 33])
        t = int.from_bytes(tagged("s2c/ecdsa/point", ser33(R0) + host[k]), "big")
        R = add(R0, mul(G, t))
        ok &= R[0] % N == int.from_bytes(r_, "big") and int.from_bytes(s_, "big") <= N // 2
    check(ok, "anti-exfil: every nonce includes the host's randomness, low-S")
    check(embit_verify(psbt, sigs), "anti-exfil: signatures verify under embit's sighash")
    check([f"{int.from_bytes(r_, 'big'):064x}" for _, _, r_, _ in sigs] != [w[:64] for w in want], "anti-exfil signatures differ from deterministic ones")

    # Dogecoin: dgub account key and D... addresses.
    vtext = open(os.path.join(ROOT, "firmware/tests/btc_vectors.h")).read()
    resp = dev.request(cw.MSG_GET_XPUB, cw.tlv(cw.T_PATH, "m/44'/3'/0'"))
    check(resp[cw.T_XPUB].decode() == re.search(r'doge_account0_xpub\[\] = "(\w+)"', vtext).group(1), "Dogecoin dgub = account 0")
    r = cw.result(dev.request(cw.MSG_SHOW_ADDRESS, cw.tlv(cw.T_PATH, "m/44'/3'/0'/0/0")))
    check(r.get("address") == "DBus3bamQjgJULBJtYXpEzDWQRwF5iwxgC", f"Dogecoin address shown on device: {r.get('address')}")

    # Taproot: xpub, address, and anti-exfil refused (no vetted Schnorr scheme yet).
    resp = dev.request(cw.MSG_GET_XPUB, cw.tlv(cw.T_PATH, "m/86'/0'/0'"))
    b86 = re.search(r'bip86_account0_xpub\[\] = "(\w+)"', open(os.path.join(ROOT, "firmware/tests/btc_vectors.h")).read()).group(1)
    check(resp[cw.T_XPUB].decode() == b86, "Taproot xpub = BIP86 account 0")
    r = cw.result(dev.request(cw.MSG_GET_ADDRESS, cw.tlv(cw.T_PATH, "m/86'/0'/0'/0/0")))
    check(r.get("address") == "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", f"BIP86 first address {r.get('address')}")
    name, psbt, _, _, _ = next(v for v in vectors() if v[0] == "taproot_send")
    dev.request(cw.MSG_UPLOAD, cw.tlv(cw.T_OFFSET, struct.pack("<Q", 0)) + cw.tlv(cw.T_DATA, psbt))
    resp = dev.request(cw.MSG_SIGN_PSBT, cw.tlv(cw.T_LEN, struct.pack("<Q", len(psbt))) +
                       cw.tlv(cw.T_HASH, hashlib.sha256(psbt).digest()) + cw.tlv(T_AE_COMMIT, bytes(32)))
    check(cw.result(resp)["status"] == "refused", f"anti-exfil on a Taproot input refused: {cw.result(resp).get('message')}")

    r = cw.result(dev.request(cw.MSG_UPLOAD, cw.tlv(cw.T_OFFSET, struct.pack("<Q", 5)) + cw.tlv(cw.T_DATA, b"x")))
    check(r["status"] == "bad request", "upload out of order refused")
    r = cw.result(dev.request(cw.MSG_PSBT_SIG, cw.tlv(cw.T_INDEX, b"\x00")))
    check(r["status"] == "bad request", "signatures are gone after another request")
finally:
    sim.kill()
print("FAIL (%d)" % failures if failures else "PASS")
sys.exit(1 if failures else 0)
