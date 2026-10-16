#!/usr/bin/env python3
"""Monero key images end to end: Monero's own daemon and wallet check them.

    <venv>/bin/python tools/xmr_regtest_test.py   (needs monerod + monero-wallet-rpc, build/host/sim,
                                                   PyNaCl and pycryptodome in the venv)

1. monerod on regtest; a throwaway wallet mines coins and pays the device's primary
   address and two subaddresses, and blocks are also mined straight to the device.
2. A view-only wallet (monero-wallet-rpc) is made from the address and view key
   the device exports, and finds those outputs.
3. The device signs a key image for every output (MSG_XMR_KI_SYNC + MSG_XMR_KEY_IMAGE),
   and the view-only wallet imports them: wallet2 checks each proof against the
   output's public key, and then knows the balance.
There is no test oracle: Monero's wallet code is the check.
"""
import json
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

import nacl.bindings as nb
from Crypto.Hash import keccak

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import cswallet as cw  # noqa: E402

MSG_XMR_WATCH_KEY, MSG_XMR_KI_SYNC, MSG_XMR_KEY_IMAGE = 0x41, 0x42, 0x43
T_XMR_SUB, T_XMR_VIEW, T_XMR_TXPUB, T_XMR_OUTKEY, T_XMR_KI, T_XMR_INDEX = 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E
PATH = "m/44'/128'/0'"
L = 2**252 + 27742317777372353535851937790883648493
failures = 0


def check(cond, msg):
    global failures
    print(("ok    " if cond else "FAIL  ") + msg)
    failures += 0 if cond else 1


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rpc(port, method, params=None, timeout=300):
    body = json.dumps({"jsonrpc": "2.0", "id": "0", "method": method, "params": params or {}}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/json_rpc", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.load(r)
    if "error" in out:
        raise RuntimeError(f"{method}: {out['error']}")
    return out["result"]


def daemon_other(port, path, params):
    req = urllib.request.Request(f"http://127.0.0.1:{port}/{path}", json.dumps(params).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.load(r)


def wait_rpc(port, method, tries=600):
    for _ in range(tries):
        try:
            return rpc(port, method, timeout=5)
        except (OSError, RuntimeError):
            time.sleep(0.1)
    raise RuntimeError(f"no RPC on port {port}")


# ---- the host's side: which tx key goes with which output (a view-only wallet's job) ----

def hs(data):
    k = keccak.new(digest_bits=256)
    k.update(data)
    return (int.from_bytes(k.digest(), "little") % L).to_bytes(32, "little")


def varint(n):
    out = b""
    while n >= 0x80:
        out += bytes([(n & 0x7F) | 0x80])
        n >>= 7
    return out + bytes([n])


def derivation(view, R):  # 8 * a * R
    return nb.crypto_scalarmult_ed25519_noclamp((8).to_bytes(32, "little"), nb.crypto_scalarmult_ed25519_noclamp(view, R))


def output_key(view, R, index, spend_pub):  # Hs(8aR || i) G + B
    s = hs(derivation(view, R) + varint(index))
    return nb.crypto_core_ed25519_add(nb.crypto_scalarmult_ed25519_base_noclamp(s), spend_pub)


def parse_extra(extra):
    """tx extra -> (main tx pubkey, additional pubkeys)."""
    main, extra_keys, i = None, [], 0
    while i < len(extra):
        tag = extra[i]
        i += 1
        if tag == 0x01:
            main, i = bytes(extra[i:i + 32]), i + 32
        elif tag == 0x04:
            n, i = extra[i], i + 1  # < 128 keys
            extra_keys = [bytes(extra[i + 32 * k:i + 32 * k + 32]) for k in range(n)]
            i += 32 * n
        elif tag == 0x02:
            n = extra[i]
            i += 1 + n
        else:
            break  # padding or unknown: nothing we need follows
    return main, extra_keys


def main():
    for tool in ("monerod", "monero-wallet-rpc"):
        if not shutil.which(tool):
            print(f"SKIP: {tool} not found")
            return 77
    tmp = tempfile.TemporaryDirectory()
    d_rpc, d_p2p, d_zmq, w_rpc = free_port(), free_port(), free_port(), free_port()
    procs = [subprocess.Popen(["monerod", "--regtest", "--offline", "--fixed-difficulty", "1", "--no-igd", "--non-interactive",
                               "--data-dir", os.path.join(tmp.name, "chain"), "--rpc-bind-port", str(d_rpc),
                               "--p2p-bind-port", str(d_p2p), "--zmq-rpc-bind-port", str(d_zmq), "--disable-dns-checkpoints",
                               "--check-updates", "disabled", "--rpc-ssl", "disabled", "--log-level", "0"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
    os.makedirs(os.path.join(tmp.name, "wallets"))
    procs.append(subprocess.Popen(["monero-wallet-rpc", "--wallet-dir", os.path.join(tmp.name, "wallets"), "--rpc-bind-port", str(w_rpc),
                                   "--disable-rpc-login", "--rpc-ssl", "disabled", "--daemon-ssl", "disabled",
                                   "--daemon-address", f"127.0.0.1:{d_rpc}", "--non-interactive", "--log-level", "0",
                                   "--allow-mismatched-daemon-version"],  # regtest starts at the latest hard fork, as in Monero's functional tests
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    sim_port = random.randint(19000, 19900)
    procs.append(subprocess.Popen([os.path.join(ROOT, "build/host/sim"), "--serve", "approve"],
                                  env={**os.environ, "CLEARSIGN_SIM_PORT": str(sim_port)},
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    try:
        wait_rpc(d_rpc, "get_info")
        for _ in range(100):
            try:
                dev = cw.Device(f"tcp:127.0.0.1:{sim_port}")
                break
            except OSError:
                time.sleep(0.05)
        run(dev, d_rpc, w_rpc)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=30)
            except subprocess.TimeoutExpired:
                p.kill()
        tmp.cleanup()
    print(f"{failures} failure(s)")
    return 1 if failures else 0


def run(dev, d_rpc, w_rpc):
    info = rpc(d_rpc, "get_info")
    print(f"monerod {info.get('version', '?')} regtest, height {info['height']}")

    # The device's addresses (regtest uses mainnet address prefixes) and view key.
    def address(major, minor):
        tl = cw.tlv(cw.T_PATH, PATH) + (cw.tlv(T_XMR_SUB, struct.pack("<II", major, minor)) if (major, minor) != (0, 0) else b"")
        return cw.result(dev.request(cw.MSG_GET_ADDRESS, tl))["address"]
    subs = [(0, 0), (0, 1), (0, 2)]
    addrs = {s: address(*s) for s in subs}
    resp = dev.request(MSG_XMR_WATCH_KEY, cw.tlv(cw.T_PATH, PATH))
    view = resp[T_XMR_VIEW]
    check(cw.result(resp)["status"] == "ok" and len(view) == 32, "device exported the view key (approved on device)")

    # A throwaway funding wallet mines, then pays the device's address and subaddresses.
    rpc(w_rpc, "create_wallet", {"filename": "funder", "password": "", "language": "English"})
    funder = rpc(w_rpc, "get_address")["address"]
    rpc(d_rpc, "generateblocks", {"amount_of_blocks": 80, "wallet_address": funder})
    rpc(d_rpc, "generateblocks", {"amount_of_blocks": 3, "wallet_address": addrs[(0, 0)]})  # coinbase straight to the device
    rpc(d_rpc, "generateblocks", {"amount_of_blocks": 60, "wallet_address": funder})  # unlock the coinbase
    rpc(w_rpc, "refresh")
    sent = rpc(w_rpc, "transfer", {"destinations": [{"amount": 1_500_000_000_000, "address": addrs[(0, 0)]},
                                                    {"amount": 700_000_000_000, "address": addrs[(0, 1)]},
                                                    {"amount": 300_000_000_000, "address": addrs[(0, 2)]}]})
    rpc(w_rpc, "transfer", {"destinations": [{"amount": 250_000_000_000, "address": addrs[(0, 1)]}]})  # one subaddress only
    rpc(d_rpc, "generateblocks", {"amount_of_blocks": 12, "wallet_address": funder})
    print(f"      funder paid the device: tx {sent['tx_hash'][:16]}... (+ one to a subaddress alone)")
    rpc(w_rpc, "close_wallet")

    # The view-only wallet, from what the device exported.
    rpc(w_rpc, "generate_from_keys", {"filename": "device-view", "address": addrs[(0, 0)], "viewkey": view.hex(),
                                      "password": "", "restore_height": 0})
    rpc(w_rpc, "refresh")
    transfers = rpc(w_rpc, "incoming_transfers", {"transfer_type": "all", "verbose": True}).get("transfers", [])
    by_sub = {}
    for t in transfers:
        k = (t["subaddr_index"]["major"], t["subaddr_index"]["minor"])
        by_sub[k] = by_sub.get(k, 0) + 1
    check(len(transfers) >= 6 and by_sub.get((0, 1), 0) == 2 and by_sub.get((0, 2), 0) == 1,
          f"view-only wallet found {len(transfers)} outputs (by subaddress: {dict(sorted(by_sub.items()))})")
    bal = rpc(w_rpc, "get_balance")
    print(f"      before key images: balance {bal['balance'] / 1e12:.6f} XMR (a view-only wallet can't tell what's spent)")

    # For each output: its tx key and index in the tx (what a view-only wallet knows).
    txs = {}
    hashes = sorted({t["tx_hash"] for t in transfers})
    for h in hashes:
        r = daemon_other(d_rpc, "get_transactions", {"txs_hashes": [h], "decode_as_json": True})
        txs[h] = json.loads(r["txs"][0]["as_json"])
    spend_pubs = {}
    for s in subs:
        data = None
        from_addr = cw.result(dev.request(cw.MSG_GET_ADDRESS, cw.tlv(cw.T_PATH, PATH) +
                                          (cw.tlv(T_XMR_SUB, struct.pack("<II", *s)) if s != (0, 0) else b"")))
        data = b58decode_monero(from_addr["address"])
        spend_pubs[s] = data[1:33]
    jobs = []
    for t in transfers:
        tx = txs[t["tx_hash"]]
        P = bytes.fromhex(t["pubkey"])
        keys = [o["target"].get("tagged_key", {}).get("key") or o["target"].get("key") for o in tx["vout"]]
        index = keys.index(P.hex())
        main_R, extra_Rs = parse_extra(tx["extra"])
        sub = (t["subaddr_index"]["major"], t["subaddr_index"]["minor"])
        cands = ([extra_Rs[index]] if index < len(extra_Rs) else []) + [main_R]
        R = next((c for c in cands if output_key(view, c, index, spend_pubs[sub]) == P), None)
        jobs.append((R, index, sub, P))
    check(all(j[0] for j in jobs), f"host matched every output to its transaction key ({sum(1 for j in jobs if j[0])}/{len(jobs)})")

    # Without an approved sync the device answers nothing.
    r = cw.result(dev.request(MSG_XMR_KEY_IMAGE, cw.tlv(T_XMR_TXPUB, jobs[0][0]) + cw.tlv(T_XMR_INDEX, struct.pack("<I", jobs[0][1])) +
                              cw.tlv(T_XMR_OUTKEY, jobs[0][3])))
    check(r["status"] == "bad request", f"key image without an approved sync refused ({r.get('message')})")

    # The sync: one approval for all outputs, then one request each.
    r = cw.result(dev.request(MSG_XMR_KI_SYNC, cw.tlv(cw.T_PATH, PATH) + cw.tlv(cw.T_LEN, struct.pack("<Q", len(jobs)))))
    check(r["status"] == "ok", f"key image sync for {len(jobs)} outputs approved on the device")
    signed = []
    for R, index, sub, P in jobs:
        resp = dev.request(MSG_XMR_KEY_IMAGE, cw.tlv(T_XMR_TXPUB, R) + cw.tlv(T_XMR_INDEX, struct.pack("<I", index)) +
                           cw.tlv(T_XMR_OUTKEY, P) + cw.tlv(T_XMR_SUB, struct.pack("<II", *sub)))
        if cw.result(resp)["status"] == "ok":
            signed.append({"key_image": resp[T_XMR_KI].hex(), "signature": resp[cw.T_SIG].hex()})
    check(len(signed) == len(jobs), f"device returned {len(signed)} key images with proofs")
    r = cw.result(dev.request(MSG_XMR_KEY_IMAGE, cw.tlv(T_XMR_TXPUB, jobs[0][0]) + cw.tlv(T_XMR_INDEX, struct.pack("<I", jobs[0][1])) +
                              cw.tlv(T_XMR_OUTKEY, jobs[0][3])))
    check(r["status"] == "bad request", "one more than approved: refused")

    # First a tampered proof: the same wallet code must reject it. (Before the real
    # import: wallet2 skips re-checking key images it already knows.)
    bad = [dict(s) for s in signed]
    sig = bytearray.fromhex(bad[0]["signature"])
    sig[40] ^= 1
    bad[0]["signature"] = sig.hex()
    try:
        rpc(w_rpc, "import_key_images", {"signed_key_images": bad})
        rejected = False
    except RuntimeError:
        rejected = True
    check(rejected, "a tampered proof is rejected by monero-wallet-rpc")

    # Monero's wallet checks every proof against the output's key, then knows the balance.
    try:
        imp = rpc(w_rpc, "import_key_images", {"signed_key_images": signed})
        ok = True
    except RuntimeError as e:
        imp, ok = {"error": str(e)}, False
    check(ok, f"monero-wallet-rpc import_key_images accepted all {len(signed)} proofs: {imp}")
    total = sum(t["amount"] for t in transfers)
    check(ok and imp.get("unspent") == total and imp.get("spent") == 0,
          f"wallet now knows the outputs are unspent: {total / 1e12:.6f} XMR")


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode_monero(s):
    """Monero base58: 11-character blocks -> 8 bytes (the last block shorter)."""
    sizes = {2: 1, 3: 2, 5: 3, 6: 4, 7: 5, 9: 6, 10: 7, 11: 8}
    out = b""
    for i in range(0, len(s), 11):
        block = s[i:i + 11]
        n = 0
        for ch in block:
            n = n * 58 + B58.index(ch)
        out += n.to_bytes(sizes[len(block)], "big")
    return out


if __name__ == "__main__":
    sys.exit(main())
