#!/usr/bin/env python3
"""Monero transfers end to end: the device signs, Monero's own daemon accepts and mines.

    <venv>/bin/python tools/xmr_spend_regtest_test.py   (needs monerod + monero-wallet-rpc,
                                                         build/host/sim, PyNaCl, pycryptodome)

1. monerod on regtest; a throwaway wallet pays the device (primary address and a
   subaddress), and blocks are mined to the device too.
2. A view-only wallet made from the device's view key finds the outputs; the device
   exports their key images (as in xmr_regtest_test.py).
3. The device signs transfers built by tools/xmr_tx.py (rings from the daemon, the
   range proof on the host): one input to a standard address with change; then a
   coinbase input plus a subaddress input to a standard address and a subaddress,
   with change to a subaddress. monerod verifies the CLSAGs, the range proof and the
   balance, and mines them; the recipient's wallet sees the amounts.
4. A tampered output key is rejected by monerod; a lying input amount, unsorted
   inputs and an absurd fee are refused by the device.
"""
import os
import random
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ironbond as cw  # noqa: E402
import xmr_tx as xt  # noqa: E402
from xmr_regtest_test import b58decode_monero, derivation, free_port, output_key, parse_extra, rpc, wait_rpc  # noqa: E402

PATH = "m/44'/128'/0'"
MSG_XMR_WATCH_KEY, MSG_XMR_KI_SYNC, MSG_XMR_KEY_IMAGE = 0x41, 0x42, 0x43
T_XMR_SUB, T_XMR_VIEW, T_XMR_TXPUB, T_XMR_OUTKEY, T_XMR_KI, T_XMR_INDEX = 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E
failures = 0


def check(cond, msg):
    global failures
    print(("ok    " if cond else "FAIL  ") + msg)
    failures += 0 if cond else 1


def main():
    import shutil
    for tool in ("monerod", "monero-wallet-rpc"):
        if not shutil.which(tool):
            print(f"SKIP: {tool} not found")
            return 77
    tmp = tempfile.TemporaryDirectory()
    d_rpc, d_p2p, d_zmq, w_rpc = free_port(), free_port(), free_port(), free_port()
    log = os.path.join(tmp.name, "monerod.log")
    procs = [subprocess.Popen(["monerod", "--regtest", "--offline", "--fixed-difficulty", "1", "--no-igd", "--non-interactive",
                               "--data-dir", os.path.join(tmp.name, "chain"), "--rpc-bind-port", str(d_rpc),
                               "--p2p-bind-port", str(d_p2p), "--zmq-rpc-bind-port", str(d_zmq), "--disable-dns-checkpoints",
                               "--check-updates", "disabled", "--rpc-ssl", "disabled", "--log-level", "1", "--log-file", log],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
    os.makedirs(os.path.join(tmp.name, "wallets"))
    procs.append(subprocess.Popen(["monero-wallet-rpc", "--wallet-dir", os.path.join(tmp.name, "wallets"), "--rpc-bind-port", str(w_rpc),
                                   "--disable-rpc-login", "--rpc-ssl", "disabled", "--daemon-ssl", "disabled",
                                   "--daemon-address", f"127.0.0.1:{d_rpc}", "--non-interactive", "--log-level", "0",
                                   "--allow-mismatched-daemon-version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    sim_port = random.randint(19000, 19900)
    procs.append(subprocess.Popen([os.path.join(ROOT, "build/host/sim"), "--serve", "approve"],
                                  env={**os.environ, "IRONBOND_SIM_PORT": str(sim_port)}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    try:
        wait_rpc(d_rpc, "get_info")
        for _ in range(100):
            try:
                dev = cw.Device(f"tcp:127.0.0.1:{sim_port}")
                break
            except OSError:
                time.sleep(0.05)
        run(dev, d_rpc, w_rpc, log)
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


def run(dev, d_rpc, w_rpc, log):
    daemon = xt.Daemon(f"http://127.0.0.1:{d_rpc}")

    def address(major, minor):
        tl = cw.tlv(cw.T_PATH, PATH) + (cw.tlv(T_XMR_SUB, struct.pack("<II", major, minor)) if (major, minor) != (0, 0) else b"")
        return cw.result(dev.request(cw.MSG_GET_ADDRESS, tl))["address"]
    a00, a01 = address(0, 0), address(0, 1)
    view = dev.request(MSG_XMR_WATCH_KEY, cw.tlv(cw.T_PATH, PATH))[T_XMR_VIEW]
    spend_pubs = {(0, 0): b58decode_monero(a00)[1:33], (0, 1): b58decode_monero(a01)[1:33]}

    # Fund the device.
    rpc(w_rpc, "create_wallet", {"filename": "funder", "password": "", "language": "English"})
    funder = rpc(w_rpc, "get_address")["address"]
    funder_sub = rpc(w_rpc, "create_address", {"account_index": 0})["address"]
    rpc(d_rpc, "generateblocks", {"amount_of_blocks": 80, "wallet_address": funder})
    rpc(d_rpc, "generateblocks", {"amount_of_blocks": 2, "wallet_address": a00})  # coinbase to the device
    rpc(d_rpc, "generateblocks", {"amount_of_blocks": 70, "wallet_address": funder})
    rpc(w_rpc, "refresh")
    rpc(w_rpc, "transfer", {"destinations": [{"amount": 1_500_000_000_000, "address": a00}, {"amount": 700_000_000_000, "address": a01}]})
    rpc(d_rpc, "generateblocks", {"amount_of_blocks": 12, "wallet_address": funder})
    rpc(w_rpc, "close_wallet")

    # View-only wallet + key images from the device -> owned outputs with all we need.
    rpc(w_rpc, "generate_from_keys", {"filename": "device-view", "address": a00, "viewkey": view.hex(), "password": "", "restore_height": 0})
    rpc(w_rpc, "refresh")
    transfers = rpc(w_rpc, "incoming_transfers", {"transfer_type": "all", "verbose": True})["transfers"]
    owned = []
    for t in transfers:
        tx = __import__("json").loads(daemon.other("get_transactions", {"txs_hashes": [t["tx_hash"]], "decode_as_json": True})["txs"][0]["as_json"])
        P = bytes.fromhex(t["pubkey"])
        keys = [o["target"].get("tagged_key", {}).get("key") or o["target"].get("key") for o in tx["vout"]]
        index = keys.index(P.hex())
        main_R, extra_Rs = parse_extra(tx["extra"])
        sub = (t["subaddr_index"]["major"], t["subaddr_index"]["minor"])
        R = next(c for c in ([extra_Rs[index]] if index < len(extra_Rs) else []) + [main_R]
                 if output_key(view, c, index, spend_pubs[sub]) == P)
        owned.append({"global": t["global_index"], "amount": t["amount"], "tx_pub": R, "out_index": index, "major": sub[0],
                      "minor": sub[1], "coinbase": "gen" in tx["vin"][0], "P": P})
    r = cw.result(dev.request(MSG_XMR_KI_SYNC, cw.tlv(cw.T_PATH, PATH) + cw.tlv(cw.T_LEN, struct.pack("<Q", len(owned)))))
    for o in owned:
        resp = dev.request(MSG_XMR_KEY_IMAGE, cw.tlv(T_XMR_TXPUB, o["tx_pub"]) + cw.tlv(T_XMR_INDEX, struct.pack("<I", o["out_index"])) +
                           cw.tlv(T_XMR_OUTKEY, o["P"]) + cw.tlv(T_XMR_SUB, struct.pack("<II", o["major"], o["minor"])))
        o["key_image"] = resp[T_XMR_KI]
    by = lambda pred: next(o for o in owned if pred(o))
    check(len(owned) >= 4, f"device owns {len(owned)} outputs ({sum(o['coinbase'] for o in owned)} coinbase); key images from the device")

    fee_per_byte = rpc(d_rpc, "get_fee_estimate")["fee"]

    def mine_until(txid, seconds=90):
        # A transaction sent over RPC can sit in Dandelion++'s stem phase (not yet
        # eligible for a block) for a random while, so mine until it's in one.
        end = time.time() + seconds
        while time.time() < end:
            rpc(d_rpc, "generateblocks", {"amount_of_blocks": 1, "wallet_address": funder})
            got = daemon.other("get_transactions", {"txs_hashes": [txid]})
            if got.get("txs") and not got["txs"][0].get("in_pool"):
                return True
            time.sleep(2)
        return False

    def make_srcs(outs):
        srcs = []
        for o in outs:
            idx, P, C = xt.ring_for(daemon, o["global"])
            srcs.append({**o, "ring_idx": idx, "ring_P": P, "ring_C": C, "real": idx.index(o["global"])})
            if P[srcs[-1]["real"]] != o["P"]:
                raise RuntimeError("daemon's output key doesn't match")
        return sorted(srcs, key=lambda s: s["key_image"], reverse=True)  # consensus: inputs by key image, decreasing

    def spend(name, outs, pay, change_sub, extra_n):
        srcs = make_srcs(outs)
        total = sum(o["amount"] for o in outs)
        fee = 0
        for _ in range(3):  # fee depends on size, size (barely) on fee
            fee = xt.tx_weight([s["ring_idx"] for s in srcs], len(pay) + 1, extra_n, fee) * fee_per_byte
        dests = [(addr, amt, None) for addr, amt in pay] + [(None, total - fee - sum(a for _, a in pay), change_sub)]
        tx, info = xt.sign_with_device(dev, cw, PATH, fee, dests, srcs)
        res = daemon.other("send_raw_transaction", {"tx_as_hex": tx.hex(), "do_not_relay": False})
        ok = res.get("status") == "OK" and not res.get("not_relayed")
        if not ok:
            os.system(f"grep -iE 'verif|fail|invalid|reject' {log} | tail -15")
        check(ok, f"{name}: monerod accepted the device's transaction ({len(tx)} bytes, fee {fee / 1e12:.6f} XMR)" + ("" if ok else f": {res}"))
        txid = info["txid"]
        check(mine_until(txid), f"{name}: mined (txid {txid[:16]}...)")
        return txid, tx, srcs, dests, fee

    # 1. One input, standard destination + change to the primary address.
    o1 = by(lambda o: not o["coinbase"] and (o["major"], o["minor"]) == (0, 0))
    txid1, *_ = spend("1 input -> standard address + change", [o1], [(funder, 400_000_000_000)], (0, 0), xt.extra_len(2, 0, True))

    # 2. Coinbase + subaddress inputs -> standard + subaddress destinations, change to a subaddress.
    o2 = [by(lambda o: o["coinbase"]), by(lambda o: (o["major"], o["minor"]) == (0, 1))]
    txid2, *_ = spend("2 inputs (coinbase + subaddress) -> standard + subaddress, change to subaddress", o2,
                      [(funder, 300_000_000_000), (funder_sub, 200_000_000_000)], (0, 1), xt.extra_len(3, 3, False))

    # The recipient's own wallet sees both payments.
    rpc(w_rpc, "close_wallet")
    rpc(w_rpc, "open_wallet", {"filename": "funder", "password": ""})
    rpc(w_rpc, "refresh")
    seen = {}
    for txid in (txid1, txid2):
        try:
            t = rpc(w_rpc, "get_transfer_by_txid", {"txid": txid})
            seen[txid] = sum(d.get("amount", 0) for d in t.get("transfers", [t["transfer"]]) if d.get("type") == "in")
        except RuntimeError as e:
            seen[txid] = str(e)
    check(seen.get(txid1) == 400_000_000_000 and seen.get(txid2) == 500_000_000_000,
          f"recipient wallet received 0.4 XMR and 0.3 + 0.2 XMR: {seen}")

    # 3. Tampering.
    left = [o for o in owned if o not in [o1] + o2]
    o3 = left[0]
    srcs = make_srcs([o3])
    fee = xt.tx_weight([s["ring_idx"] for s in srcs], 2, xt.extra_len(2, 0, True), 10**8) * fee_per_byte

    def flip(outs):
        outs[0]["key"] = xt.mulG(12345)  # send the first output somewhere else
    dests = [(funder, 100_000_000_000, None), (None, o3["amount"] - fee - 100_000_000_000, (0, 0))]
    tx, _ = xt.sign_with_device(dev, cw, PATH, fee, dests, srcs, tamper=flip)
    res = daemon.other("send_raw_transaction", {"tx_as_hex": tx.hex(), "do_not_relay": True})
    check(res.get("status") != "OK", f"host swaps an output key after signing: monerod rejects it ({res.get('status')}, invalid_input={res.get('invalid_input')})")

    lying = [dict(srcs[0], amount=srcs[0]["amount"] + 10**12)]
    try:
        xt.sign_with_device(dev, cw, PATH, fee, [(funder, 100_000_000_000, None), (None, lying[0]["amount"] - fee - 100_000_000_000, (0, 0))], lying)
        check(False, "input amount inflated by the host: device signed anyway")
    except RuntimeError as e:
        check("could not be verified" in str(e), f"input amount inflated by the host: device refuses ({e})")
    if len(left) >= 2:
        two = make_srcs(left[:2])[::-1]  # wrong order
        amt = sum(s["amount"] for s in two)
        try:
            xt.sign_with_device(dev, cw, PATH, fee, [(funder, 100_000_000_000, None), (None, amt - fee - 100_000_000_000, (0, 0))], two)
            check(False, "unsorted inputs: device signed anyway")
        except RuntimeError as e:
            check("could not be verified" in str(e), f"unsorted inputs: device refuses ({e})")
    big = 200_000_000_000  # 0.2 XMR fee: above the refuse limit
    try:
        xt.sign_with_device(dev, cw, PATH, big, [(funder, 100_000_000_000, None), (None, o3["amount"] - big - 100_000_000_000, (0, 0))], srcs)
        check(False, "0.2 XMR fee: device signed anyway")
    except RuntimeError as e:
        check("fee" in str(e).lower(), f"0.2 XMR fee: device refuses ({e})")


    # 4. The user-facing flow (tools/xmr_wallet.py): view-only wallet + device.
    import xmr_wallet as xw
    rpc(d_rpc, "generateblocks", {"amount_of_blocks": 11, "wallet_address": funder})  # unlock the change
    w = xw.XmrWallet(dev, xw.WalletRpc(f"http://127.0.0.1:{w_rpc}"), f"http://127.0.0.1:{d_rpc}")
    msg = w.init()
    synced = w.sync()
    bal, unlocked = w.balance()
    check(synced["outputs"] >= 3 and synced["spent"] > 0 and bal == synced["unspent"],
          f"xmr_wallet init + sync: {synced['outputs']} outputs, spent {synced['spent'] / 1e12} / unspent {synced['unspent'] / 1e12} XMR; balance {bal / 1e12}")
    txid, fee = w.send(funder, 50_000_000_000)
    check(mine_until(txid), f"xmr_wallet send 0.05 XMR: mined ({txid[:16]}..., fee {fee / 1e12} XMR)")
    del msg


if __name__ == "__main__":
    sys.exit(main())
