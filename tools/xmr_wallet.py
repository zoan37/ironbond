#!/usr/bin/env python3
"""Monero with the Ironbond device: a view-only wallet plus the device as signer.

    xmr_wallet.py init [--restore-height N]   view-only wallet from the device's address + view key
    xmr_wallet.py sync                        refresh; the device signs key images (balance becomes exact)
    xmr_wallet.py balance
    xmr_wallet.py send ADDRESS AMOUNT         e.g. send 4... 0.25   (reviewed and approved on the device)

Options: --device tcp:127.0.0.1:7777 (or a serial port), --wallet-rpc http://127.0.0.1:18083,
--daemon http://127.0.0.1:18081, --account 0. Needs monerod (your node) and monero-wallet-rpc
(started with --wallet-dir and --daemon-address pointing at it), PyNaCl and pycryptodome.

The view-only wallet sees incoming payments; spending, key images and the view-key export
all need the device. See docs/monero.md.
"""
import argparse
import json
import os
import struct
import sys
import urllib.request
from decimal import Decimal

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ironbond as cw  # noqa: E402
import xmr_tx as xt  # noqa: E402

MSG_XMR_WATCH_KEY, MSG_XMR_KI_SYNC, MSG_XMR_KEY_IMAGE = 0x41, 0x42, 0x43
T_XMR_SUB, T_XMR_VIEW, T_XMR_TXPUB, T_XMR_OUTKEY, T_XMR_KI, T_XMR_INDEX = 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E


class WalletRpc:
    def __init__(self, url):
        self.url = url.rstrip("/")

    def __call__(self, method, params=None):
        req = urllib.request.Request(self.url + "/json_rpc", json.dumps({"jsonrpc": "2.0", "id": "0", "method": method,
                                                                          "params": params or {}}).encode(),
                                     {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=600) as r:
            out = json.load(r)
        if "error" in out:
            raise RuntimeError(f"{method}: {out['error'].get('message', out['error'])}")
        return out["result"]


class XmrWallet:
    def __init__(self, dev, wallet_rpc, daemon_url, account=0):
        self.dev, self.w, self.daemon, self.account = dev, wallet_rpc, xt.Daemon(daemon_url), account
        self.path = f"m/44'/128'/{account}'"
        self._tx_cache = {}
        self._ring_cache = {}

    def device_address(self):
        return cw.result(self.dev.request(cw.MSG_GET_ADDRESS, cw.tlv(cw.T_PATH, self.path)))["address"]

    def filename(self, addr=None):
        addr = addr or self.device_address()
        return f"ironbond-{addr[:12]}"

    def _verify_wallet_address(self, expected_addr):
        got = self.w("get_address", {"account_index": 0})["address"]
        if got != expected_addr:
            raise RuntimeError(f"view-only wallet address mismatch: wallet has {got}, device has {expected_addr}")

    def init(self, restore_height=0):
        addr = self.device_address()
        fname = self.filename(addr)
        opened = False
        try:
            self.w("open_wallet", {"filename": fname, "password": ""})
            opened = True
        except RuntimeError:
            pass
        if opened:
            # Never fall through to private view-key export if an existing wallet
            # opens with a mismatched primary address.
            self._verify_wallet_address(addr)
            return f"opened existing view-only wallet for {addr}"
        resp = self.dev.request(MSG_XMR_WATCH_KEY, cw.tlv(cw.T_PATH, self.path))
        res = cw.result(resp)
        if res["status"] != "ok":
            raise RuntimeError(f"device: {res}")
        if res.get("address") and res["address"] != addr:
            raise RuntimeError(f"device watch-key address mismatch: {res['address']} != {addr}")
        view_sec = resp[T_XMR_VIEW]
        addr_view_pub = xt.b58decode_monero(addr)[33:65]
        if xt.mulG(int.from_bytes(view_sec, "little")) != addr_view_pub:
            raise RuntimeError("device returned view key that does not match primary address")
        self.w("generate_from_keys", {"filename": fname, "address": addr, "viewkey": view_sec.hex(),
                                      "password": "", "restore_height": restore_height})
        self._verify_wallet_address(addr)
        return f"created view-only wallet for {addr}"

    def open(self):
        addr = self.device_address()
        self.w("open_wallet", {"filename": self.filename(addr), "password": ""})
        self._verify_wallet_address(addr)

    def outputs(self, all_accounts=False, skip_spent=False):
        view = bytes.fromhex(self.w("query_key", {"key_type": "view_key"})["key"])
        cache = {}

        def spend_pub(sub):
            if sub not in cache:
                a = self.w("get_address", {"account_index": sub[0], "address_index": [sub[1]]})["addresses"][0]["address"]
                cache[sub] = xt.b58decode_monero(a)[1:33]
            return cache[sub]
        params = {"transfer_type": "all", "verbose": True}
        if all_accounts:
            params["all_accounts"] = True
        transfers = self.w("incoming_transfers", params).get("transfers", [])
        return transfers, xt.owned_outputs(self.daemon, transfers, view, spend_pub,
                                           tx_cache=self._tx_cache, skip_spent=skip_spent)

    def sync(self):
        """Refresh, then have the device sign key images for every output (one approval)."""
        self.open()
        self.w("refresh")
        # Request all internal wallet2 accounts so transfer ordering matches import_key_images(offset=0).
        transfers, owned = self.outputs(all_accounts=True, skip_spent=False)
        if not transfers:
            return {"outputs": 0}
        by_key = {(o["tx_hash"], o["global"]): o for o in owned}
        missing = [t["pubkey"] for t in transfers if (t["tx_hash"], t["global_index"]) not in by_key]
        if missing:
            raise RuntimeError(f"could not derive tx pubkey for {len(missing)} transfer(s); aborting key-image sync")
        r = cw.result(self.dev.request(MSG_XMR_KI_SYNC, cw.tlv(cw.T_PATH, self.path) + cw.tlv(cw.T_LEN, struct.pack("<Q", len(transfers)))))
        if r["status"] != "ok":
            raise RuntimeError(f"device: {r}")
        signed = []
        for t in transfers:  # in the wallet's global m_transfers order, as import_key_images expects
            o = by_key[(t["tx_hash"], t["global_index"])]
            resp = self.dev.request(MSG_XMR_KEY_IMAGE, cw.tlv(T_XMR_TXPUB, o["tx_pub"]) + cw.tlv(T_XMR_INDEX, struct.pack("<I", o["out_index"])) +
                                    cw.tlv(T_XMR_OUTKEY, o["P"]) + cw.tlv(T_XMR_SUB, struct.pack("<II", o["major"], o["minor"])))
            if cw.result(resp)["status"] != "ok":
                raise RuntimeError(f"device refused a key image: {cw.result(resp)}")
            signed.append({"key_image": resp[T_XMR_KI].hex(), "signature": resp[cw.T_SIG].hex()})
        imp = self.w("import_key_images", {"offset": 0, "signed_key_images": signed})
        return {"outputs": len(signed), "spent": imp["spent"], "unspent": imp["unspent"]}

    def balance(self):
        self.open()
        # Each --account selects a separate BIP44 wallet (m/44'/128'/account'),
        # whose imported primary wallet2 account is always index 0.
        b = self.w("get_balance", {"account_index": 0})
        return b["balance"], b["unlocked_balance"]

    def send(self, address, amount):
        self.sync()
        _, owned = self.outputs(all_accounts=False, skip_spent=True)
        srcs, dests, fee = xt.plan_transfer(self.daemon, owned, [(address, amount)], ring_cache=self._ring_cache)
        tx, info = xt.sign_with_device(self.dev, cw, self.path, fee, dests, srcs)  # review + approval on the device
        res = self.daemon.other("send_raw_transaction", {"tx_as_hex": tx.hex(), "do_not_relay": False})
        if res.get("status") != "OK" or res.get("not_relayed"):
            raise RuntimeError(f"daemon rejected the transaction: {res}")
        for s in srcs:
            self._ring_cache.pop(s["global"], None)
        return info["txid"], fee


def xmr(piconero):
    return f"{Decimal(piconero) / Decimal(10**12):f} XMR"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--device", default="tcp:127.0.0.1:7777")
    ap.add_argument("--wallet-rpc", default="http://127.0.0.1:18083")
    ap.add_argument("--daemon", default="http://127.0.0.1:18081")
    ap.add_argument("--account", type=int, default=0)
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init")
    i.add_argument("--restore-height", type=int, default=0)
    sub.add_parser("sync")
    sub.add_parser("balance")
    s = sub.add_parser("send")
    s.add_argument("address")
    s.add_argument("amount", help="in XMR, e.g. 0.25")
    a = ap.parse_args()
    w = XmrWallet(cw.Device(a.device), WalletRpc(a.wallet_rpc), a.daemon, a.account)
    if a.cmd == "init":
        print(w.init(a.restore_height))
    elif a.cmd == "sync":
        r = w.sync()
        print(f"{r['outputs']} outputs; key images from the device" + (f": unspent {xmr(r['unspent'])}" if r["outputs"] else ""))
    elif a.cmd == "balance":
        b, u = w.balance()
        print(f"balance {xmr(b)} (unlocked {xmr(u)}); run sync first for an exact figure")
    elif a.cmd == "send":
        dec = Decimal(a.amount)
        if not dec.is_finite() or dec <= 0:
            raise ValueError(f"invalid XMR amount: {a.amount!r}")
        num, den = dec.as_integer_ratio()
        amount, rem = divmod(num * 10**12, den)
        if rem != 0 or amount <= 0 or amount >= 2**64:
            raise ValueError(f"XMR amount invalid or has more than 12 decimal places: {a.amount!r}")
        print("Review and approve on the device...")
        txid, fee = w.send(a.address, amount)
        print(f"sent {xmr(amount)} (fee {xmr(fee)}): {txid}")


if __name__ == "__main__":
    main()
