#!/usr/bin/env python3
"""Bitcoin end to end on regtest: Bitcoin Core builds the PSBTs, the simulator signs
them, and Bitcoin Core finalizes, validates and mines them.

    python3 tools/btc_regtest_test.py      (needs bitcoind on PATH and build/host/sim)

There is no test oracle here: Bitcoin Core's consensus code is the check. Covers
native SegWit (BIP84), Taproot key path (BIP86), a mixed SegWit + Taproot spend,
change back to the device, anti-exfil (ECDSA) signatures, and PSBTs exactly as
Core writes them (non-witness UTXOs, global xpubs, Taproot derivations).
"""
import base64
import hashlib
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import cswallet as cw  # noqa: E402

T_AE_COMMIT, T_AE_DATA, MSG_AE_REVEAL = 0x40, 0x41, 0x13
failures = 0


def check(cond, msg):
    global failures
    print(("ok    " if cond else "FAIL  ") + msg)
    failures += 0 if cond else 1


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Core:
    """Just enough JSON-RPC for bitcoind, with cookie auth."""

    def __init__(self, datadir, port):
        self.datadir, self.port = datadir, port

    def __call__(self, method, *params, wallet=None):
        cookie = open(os.path.join(self.datadir, "regtest", ".cookie")).read().strip()
        url = f"http://127.0.0.1:{self.port}/" + (f"wallet/{wallet}" if wallet else "")
        req = urllib.request.Request(url, json.dumps({"jsonrpc": "1.0", "id": 0, "method": method, "params": list(params)}).encode(),
                                     {"Authorization": "Basic " + base64.b64encode(cookie.encode()).decode(), "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)["result"]
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{method}: {json.load(e)['error']}") from None


def tagged(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def main():
    if not shutil.which("bitcoind"):
        print("SKIP: bitcoind not found")
        return 77
    tmp = tempfile.TemporaryDirectory()
    rpc_port = free_port()
    node = subprocess.Popen(["bitcoind", "-regtest", f"-datadir={tmp.name}", f"-rpcport={rpc_port}", "-listen=0",
                             "-server", "-fallbackfee=0.0001", "-printtoconsole=0"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sim_port = random.randint(19000, 19900)
    sim = subprocess.Popen([os.path.join(ROOT, "build/host/sim"), "--serve", "approve"],
                           env={**os.environ, "CLEARSIGN_SIM_PORT": str(sim_port)},
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        core = Core(tmp.name, rpc_port)
        for _ in range(300):
            try:
                core("getblockchaininfo")
                break
            except (OSError, RuntimeError):
                time.sleep(0.1)
        for _ in range(100):
            try:
                dev = cw.Device(f"tcp:127.0.0.1:{sim_port}")
                break
            except OSError:
                time.sleep(0.05)
        run(core, dev)
    finally:
        try:
            Core(tmp.name, rpc_port)("stop")
        except Exception:
            pass
        node.wait(timeout=60)
        sim.terminate()
        sim.wait()
        tmp.cleanup()
    print(f"{failures} failure(s)")
    return 1 if failures else 0


def run(core, dev):
    print(f"bitcoind {core('getnetworkinfo')['subversion']}")
    core("createwallet", "miner")
    mine_to = core("getnewaddress", wallet="miner")
    core("generatetoaddress", 101, mine_to)

    # A watch-only wallet with the device's account keys, as a coordinator would set it up.
    descs = []
    for purpose, kind in ((84, "wpkh"), (86, "tr")):
        resp = dev.request(cw.MSG_GET_XPUB, cw.tlv(cw.T_PATH, f"m/{purpose}'/1'/0'"))
        tpub, fp = resp[cw.T_XPUB].decode(), resp[cw.T_FINGERPRINT].hex()
        check(tpub.startswith("tpub"), f"testnet account m/{purpose}'/1'/0' as tpub ({tpub[:12]}...), fingerprint {fp}")
        for internal in (False, True):
            d = core("getdescriptorinfo", f"{kind}([{fp}/{purpose}h/1h/0h]{tpub}/{int(internal)}/*)")["descriptor"]
            descs.append({"desc": d, "active": True, "internal": internal, "range": [0, 50], "timestamp": "now"})
    core("createwallet", "dev", True, True)  # watch-only, blank
    check(all(r["success"] for r in core("importdescriptors", descs, wallet="dev")), "Core imported the device's 4 descriptors")

    # Core's first addresses must be the ones the device derives.
    a84 = core("getnewaddress", "", "bech32", wallet="dev")
    a86 = core("getnewaddress", "", "bech32m", wallet="dev")
    for path, addr in (("m/84'/1'/0'/0/0", a84), ("m/86'/1'/0'/0/0", a86)):
        r = cw.result(dev.request(cw.MSG_GET_ADDRESS, cw.tlv(cw.T_PATH, path)))
        # The device shows testnet addresses (tb1); regtest uses the bcrt1 prefix, same program.
        check(r.get("address", "").split("1", 1)[1][:-6] == addr.split("1", 1)[1][:-6],
              f"{path}: device and Core agree ({addr[:16]}...)")

    # Fund 3 SegWit and 3 Taproot outputs.
    for addr in [a84] + [core("getnewaddress", "", "bech32", wallet="dev") for _ in range(2)] + \
                [a86] + [core("getnewaddress", "", "bech32m", wallet="dev") for _ in range(2)]:
        core("sendtoaddress", addr, 0.5, wallet="miner")
    core("generatetoaddress", 1, mine_to)
    utxos = core("listunspent", 1, 9999, wallet="dev")
    wpkh = [u for u in utxos if u["address"].startswith("bcrt1q")]
    tr = [u for u in utxos if u["address"].startswith("bcrt1p")]
    check(len(wpkh) == 3 and len(tr) == 3, f"funded: {len(wpkh)} SegWit + {len(tr)} Taproot UTXOs")

    def spend(name, inputs, change_type, signer):
        dest = core("getnewaddress", wallet="miner")
        funded = core("walletcreatefundedpsbt", [{"txid": u["txid"], "vout": u["vout"]} for u in inputs],
                      [{dest: 0.2}], 0, {"add_inputs": False, "change_type": change_type, "fee_rate": 5}, wallet="dev")
        psbt = base64.b64decode(funded["psbt"])
        signed = signer(psbt)
        if signed is None:
            check(False, f"{name}: device did not sign")
            return
        fin = core("finalizepsbt", base64.b64encode(signed).decode())
        check(fin["complete"], f"{name}: Core finalized the device's signatures ({len(inputs)} input(s), fee {round(funded['fee'] * 1e8)} sat)")
        if not fin["complete"]:
            return
        accept = core("testmempoolaccept", [fin["hex"]])[0]
        check(accept["allowed"], f"{name}: Core's mempool accepts it" + ("" if accept["allowed"] else f": {accept.get('reject-reason')}"))
        txid = core("sendrawtransaction", fin["hex"])
        core("generatetoaddress", 1, mine_to)
        tx = core("gettransaction", txid, wallet="dev")
        check(tx["confirmations"] == 1, f"{name}: mined in block {tx['blockheight']} ({txid[:16]}...)")

    def plain(psbt):
        out, signed = cw.sign_psbt(dev, psbt)
        if out["status"] != "ok":
            print("      device:", out)
        return signed

    def anti_exfil(psbt):
        for off in range(0, len(psbt), 900):
            dev.request(cw.MSG_UPLOAD, cw.tlv(cw.T_OFFSET, struct.pack("<Q", off)) + cw.tlv(cw.T_DATA, psbt[off:off + 900]))
        n = len(core("decodepsbt", base64.b64encode(psbt).decode())["inputs"])
        host = [os.urandom(32) for _ in range(n)]
        resp = dev.request(cw.MSG_SIGN_PSBT, cw.tlv(cw.T_LEN, struct.pack("<Q", len(psbt))) + cw.tlv(cw.T_HASH, hashlib.sha256(psbt).digest()) +
                           cw.tlv(T_AE_COMMIT, b"".join(tagged("s2c/ecdsa/data", h) for h in host)))
        if cw.result(resp)["status"] != "ok":
            print("      device:", cw.result(resp))
            return None
        dev.request(MSG_AE_REVEAL, cw.tlv(T_AE_DATA, b"".join(host)))
        sigs = []
        for k in range(n):
            resp = dev.request(cw.MSG_PSBT_SIG, cw.tlv(cw.T_INDEX, bytes([k])))
            sigs.append(("ecdsa", resp[cw.T_PUBKEY], resp[cw.T_R], resp[cw.T_S]))
        return cw.add_partial_sigs(psbt, sigs)

    spend("SegWit", wpkh[:1], "bech32", plain)
    spend("Taproot", tr[:1], "bech32m", plain)
    spend("SegWit + Taproot", [wpkh[1], tr[1]], "bech32m", plain)
    spend("SegWit with anti-exfil", wpkh[2:3], "bech32", anti_exfil)
    spend("spend of the device's own change", [u for u in core("listunspent", 1, 9999, wallet="dev")
                                                if u["address"].startswith("bcrt1p") and u["txid"] != tr[2]["txid"]][:1],
          "bech32m", plain)

    bal = core("getbalances", wallet="dev")["mine"]["trusted"]
    check(1.0 < bal < 2.0, f"device wallet balance after 5 spends: {bal} BTC")


if __name__ == "__main__":
    sys.exit(main())
