#!/usr/bin/env python3
"""Talk to a clearsign device (or the simulator) over the clearsign protocol.

Transports:  tcp:127.0.0.1:7777 (simulator, CLEARSIGN_SIM_PORT)  or a serial
device such as /dev/ttyACM0 (ESP32-S3 USB Serial/JTAG). Standard library only.

    cswallet.py tcp:127.0.0.1:7777 info
    cswallet.py tcp:127.0.0.1:7777 address --show
    cswallet.py tcp:127.0.0.1:7777 sign-eth 02ef0107...
    cswallet.py tcp:127.0.0.1:7777 sign-hl withdraw --to 0x7a16... --amount 250.5
    cswallet.py tcp:127.0.0.1:7777 btc-xpub                      # account 0, for a watch-only wallet
    cswallet.py tcp:127.0.0.1:7777 address --path "m/84'/0'/0'/0/0" --show
    cswallet.py tcp:127.0.0.1:7777 sign-psbt tx.psbt --out signed.psbt
    cswallet.py tcp:127.0.0.1:7777 address --path "m/44'/501'/0'/0'"
    cswallet.py tcp:127.0.0.1:7777 sign-sol <message hex>          # serialized Solana message
    cswallet.py tcp:127.0.0.1:7777 xmr-address --sub 0/1 --show    # Monero (sub)address on the device
    cswallet.py tcp:127.0.0.1:7777 xmr-watch-key                   # view key for a watch-only wallet
"""
import base64
import hashlib
import argparse
import json
import os
import socket
import struct
import sys
import termios
import time
import zlib

VERSION = 1
MSG_INFO, MSG_GET_ADDRESS, MSG_SHOW_ADDRESS, MSG_SIGN_EVM_TX, MSG_SIGN_HL = 0x01, 0x02, 0x03, 0x10, 0x11
T_PATH, T_RAW = 0x01, 0x02
MSG_SIGN_MESSAGE, T_MSG = 0x14, 0x50
MSG_UPLOAD, MSG_SIGN_PSBT, MSG_PSBT_SIG, MSG_GET_XPUB = 0x20, 0x21, 0x22, 0x23
MSG_SIGN_SOL, T_SIG, T_SOL_OWNERS = 0x30, 0x67, 0x68
MSG_XMR_WATCH_KEY, T_XMR_SUB, T_XMR_VIEW = 0x41, 0x69, 0x6a
SOL_PATH = "m/44'/501'/0'/0'"
T_OFFSET, T_DATA, T_LEN, T_HASH, T_INDEX, T_XPUB, T_FINGERPRINT, T_PUBKEY = 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x26
T_HL_KIND, T_HL_MAINNET, T_HL_SIG_CHAIN, T_HL_DEST, T_HL_AMOUNT = 0x10, 0x11, 0x12, 0x13, 0x14
T_HL_TOKEN, T_HL_AGENT, T_HL_AGENT_NAME, T_HL_TIME = 0x15, 0x16, 0x17, 0x18
T_R, T_S, T_V, T_ADDRESS, T_TEXT, T_STATUS = 0x20, 0x21, 0x22, 0x23, 0x24, 0x25
STATUS = {0: "ok", 1: "rejected", 2: "refused", 3: "busy", 4: "bad request"}
HL_KINDS = {"withdraw": 0, "usdsend": 1, "spotsend": 2, "approveagent": 3}
DEFAULT_PATH = "m/44'/60'/0'/0/0"


def tlv(tag, value):
    if isinstance(value, str):
        value = value.encode()
    return struct.pack("<BH", tag, len(value)) + value


def parse_tlv(payload):
    out, i = {}, 0
    while i < len(payload):
        tag, n = struct.unpack_from("<BH", payload, i)
        out[tag] = payload[i + 3:i + 3 + n]
        i += 3 + n
    return out


class Device:
    def __init__(self, target):
        if target.startswith("tcp:"):
            host, port = target[4:].rsplit(":", 1)
            self.sock = socket.create_connection((host, int(port)))
            self.fd = None
        else:
            self.sock = None
            self.fd = os.open(target, os.O_RDWR | os.O_NOCTTY)
            attrs = termios.tcgetattr(self.fd)
            attrs[0] = attrs[1] = attrs[3] = 0          # raw: no input/output/local processing
            attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
            attrs[4] = attrs[5] = termios.B115200       # ignored by USB CDC, harmless
            termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        self.seq = 0
        self.buf = b""

    def _send(self, data):
        if self.sock:
            self.sock.sendall(data)
        else:
            os.write(self.fd, data)

    def _recv(self):
        if self.sock:
            data = self.sock.recv(4096)
            if not data:
                raise ConnectionError("device closed the connection")
            return data
        return os.read(self.fd, 4096)

    def request(self, mtype, payload=b"", timeout=300):
        self.seq = (self.seq + 1) & 0xFF
        head = struct.pack("<2sBBBH", b"CS", VERSION, mtype, self.seq, len(payload))
        frame = head + payload
        self._send(frame + struct.pack("<I", zlib.crc32(frame)))
        deadline = time.time() + timeout
        while time.time() < deadline:
            i = self.buf.find(b"CS")
            if i < 0:
                self.buf = self.buf[-1:]
            else:
                self.buf = self.buf[i:]
                if len(self.buf) >= 7:
                    _, ver, rtype, rseq, n = struct.unpack_from("<2sBBBH", self.buf)
                    if len(self.buf) >= 11 + n:
                        body = self.buf[:7 + n]
                        crc, = struct.unpack_from("<I", self.buf, 7 + n)
                        if ver == VERSION and crc == zlib.crc32(body) and rseq == self.seq \
                                and rtype == (mtype | 0x80):
                            self.buf = self.buf[11 + n:]
                            return parse_tlv(body[7:])
                        self.buf = self.buf[2:]  # not ours / corrupt: resync
                        continue
            self.buf += self._recv()
        raise TimeoutError("no response from device")


def result(resp):
    out = {"status": STATUS.get(resp.get(T_STATUS, b"\xff")[0], "?")}
    if T_TEXT in resp:
        out["message"] = resp[T_TEXT].decode()
    if T_ADDRESS in resp:
        out["address"] = resp[T_ADDRESS].decode()
    if T_R in resp:
        out["r"] = "0x" + resp[T_R].hex()
        out["s"] = "0x" + resp[T_S].hex()
        if T_V in resp:
            out["v"] = resp[T_V][0]
    return out


def sign_hl(dev, kind, path=DEFAULT_PATH, mainnet=True, sig_chain=0x66eee, to="", amount="", token="",
            agent="", agent_name="", time_ms=None):
    p = tlv(T_PATH, path) + tlv(T_HL_KIND, bytes([HL_KINDS[kind]])) + tlv(T_HL_MAINNET, bytes([int(mainnet)]))
    p += tlv(T_HL_SIG_CHAIN, struct.pack("<Q", sig_chain))
    p += tlv(T_HL_TIME, struct.pack("<Q", time_ms if time_ms is not None else int(time.time() * 1000)))
    for tag, val in ((T_HL_DEST, to), (T_HL_AMOUNT, amount), (T_HL_TOKEN, token), (T_HL_AGENT, agent)):
        if val:
            p += tlv(tag, val.lower() if tag in (T_HL_DEST, T_HL_AGENT) else val)
    if kind == "approveagent":
        p += tlv(T_HL_AGENT_NAME, agent_name)
    return result(dev.request(MSG_SIGN_HL, p))


# ---- Bitcoin ----
def _varint(b, i):
    n = b[i]
    if n < 0xfd:
        return n, i + 1
    size = {0xfd: 2, 0xfe: 4, 0xff: 8}[n]
    return int.from_bytes(b[i + 1:i + 1 + size], "little"), i + 1 + size


def _enc_varint(n):
    if n < 0xfd:
        return bytes([n])
    return b"\xfd" + n.to_bytes(2, "little") if n <= 0xffff else b"\xfe" + n.to_bytes(4, "little")


def _map_end(b, i):
    """Index just past the map starting at i (after its 0x00 terminator)."""
    while True:
        kl, i = _varint(b, i)
        if kl == 0:
            return i
        i += kl
        vl, i = _varint(b, i)
        i += vl


def _der(r, s):
    def enc(x):
        x = x.lstrip(b"\x00") or b"\x00"
        return b"\x02" + bytes([len(x) + (x[0] >= 0x80)]) + (b"\x00" if x[0] >= 0x80 else b"") + x
    body = enc(r) + enc(s)
    return b"\x30" + bytes([len(body)]) + body


def add_partial_sigs(psbt, sigs):
    """Insert PSBT_IN_PARTIAL_SIG (pubkey -> DER || SIGHASH_ALL) into each input map."""
    # Input count, from the unsigned tx in the global map.
    i, nin = 5, None
    while True:
        kl, i = _varint(psbt, i)
        if kl == 0:
            break
        key = psbt[i:i + kl]
        vl, i = _varint(psbt, i + kl)
        if key == b"\x00":
            nin, _ = _varint(psbt, i + 4)  # after the tx version
        i += vl
    out, prev = bytearray(psbt[:i]), i
    for k in range(nin):
        end = _map_end(psbt, prev)
        if sigs[k][0] == "tr":  # PSBT_IN_TAP_KEY_SIG: 64-byte BIP340 sig (+ sighash byte unless DEFAULT)
            _, sig, sighash = sigs[k]
            val = sig + (bytes([sighash]) if sighash else b"")
            out += psbt[prev:end - 1] + _enc_varint(1) + b"\x13" + _enc_varint(len(val)) + val + b"\x00"
        else:  # PSBT_IN_PARTIAL_SIG: pubkey -> DER || SIGHASH_ALL
            _, pub, r, s_ = sigs[k]
            sig = _der(r, s_) + b"\x01"
            out += psbt[prev:end - 1] + _enc_varint(34) + b"\x02" + pub + _enc_varint(len(sig)) + sig + b"\x00"
        prev = end
    return bytes(out + psbt[prev:])


def sign_psbt(dev, psbt, chunk=900):
    for off in range(0, len(psbt), chunk):
        r = result(dev.request(MSG_UPLOAD, tlv(T_OFFSET, struct.pack("<Q", off)) + tlv(T_DATA, psbt[off:off + chunk])))
        if r["status"] != "ok":
            return r, None
    resp = dev.request(MSG_SIGN_PSBT, tlv(T_LEN, struct.pack("<Q", len(psbt))) + tlv(T_HASH, hashlib.sha256(psbt).digest()))
    r = result(resp)
    if r["status"] != "ok":
        return r, None
    sigs, k = [], 0
    while True:
        resp = dev.request(MSG_PSBT_SIG, tlv(T_INDEX, bytes([k])))
        if result(resp)["status"] != "ok":
            break
        if T_SIG in resp:
            sigs.append(("tr", resp[T_SIG], resp[T_V][0]))
        else:
            sigs.append(("ecdsa", resp[T_PUBKEY], resp[T_R], resp[T_S]))
        k += 1
    r["inputs_signed"] = k
    return r, add_partial_sigs(psbt, sigs)


def sign_sol(dev, message, path=SOL_PATH, owners=b""):
    """owners: 32-byte wallets that may own token-transfer destinations (hints; the device re-derives)."""
    payload = tlv(T_PATH, path) + tlv(T_RAW, message) + (tlv(T_SOL_OWNERS, owners) if owners else b"")
    resp = dev.request(MSG_SIGN_SOL, payload)
    out = result(resp)
    if T_SIG in resp:
        out["signature"] = resp[T_SIG].hex()
        out["pubkey"] = resp[T_PUBKEY].hex()
    return out, resp.get(T_SIG)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="tcp:HOST:PORT or a serial device path")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info")
    a = sub.add_parser("address")
    a.add_argument("--path", default=DEFAULT_PATH)
    a.add_argument("--show", action="store_true", help="show it on the device screen to compare")
    e = sub.add_parser("sign-eth", help="sign an unsigned EIP-1559 transaction (hex)")
    e.add_argument("raw")
    e.add_argument("--path", default=DEFAULT_PATH)
    m = sub.add_parser("sign-message", help="personal_sign: Sign-In-With-Ethereum or plain text")
    m.add_argument("text", help="the message; \\n for newlines")
    m.add_argument("--path", default=DEFAULT_PATH)
    x = sub.add_parser("btc-xpub", help="account extended public key (BIP84) + master fingerprint")
    x.add_argument("--path", default="m/84'/0'/0'", help="m/84'/0'/0' (native SegWit) or m/86'/0'/0' (Taproot)")
    b = sub.add_parser("sign-psbt", help="sign a Bitcoin PSBT (base64 or binary file)")
    b.add_argument("file")
    b.add_argument("--out", help="write the PSBT with signatures (base64)")
    so = sub.add_parser("sign-sol", help="sign a serialized Solana message (hex)")
    so.add_argument("message")
    so.add_argument("--path", default=SOL_PATH)
    so.add_argument("--owner", action="append", default=[], help="recipient wallet (hex, 32 bytes) for token transfers")
    xa = sub.add_parser("xmr-address", help="Monero primary address or subaddress")
    xa.add_argument("--account", type=int, default=0)
    xa.add_argument("--sub", default="0/0", help="major/minor (0/0 = primary address)")
    xa.add_argument("--show", action="store_true")
    xw = sub.add_parser("xmr-watch-key", help="Monero private view key (needs a hold on the device)")
    xw.add_argument("--account", type=int, default=0)
    h = sub.add_parser("sign-hl", help="sign a Hyperliquid user action")
    h.add_argument("kind", choices=sorted(HL_KINDS))
    h.add_argument("--path", default=DEFAULT_PATH)
    h.add_argument("--testnet", action="store_true")
    h.add_argument("--sig-chain", type=lambda x: int(x, 0), default=0x66eee)
    h.add_argument("--to", default="")
    h.add_argument("--amount", default="")
    h.add_argument("--token", default="")
    h.add_argument("--agent", default="")
    h.add_argument("--agent-name", default="")
    h.add_argument("--time", type=int, default=None, help="ms timestamp (default: now)")
    args = ap.parse_args()

    dev = Device(args.target)
    if args.cmd == "info":
        out = result(dev.request(MSG_INFO))
    elif args.cmd == "address":
        out = result(dev.request(MSG_SHOW_ADDRESS if args.show else MSG_GET_ADDRESS, tlv(T_PATH, args.path)))
    elif args.cmd == "sign-eth":
        raw = bytes.fromhex(args.raw[2:] if args.raw.startswith("0x") else args.raw)
        out = result(dev.request(MSG_SIGN_EVM_TX, tlv(T_PATH, args.path) + tlv(T_RAW, raw)))
    elif args.cmd == "btc-xpub":
        resp = dev.request(MSG_GET_XPUB, tlv(T_PATH, args.path))
        out = result(resp)
        if out["status"] == "ok":
            fp = resp[T_FINGERPRINT].hex()
            kind = "tr" if args.path.startswith("m/86") else "wpkh"
            out.update(xpub=resp[T_XPUB].decode(), fingerprint=fp,
                       descriptor=f"{kind}([{fp}/{args.path[2:].replace(chr(39), 'h')}]{resp[T_XPUB].decode()}/<0;1>/*)")
    elif args.cmd == "sign-psbt":
        data = open(args.file, "rb").read()
        raw = data if data.startswith(b"psbt\xff") else base64.b64decode(data.strip())
        out, signed = sign_psbt(dev, raw)
        if signed is not None:
            text = base64.b64encode(signed).decode()
            if args.out:
                open(args.out, "w").write(text + "\n")
            else:
                out["psbt"] = text
    elif args.cmd == "sign-sol":
        out, _ = sign_sol(dev, bytes.fromhex(args.message), args.path, b"".join(bytes.fromhex(o) for o in args.owner))
    elif args.cmd == "xmr-address":
        major, minor = (int(x) for x in args.sub.split("/"))
        p = tlv(T_PATH, f"m/44'/128'/{args.account}'") + (tlv(T_XMR_SUB, struct.pack("<II", major, minor)) if major or minor else b"")
        out = result(dev.request(MSG_SHOW_ADDRESS if args.show else MSG_GET_ADDRESS, p))
    elif args.cmd == "xmr-watch-key":
        resp = dev.request(MSG_XMR_WATCH_KEY, tlv(T_PATH, f"m/44'/128'/{args.account}'"))
        out = result(resp)
        if T_XMR_VIEW in resp:
            out["view_key"] = resp[T_XMR_VIEW].hex()
    elif args.cmd == "sign-message":
        text = args.text.replace("\\n", "\n").encode()
        out = result(dev.request(MSG_SIGN_MESSAGE, tlv(T_PATH, args.path) + tlv(T_MSG, text)))
    else:
        out = sign_hl(dev, args.kind, args.path, not args.testnet, args.sig_chain, args.to, args.amount,
                      args.token, args.agent, args.agent_name, args.time)
    print(json.dumps(out, indent=2))
    return 0 if out["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
