#!/usr/bin/env python3
"""Talk to a ironbond device (or the simulator) over the ironbond protocol.

Transports:  tcp:127.0.0.1:7777 (simulator, IRONBOND_SIM_PORT)  or a serial
device such as /dev/ttyACM0 (ESP32-S3 USB Serial/JTAG). Standard library only.

    ironbond.py tcp:127.0.0.1:7777 info
    ironbond.py tcp:127.0.0.1:7777 address --show
    ironbond.py tcp:127.0.0.1:7777 sign-eth 02ef0107...
    ironbond.py tcp:127.0.0.1:7777 sign-hl withdraw --to 0x7a16... --amount 250.5
    ironbond.py tcp:127.0.0.1:7777 btc-xpub                      # account 0, for a watch-only wallet
    ironbond.py tcp:127.0.0.1:7777 address --path "m/84'/0'/0'/0/0" --show
    ironbond.py tcp:127.0.0.1:7777 sign-psbt tx.psbt --out signed.psbt
    ironbond.py tcp:127.0.0.1:7777 address --path "m/44'/501'/0'/0'"
    ironbond.py tcp:127.0.0.1:7777 sign-sol <message hex>          # serialized Solana message
    ironbond.py tcp:127.0.0.1:7777 xmr-address --sub 0/1 --show    # Monero (sub)address on the device
    ironbond.py tcp:127.0.0.1:7777 xmr-watch-key                   # view key for a watch-only wallet
"""
import base64
import hashlib
import argparse
import json
import os
import re
import select
import socket
import struct
import sys
import termios
import time
import zlib

VERSION = 1
MAX_PAYLOAD = 1024
MSG_INFO, MSG_GET_ADDRESS, MSG_SHOW_ADDRESS, MSG_SIGN_EVM_TX, MSG_SIGN_HL = 0x01, 0x02, 0x03, 0x10, 0x11
MSG_AE_REVEAL = 0x13
T_PATH, T_RAW = 0x01, 0x02
T_AE_COMMIT, T_AE_DATA, T_AE_R0 = 0x40, 0x41, 0x42
MSG_SIGN_MESSAGE, MSG_SIGN_SEAPORT, T_MSG = 0x14, 0x15, 0x50
MSG_UPLOAD, MSG_SIGN_PSBT, MSG_PSBT_SIG, MSG_GET_XPUB, MSG_DOWNLOAD = 0x20, 0x21, 0x22, 0x23, 0x24
MSG_FW_UPLOAD, MSG_FW_COMMIT = 0x60, 0x61
MSG_PQ_GET_PUBKEY, MSG_PQ_SHOW_ADDRESS, MSG_PQ_SIGN = 0x50, 0x51, 0x52
T_PQ_ALG, T_PQ_KIND, T_PQ_CHAIN, T_PQ_TO, T_PQ_ASSET, T_PQ_AMOUNT = 0x80, 0x81, 0x82, 0x83, 0x84, 0x85
T_PQ_NONCE, T_PQ_VAULT = 0x86, 0x87
PQ_ALGS = {1: "ML-DSA-65", 2: "SLH-DSA-128s"}
PQ_ALG_BY_NAME = {"mldsa65": 1, "slh128s": 2}
PQ_KIND_MSG, PQ_KIND_VAULT, PQ_KIND_FW = 1, 2, 3
MSG_SIGN_SOL, T_SIG, T_SOL_OWNERS = 0x30, 0x67, 0x68
MSG_XMR_WATCH_KEY, T_XMR_SUB, T_XMR_VIEW = 0x41, 0x69, 0x6a
SOL_PATH = "m/44'/501'/0'/0'"
T_OFFSET, T_DATA, T_LEN, T_HASH, T_INDEX, T_XPUB, T_FINGERPRINT, T_PUBKEY = 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x26
T_HL_KIND, T_HL_MAINNET, T_HL_SIG_CHAIN, T_HL_DEST, T_HL_AMOUNT = 0x10, 0x11, 0x12, 0x13, 0x14
T_HL_TOKEN, T_HL_AGENT, T_HL_AGENT_NAME, T_HL_TIME, T_HL_WEI, T_HL_FLAG = 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a
T_R, T_S, T_V, T_ADDRESS, T_TEXT, T_STATUS = 0x20, 0x21, 0x22, 0x23, 0x24, 0x25
STATUS = {0: "ok", 1: "rejected", 2: "refused", 3: "busy", 4: "bad request"}
HL_KINDS = {
    "withdraw": 0, "usdsend": 1, "spotsend": 2, "approveagent": 3,
    "cdeposit": 4, "cwithdraw": 5, "delegate": 6, "usdclasstransfer": 7, "approvebuilderfee": 8,
    "acceptterms": 9,
}
DEFAULT_PATH = "m/44'/60'/0'/0/0"


def tlv(tag, value):
    if isinstance(value, str):
        value = value.encode()
    return struct.pack("<BH", tag, len(value)) + value


def parse_tlv(payload):
    out, i = {}, 0
    while i < len(payload):
        if i + 3 > len(payload):
            raise ValueError("truncated TLV header")
        tag, n = struct.unpack_from("<BH", payload, i)
        if i + 3 + n > len(payload):
            raise ValueError("truncated TLV value")
        if tag in out:
            raise ValueError(f"duplicate TLV tag 0x{tag:02x}")
        out[tag] = payload[i + 3:i + 3 + n]
        i += 3 + n
    return out


class Device:
    def __init__(self, target, connect_timeout=30):
        if target.startswith("tcp:"):
            host, port = target[4:].rsplit(":", 1)
            self.sock = socket.create_connection((host, int(port)), timeout=connect_timeout)
            self.sock.setblocking(False)
            self.fd = None
        else:
            self.sock = None
            self.fd = os.open(target, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            attrs = termios.tcgetattr(self.fd)
            attrs[0] = attrs[1] = attrs[3] = 0          # raw: no input/output/local processing
            attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
            attrs[4] = attrs[5] = termios.B115200       # ignored by USB CDC, harmless
            termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
            termios.tcflush(self.fd, termios.TCIOFLUSH)
        self.seq = 0
        self.buf = b""

    def _send(self, data, deadline):
        fd = self.sock if self.sock else self.fd
        view = memoryview(data)
        while view:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out writing to device")
            _, w, _ = select.select([], [fd], [], remaining)
            if not w:
                raise TimeoutError("timed out writing to device")
            try:
                if self.sock:
                    n = self.sock.send(view)
                else:
                    n = os.write(self.fd, view)
            except BlockingIOError:
                continue
            if n <= 0:
                raise ConnectionError("device write failed")
            view = view[n:]

    def _recv(self, remaining):
        if remaining <= 0:
            raise TimeoutError("no response from device")
        fd = self.sock if self.sock else self.fd
        r, _, _ = select.select([fd], [], [], remaining)
        if not r:
            raise TimeoutError("no response from device")
        try:
            if self.sock:
                data = self.sock.recv(4096)
                if not data:
                    raise ConnectionError("device closed the connection")
                return data
            data = os.read(self.fd, 4096)
            if not data:
                raise ConnectionError("device disconnected")
            return data
        except BlockingIOError:
            return b""

    def request(self, mtype, payload=b"", timeout=300):
        if len(payload) > MAX_PAYLOAD:
            raise ValueError(f"payload too large ({len(payload)} > {MAX_PAYLOAD})")
        self.seq = (self.seq + 1) & 0xFF
        head = struct.pack("<2sBBBH", b"CS", VERSION, mtype, self.seq, len(payload))
        frame = head + payload
        deadline = time.monotonic() + timeout
        self._send(frame + struct.pack("<I", zlib.crc32(frame)), deadline)
        while time.monotonic() < deadline:
            i = self.buf.find(b"CS")
            if i < 0:
                self.buf = self.buf[-1:]
            else:
                self.buf = self.buf[i:]
                if len(self.buf) >= 7:
                    _, ver, rtype, rseq, n = struct.unpack_from("<2sBBBH", self.buf)
                    if ver != VERSION or n > MAX_PAYLOAD:
                        self.buf = self.buf[1:]
                        continue
                    if len(self.buf) >= 11 + n:
                        body = self.buf[:7 + n]
                        crc, = struct.unpack_from("<I", self.buf, 7 + n)
                        if crc == zlib.crc32(body):
                            self.buf = self.buf[11 + n:]  # consume every CRC-valid frame in full
                            if rseq == self.seq and rtype == (mtype | 0x80):
                                return parse_tlv(body[7:])
                            continue
                        self.buf = self.buf[1:]  # corrupt header/CRC: resync 1 byte at a time
                        continue
            self.buf += self._recv(deadline - time.monotonic())
        raise TimeoutError("no response from device")


def result(resp):
    st_b = resp.get(T_STATUS, b"")
    out = {"status": STATUS.get(st_b[0], "?") if len(st_b) == 1 else "?"}
    if T_TEXT in resp:
        out["message"] = resp[T_TEXT].decode(errors="replace")
    if T_ADDRESS in resp:
        out["address"] = resp[T_ADDRESS].decode(errors="replace")
    if T_R in resp and T_S in resp:
        out["r"] = "0x" + resp[T_R].hex()
        out["s"] = "0x" + resp[T_S].hex()
        if T_V in resp and len(resp[T_V]) == 1:
            out["v"] = resp[T_V][0]
    return out


# ---- Anti-exfiltration (secp256k1 ecdsa_s2c host commitment + nonce verification) ----
_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _tagged_hash(tag, data):
    t = hashlib.sha256(tag).digest()
    return hashlib.sha256(t + t + data).digest()


def _secp_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0]:
        if (p[1] + q[1]) % _SECP_P == 0:
            return None
        m = (3 * p[0] * p[0] * pow(2 * p[1], -1, _SECP_P)) % _SECP_P
    else:
        m = ((q[1] - p[1]) * pow(q[0] - p[0], -1, _SECP_P)) % _SECP_P
    x = (m * m - p[0] - q[0]) % _SECP_P
    return (x, (m * (p[0] - x) - p[1]) % _SECP_P)


def _secp_mul(k, p):
    r, a = None, p
    while k:
        if k & 1:
            r = _secp_add(r, a)
        a = _secp_add(a, a)
        k >>= 1
    return r


def _parse_secp33(b):
    if len(b) != 33 or b[0] not in (2, 3):
        return None
    x = int.from_bytes(b[1:], "big")
    if x >= _SECP_P:
        return None
    y2 = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    y = pow(y2, (_SECP_P + 1) // 4, _SECP_P)
    if (y * y) % _SECP_P != y2:
        return None
    if (y & 1) != (b[0] & 1):
        y = _SECP_P - y
    return (x, y)


def _ecdsa_verify(pubkey_pt, digest32, r_int, s_int, recid=None):
    z = int.from_bytes(digest32, "big")
    w = pow(s_int, -1, _SECP_N)
    u1, u2 = (z * w) % _SECP_N, (r_int * w) % _SECP_N
    pt = _secp_add(_secp_mul(u1, _SECP_G), _secp_mul(u2, pubkey_pt))
    if pt is None or (pt[0] % _SECP_N) != r_int:
        return False
    if recid is not None and (pt[1] & 1) != (recid & 1):
        return False
    return True


def _bip340_lift_x(x_bytes):
    if len(x_bytes) != 32:
        return None
    x = int.from_bytes(x_bytes, "big")
    if x >= _SECP_P:
        return None
    y2 = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    y = pow(y2, (_SECP_P + 1) // 4, _SECP_P)
    if (y * y) % _SECP_P != y2:
        return None
    if y & 1:
        y = _SECP_P - y
    return (x, y)


def _bip340_verify(pub_xonly, msg32, sig64):
    """Pure-Python BIP340 Schnorr signature verification (for Taproot PSBT verification)."""
    if len(pub_xonly) != 32 or len(msg32) != 32 or len(sig64) != 64:
        return False
    P = _bip340_lift_x(pub_xonly)
    if P is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= _SECP_P or s >= _SECP_N:
        return False
    e = int.from_bytes(_tagged_hash(b"BIP0340/challenge", sig64[:32] + pub_xonly + msg32), "big") % _SECP_N
    # R = s*G - e*P
    R = _secp_add(_secp_mul(s, _SECP_G), _secp_mul((_SECP_N - e) % _SECP_N, P))
    return R is not None and (R[1] & 1) == 0 and R[0] == r


# ---- Pure-Python Keccak-256 (Ethereum / EIP-712, zero external deps) ----
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56), (27, 20, 39, 8, 14),
)
_M64 = (1 << 64) - 1


def _rol64(v, n):
    return ((v << n) | (v >> (64 - n))) & _M64


def keccak256(data):
    st = [0] * 25
    rate = 136
    rem = len(data) % rate
    pad_len = rate - rem
    padded = bytearray(data) + bytearray(pad_len)
    padded[len(data)] ^= 0x01
    padded[-1] ^= 0x80
    for off in range(0, len(padded), rate):
        for i in range(rate // 8):
            st[i] ^= int.from_bytes(padded[off + 8 * i:off + 8 * i + 8], "little")
        for rc in _KECCAK_RC:
            c = [st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
            for i in range(25):
                st[i] ^= d[i % 5]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(st[x + 5 * y], _KECCAK_ROT[x][y])
            for y in range(5):
                for x in range(5):
                    st[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y] & _M64) & b[((x + 2) % 5) + 5 * y])
            st[0] ^= rc
    return b"".join(st[i].to_bytes(8, "little") for i in range(4))


def _eth_account_key(dev, path):
    """Fetch and verify (address, pubkey33) for path from the device."""
    resp = dev.request(MSG_GET_ADDRESS, tlv(T_PATH, path))
    out = result(resp)
    if out["status"] != "ok":
        return None, None, out
    pub = resp.get(T_PUBKEY)
    pt = _parse_secp33(pub) if pub else None
    if pt is None:
        raise RuntimeError("device did not return a valid compressed public key")
    uncomp = pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
    expected_addr = "0x" + keccak256(uncomp)[-20:].hex()
    if out.get("address", "").lower() != expected_addr:
        raise RuntimeError("device address does not match its public key")
    return expected_addr, pub, out


def _abi_u256(v):
    return int(v).to_bytes(32, "big")


def _abi_addr(h):
    b = _hex_fixed(h, 20) if isinstance(h, str) else h
    if len(b) != 20:
        raise ValueError("bad 20-byte address")
    return b"\x00" * 12 + b


def _eip712_digest(dom_hash, struct_hash):
    return keccak256(b"\x19\x01" + dom_hash + struct_hash)


def _hl_digest(kind, mainnet, sig_chain, to, amount, token, agent, agent_name, time_ms, wei, flag):
    dom_type = keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
    dom = keccak256(dom_type + keccak256(b"HyperliquidSignTransaction") + keccak256(b"1") +
                    _abi_u256(sig_chain) + b"\x00" * 32)
    chain_s = b"Mainnet" if mainnet else b"Testnet"
    if kind == "withdraw":
        tstr = "HyperliquidTransaction:Withdraw(string hyperliquidChain,string destination,string amount,uint64 time)"
        vals = [keccak256(chain_s), keccak256(to.lower().encode()), keccak256(amount.encode()), _abi_u256(time_ms)]
    elif kind == "usdsend":
        tstr = "HyperliquidTransaction:UsdSend(string hyperliquidChain,string destination,string amount,uint64 time)"
        vals = [keccak256(chain_s), keccak256(to.lower().encode()), keccak256(amount.encode()), _abi_u256(time_ms)]
    elif kind == "spotsend":
        tstr = "HyperliquidTransaction:SpotSend(string hyperliquidChain,string destination,string token,string amount,uint64 time)"
        vals = [keccak256(chain_s), keccak256(to.lower().encode()), keccak256(token.encode()), keccak256(amount.encode()), _abi_u256(time_ms)]
    elif kind == "approveagent":
        tstr = "HyperliquidTransaction:ApproveAgent(string hyperliquidChain,address agentAddress,string agentName,uint64 nonce)"
        vals = [keccak256(chain_s), _abi_addr(agent), keccak256(agent_name.encode()), _abi_u256(time_ms)]
    elif kind == "cdeposit":
        tstr = "HyperliquidTransaction:CDeposit(string hyperliquidChain,uint64 wei,uint64 nonce)"
        vals = [keccak256(chain_s), _abi_u256(wei or 0), _abi_u256(time_ms)]
    elif kind == "cwithdraw":
        tstr = "HyperliquidTransaction:CWithdraw(string hyperliquidChain,uint64 wei,uint64 nonce)"
        vals = [keccak256(chain_s), _abi_u256(wei or 0), _abi_u256(time_ms)]
    elif kind == "delegate":
        tstr = "HyperliquidTransaction:TokenDelegate(string hyperliquidChain,address validator,uint64 wei,bool isUndelegate,uint64 nonce)"
        vals = [keccak256(chain_s), _abi_addr(to), _abi_u256(wei or 0), _abi_u256(1 if flag else 0), _abi_u256(time_ms)]
    elif kind == "usdclasstransfer":
        tstr = "HyperliquidTransaction:UsdClassTransfer(string hyperliquidChain,string amount,bool toPerp,uint64 nonce)"
        vals = [keccak256(chain_s), keccak256(amount.encode()), _abi_u256(1 if flag else 0), _abi_u256(time_ms)]
    elif kind == "approvebuilderfee":
        tstr = "HyperliquidTransaction:ApproveBuilderFee(string hyperliquidChain,string maxFeeRate,address builder,uint64 nonce)"
        vals = [keccak256(chain_s), keccak256(amount.encode()), _abi_addr(to), _abi_u256(time_ms)]
    elif kind == "acceptterms":
        tstr = "Hyperliquid:AcceptTerms(string hyperliquidChain,uint64 time)"
        vals = [keccak256(chain_s), _abi_u256(time_ms)]
    else:
        raise ValueError(f"unknown Hyperliquid kind: {kind}")
    sh = keccak256(keccak256(tstr.encode()) + b"".join(vals))
    return _eip712_digest(dom, sh)


def _seaport_digest(raw_order, offerer_hex):
    off = 0
    chain_id, = struct.unpack_from("<Q", raw_order, off); off += 8
    zone = raw_order[off:off + 20]; off += 20
    order_type = raw_order[off]; off += 1
    start_time, end_time = struct.unpack_from("<QQ", raw_order, off); off += 16
    zone_hash = raw_order[off:off + 32]; off += 32
    salt = raw_order[off:off + 32]; off += 32
    conduit_key = raw_order[off:off + 32]; off += 32
    counter = raw_order[off:off + 32]; off += 32
    n_offer, n_consid = raw_order[off], raw_order[off + 1]; off += 2

    offer_th = keccak256(b"OfferItem(uint8 itemType,address token,uint256 identifierOrCriteria,uint256 startAmount,uint256 endAmount)")
    consid_th = keccak256(b"ConsiderationItem(uint8 itemType,address token,uint256 identifierOrCriteria,uint256 startAmount,uint256 endAmount,address recipient)")
    offer_hashes = bytearray()
    for _ in range(n_offer):
        it = raw_order[off]; off += 1
        tok = raw_order[off:off + 20]; off += 20
        ident = raw_order[off:off + 32]; off += 32
        sa = raw_order[off:off + 32]; off += 32
        ea = raw_order[off:off + 32]; off += 32
        offer_hashes += keccak256(offer_th + _abi_u256(it) + _abi_addr(tok) + ident + sa + ea)
    consid_hashes = bytearray()
    for _ in range(n_consid):
        it = raw_order[off]; off += 1
        tok = raw_order[off:off + 20]; off += 20
        ident = raw_order[off:off + 32]; off += 32
        sa = raw_order[off:off + 32]; off += 32
        ea = raw_order[off:off + 32]; off += 32
        rcpt = raw_order[off:off + 20]; off += 20
        consid_hashes += keccak256(consid_th + _abi_u256(it) + _abi_addr(tok) + ident + sa + ea + _abi_addr(rcpt))
    if off != len(raw_order):
        raise ValueError("trailing bytes in Seaport order")

    dom_type = keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
    seaport_addr = bytes.fromhex("0000000000000068f116a894984e2db1123eb395")
    dom = keccak256(dom_type + keccak256(b"Seaport") + keccak256(b"1.6") + _abi_u256(chain_id) + _abi_addr(seaport_addr))
    order_th = keccak256(
        b"OrderComponents(address offerer,address zone,OfferItem[] offer,ConsiderationItem[] consideration,"
        b"uint8 orderType,uint256 startTime,uint256 endTime,bytes32 zoneHash,uint256 salt,bytes32 conduitKey,uint256 counter)"
        b"ConsiderationItem(uint8 itemType,address token,uint256 identifierOrCriteria,uint256 startAmount,uint256 endAmount,address recipient)"
        b"OfferItem(uint8 itemType,address token,uint256 identifierOrCriteria,uint256 startAmount,uint256 endAmount)"
    )
    sh = keccak256(order_th + _abi_addr(offerer_hex) + _abi_addr(zone) + keccak256(offer_hashes) +
                   keccak256(consid_hashes) + _abi_u256(order_type) + _abi_u256(start_time) + _abi_u256(end_time) +
                   zone_hash + salt + conduit_key + counter)
    return _eip712_digest(dom, sh)


def ae_sign(dev, mtype, payload, v_offset=None, digest=None, pubkey=None):
    """Run a single ECDSA signing request with host anti-exfil commitment, nonce, and full signature verification."""
    if digest is None or pubkey is None:
        raise ValueError("ae_sign requires locally computed digest and expected compressed pubkey")
    pub_pt = _parse_secp33(pubkey)
    if pub_pt is None or len(digest) != 32:
        raise ValueError("ae_sign: invalid digest or pubkey")
    host_data = os.urandom(32)
    commit = _tagged_hash(b"s2c/ecdsa/data", host_data)
    first = dev.request(mtype, payload + tlv(T_AE_COMMIT, commit))
    out1 = result(first)
    if out1["status"] != "ok":
        return out1
    r0_bytes = first.get(T_AE_R0)
    r0 = _parse_secp33(r0_bytes) if r0_bytes else None
    if r0 is None:
        raise RuntimeError("anti-exfil failed: device skipped or sent invalid R0")
    resp = dev.request(MSG_AE_REVEAL, tlv(T_AE_DATA, host_data))
    out = result(resp)
    if out["status"] != "ok":
        return out
    r_b, s_b = resp.get(T_R, b""), resp.get(T_S, b"")
    if len(r_b) != 32 or len(s_b) != 32:
        raise RuntimeError("anti-exfil failed: non-canonical r/s length")
    r_int = int.from_bytes(r_b, "big")
    s_int = int.from_bytes(s_b, "big")
    if not (1 <= r_int < _SECP_N and 1 <= s_int <= _SECP_N // 2):
        raise RuntimeError("anti-exfil failed: high-S or out-of-range signature")
    v_val = None
    if v_offset is not None:
        v_b = resp.get(T_V, b"")
        if len(v_b) != 1 or v_b[0] not in (v_offset, v_offset + 1):
            raise RuntimeError("anti-exfil failed: invalid recovery id")
        v_val = v_b[0]
    t = int.from_bytes(_tagged_hash(b"s2c/ecdsa/point", r0_bytes + host_data), "big")
    if not (1 <= t < _SECP_N):
        raise RuntimeError("anti-exfil failed: s2c tweak out of range")
    R = _secp_add(r0, _secp_mul(t, _SECP_G))
    if R is None or (R[0] % _SECP_N) != r_int:
        raise RuntimeError("anti-exfil failed: signature nonce does not include host randomness")
    recid = (v_val - v_offset) if (v_val is not None and v_offset is not None) else None
    if not _ecdsa_verify(pub_pt, digest, r_int, s_int, recid=recid):
        raise RuntimeError("anti-exfil failed: ECDSA signature does not verify against expected key/digest")
    verified = {"status": "ok", "r": "0x" + r_b.hex(), "s": "0x" + s_b.hex()}
    if v_val is not None:
        verified["v"] = v_val
    return verified


def sign_hl(dev, kind, path=DEFAULT_PATH, mainnet=True, sig_chain=0x66eee, to="", amount="", token="",
            agent="", agent_name="", time_ms=None, wei=None, flag=None):
    _, pub, err_out = _eth_account_key(dev, path)
    if pub is None:
        return err_out
    ts = time_ms if time_ms is not None else int(time.time() * 1000)
    p = tlv(T_PATH, path) + tlv(T_HL_KIND, bytes([HL_KINDS[kind]])) + tlv(T_HL_MAINNET, bytes([int(mainnet)]))
    p += tlv(T_HL_SIG_CHAIN, struct.pack("<Q", sig_chain))
    p += tlv(T_HL_TIME, struct.pack("<Q", ts))
    for tag, val in ((T_HL_DEST, to), (T_HL_AMOUNT, amount), (T_HL_TOKEN, token), (T_HL_AGENT, agent)):
        if val:
            p += tlv(tag, val.lower() if tag in (T_HL_DEST, T_HL_AGENT) else val)
    if kind == "approveagent":
        p += tlv(T_HL_AGENT_NAME, agent_name)
    if wei is not None:
        p += tlv(T_HL_WEI, struct.pack("<Q", int(wei)))
    if flag is not None:
        p += tlv(T_HL_FLAG, bytes([1 if flag else 0]))
    digest = _hl_digest(kind, mainnet, sig_chain, to, amount, token, agent, agent_name, ts, wei, flag)
    return ae_sign(dev, MSG_SIGN_HL, p, v_offset=27, digest=digest, pubkey=pub)


def _hex_fixed(h, n):
    b = bytes.fromhex(h[2:] if h.startswith("0x") else h)
    if len(b) != n:
        raise ValueError(f"expected {n} bytes, got {len(b)}")
    return b


def _u256_be(v):
    return int(v, 0).to_bytes(32, "big") if isinstance(v, str) else int(v).to_bytes(32, "big")


def encode_seaport_order(chain_id, zone, order_type, start_time, end_time, zone_hash, salt, conduit_key, counter,
                         offer, consideration):
    buf = bytearray()
    buf += struct.pack("<Q", int(chain_id))
    buf += _hex_fixed(zone, 20)
    buf += bytes([int(order_type)])
    buf += struct.pack("<QQ", int(start_time), int(end_time))
    buf += _hex_fixed(zone_hash, 32)
    buf += _u256_be(salt)
    buf += _hex_fixed(conduit_key, 32)
    buf += _u256_be(counter)
    buf += bytes([len(offer), len(consideration)])
    for it in offer:
        buf += bytes([int(it["itemType"])]) + _hex_fixed(it["token"], 20)
        buf += _u256_be(it["identifierOrCriteria"]) + _u256_be(it["startAmount"]) + _u256_be(it["endAmount"])
    for it in consideration:
        buf += bytes([int(it["itemType"])]) + _hex_fixed(it["token"], 20)
        buf += _u256_be(it["identifierOrCriteria"]) + _u256_be(it["startAmount"]) + _u256_be(it["endAmount"])
        buf += _hex_fixed(it["recipient"], 20)
    return bytes(buf)


def sign_seaport(dev, raw_order, path=DEFAULT_PATH):
    addr, pub, err_out = _eth_account_key(dev, path)
    if pub is None:
        return err_out
    digest = _seaport_digest(raw_order, addr)
    return ae_sign(dev, MSG_SIGN_SEAPORT, tlv(T_PATH, path) + tlv(T_RAW, raw_order), v_offset=27, digest=digest, pubkey=pub)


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


def _parse_map(b, i):
    """Parse one PSBT key-value map into [(key, val), ...] and return (entries, next_index)."""
    entries, seen = [], set()
    while True:
        kl, i = _varint(b, i)
        if kl == 0:
            return entries, i
        key = b[i:i + kl]
        if key in seen:
            raise ValueError("duplicate key in PSBT map")
        seen.add(key)
        vl, i = _varint(b, i + kl)
        entries.append((key, b[i:i + vl]))
        i += vl


def add_partial_sigs(psbt, sigs):
    """Insert or replace PSBT_IN_PARTIAL_SIG / PSBT_IN_TAP_KEY_SIG in each input map."""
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
        entries, end = _parse_map(psbt, prev)
        if sigs[k][0] == "tr":  # PSBT_IN_TAP_KEY_SIG: 64-byte BIP340 sig (+ sighash byte unless DEFAULT)
            _, sig, sighash = sigs[k]
            new_key = b"\x13"
            new_val = sig + (bytes([sighash]) if sighash else b"")
        else:  # PSBT_IN_PARTIAL_SIG: pubkey -> DER || SIGHASH_ALL
            _, pub, r, s_ = sigs[k]
            new_key = b"\x02" + pub
            new_val = _der(r, s_) + b"\x01"
        replaced = False
        for key, val in entries:
            if key == new_key:
                val, replaced = new_val, True
            out += _enc_varint(len(key)) + key + _enc_varint(len(val)) + val
        if not replaced:
            out += _enc_varint(len(new_key)) + new_key + _enc_varint(len(new_val)) + new_val
        out += b"\x00"
        prev = end
    return bytes(out + psbt[prev:])


def _dsha256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _ripemd160(msg):
    """Pure-Python RIPEMD-160 (works even when OpenSSL 3 disables the legacy provider)."""
    r1 = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15, 7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
          3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12, 1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
          4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13]
    r2 = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12, 6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
          15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13, 8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
          12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11]
    s1 = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8, 7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
          11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5, 11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
          9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6]
    s2 = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6, 9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
          9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5, 15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
          8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11]
    k1 = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    k2 = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
    rol = lambda x, n: ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF
    def f(j, x, y, z):
        if j < 16: return x ^ y ^ z
        if j < 32: return (x & y) | (~x & z)
        if j < 48: return (x | (~y & 0xFFFFFFFF)) ^ z
        if j < 64: return (x & z) | (y & ~z)
        return x ^ (y | (~z & 0xFFFFFFFF))
    ml = len(msg) * 8
    padded = msg + b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + struct.pack("<Q", ml)
    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    for off in range(0, len(padded), 64):
        X = struct.unpack_from("<16I", padded, off)
        a1, b1, c1, d1, e1 = h0, h1, h2, h3, h4
        a2, b2, c2, d2, e2 = h0, h1, h2, h3, h4
        for j in range(80):
            t = (rol((a1 + f(j, b1, c1, d1) + X[r1[j]] + k1[j // 16]) & 0xFFFFFFFF, s1[j]) + e1) & 0xFFFFFFFF
            a1, e1, d1, c1, b1 = e1, d1, rol(c1, 10), b1, t
            t = (rol((a2 + f(79 - j, b2, c2, d2) + X[r2[j]] + k2[j // 16]) & 0xFFFFFFFF, s2[j]) + e2) & 0xFFFFFFFF
            a2, e2, d2, c2, b2 = e2, d2, rol(c2, 10), b2, t
        t = (h1 + c1 + d2) & 0xFFFFFFFF
        h1 = (h2 + d1 + e2) & 0xFFFFFFFF
        h2 = (h3 + e1 + a2) & 0xFFFFFFFF
        h3 = (h4 + a1 + b2) & 0xFFFFFFFF
        h4 = (h0 + b1 + c2) & 0xFFFFFFFF
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


def _hash160(data):
    return _ripemd160(hashlib.sha256(data).digest())


def _parse_prev_tx_output(raw, vout, expected_txid):
    """Parse a previous transaction (legacy or SegWit), verify its txid, and return (amount, spk)."""
    if len(raw) < 10:
        raise ValueError("truncated non-witness UTXO transaction")
    ver = raw[:4]
    i = 4
    segwit = raw[i:i + 2] == b"\x00\x01"
    if segwit:
        i += 2
    body_start = i
    nin, i = _varint(raw, i)
    for _ in range(nin):
        i += 36
        sl, i = _varint(raw, i)
        i += sl + 4
    nout, i = _varint(raw, i)
    found = None
    for idx in range(nout):
        amt, = struct.unpack_from("<Q", raw, i)
        i += 8
        sl, i = _varint(raw, i)
        spk = raw[i:i + sl]
        i += sl
        if idx == vout:
            found = (amt, spk)
    body_end = i
    if segwit:
        for _ in range(nin):
            items, i = _varint(raw, i)
            for _ in range(items):
                wl, i = _varint(raw, i)
                i += wl
    if i + 4 != len(raw) or found is None:
        raise ValueError("malformed non-witness UTXO transaction")
    lock = raw[i:i + 4]
    if _dsha256(ver + raw[body_start:body_end] + lock) != expected_txid:
        raise ValueError("non-witness UTXO txid mismatch")
    return found


def _psbt_scan(psbt):
    """Parse PSBT unsigned tx + input maps, compute local ECDSA sighashes, and return (inputs_info, has_taproot)."""
    if not psbt.startswith(b"psbt\xff"):
        raise ValueError("not a PSBT")
    i, raw_tx = 5, None
    while True:
        kl, i = _varint(psbt, i)
        if kl == 0:
            break
        key = psbt[i:i + kl]
        vl, i = _varint(psbt, i + kl)
        if key == b"\x00":
            raw_tx = psbt[i:i + vl]
        i += vl
    if not raw_tx or len(raw_tx) < 10:
        raise ValueError("PSBT missing unsigned tx")
    # Parse unsigned tx (non-witness per BIP174).
    tpos = 4
    tx_ver = raw_tx[:4]
    nin, tpos = _varint(raw_tx, tpos)
    if nin <= 0:
        raise ValueError("PSBT has zero inputs")
    tx_ins = []
    for _ in range(nin):
        prevout = raw_tx[tpos:tpos + 36]
        tpos += 36
        sl, tpos = _varint(raw_tx, tpos)
        tpos += sl
        seq = raw_tx[tpos:tpos + 4]
        tpos += 4
        tx_ins.append((prevout, seq))
    nout, tpos = _varint(raw_tx, tpos)
    tx_outs = []
    for _ in range(nout):
        amt_b = raw_tx[tpos:tpos + 8]
        tpos += 8
        sl, tpos = _varint(raw_tx, tpos)
        spk = raw_tx[tpos:tpos + sl]
        tpos += sl
        tx_outs.append((amt_b, spk))
    if tpos + 4 != len(raw_tx):
        raise ValueError("malformed unsigned tx in PSBT")
    tx_lock = raw_tx[tpos:tpos + 4]

    hash_prevouts = _dsha256(b"".join(p for p, _ in tx_ins))
    hash_sequences = _dsha256(b"".join(s for _, s in tx_ins))
    hash_outputs = _dsha256(b"".join(a + _enc_varint(len(s)) + s for a, s in tx_outs))

    parsed_ins = []
    has_taproot = False
    pos = i
    for k in range(nin):
        entries, pos = _parse_map(psbt, pos)
        nwu, wu, has_tap_field, bip32_pubs, sighash = None, None, False, [], None
        for key, val in entries:
            kt = key[0]
            if kt == 0x00 and len(key) == 1:
                nwu = val
            elif kt == 0x01 and len(key) == 1:
                wu = val
            elif kt == 0x03 and len(key) == 1 and len(val) == 4:
                sighash, = struct.unpack("<I", val)
            elif kt == 0x06 and len(key) == 34 and key[1] in (2, 3):
                bip32_pubs.append(key[1:])
            elif kt in (0x16, 0x17):
                has_tap_field = True
        prevout, seq = tx_ins[k]
        vout, = struct.unpack_from("<I", prevout, 32)
        if nwu is not None:
            amount, spk = _parse_prev_tx_output(nwu, vout, prevout[:32])
        elif wu is not None and len(wu) >= 9:
            amount, = struct.unpack_from("<Q", wu, 0)
            spk_len, off = _varint(wu, 8)
            spk = wu[off:off + spk_len]
        else:
            raise ValueError(f"PSBT input {k} missing UTXO")
        parsed_ins.append((amount, spk, sighash, bip32_pubs, has_tap_field))

    # BIP341 Taproot common sighash commitments (single SHA-256 across all inputs/outputs).
    sha_prevouts = hashlib.sha256(b"".join(p for p, _ in tx_ins)).digest()
    sha_amounts = hashlib.sha256(b"".join(struct.pack("<Q", a) for a, *_ in parsed_ins)).digest()
    sha_spks = hashlib.sha256(b"".join(_enc_varint(len(s)) + s for _, s, *_ in parsed_ins)).digest()
    sha_seqs = hashlib.sha256(b"".join(s for _, s in tx_ins)).digest()
    sha_outputs = hashlib.sha256(b"".join(a + _enc_varint(len(s)) + s for a, s in tx_outs)).digest()

    inputs_info = []
    for k, (amount, spk, sighash, bip32_pubs, has_tap_field) in enumerate(parsed_ins):
        prevout, seq = tx_ins[k]
        if len(spk) == 34 and spk[0] == 0x51 and spk[1] == 0x20:
            has_taproot = True
            sh_type = 0 if sighash is None else sighash
            if sh_type not in (0, 1):
                raise ValueError(f"PSBT Taproot input {k}: only SIGHASH_DEFAULT (0) or SIGHASH_ALL (1) is supported")
            pre341 = (b"\x00" + bytes([sh_type]) + tx_ver + tx_lock +
                      sha_prevouts + sha_amounts + sha_spks + sha_seqs + sha_outputs +
                      b"\x00" + struct.pack("<I", k))
            inputs_info.append({
                "kind": "p2tr",
                "sighash": _tagged_hash(b"TapSighash", pre341),
                "sighash_type": sh_type,
                "output_xonly": spk[2:],
                "expected_pubkeys": set(),
                "pkh": None,
            })
        elif len(spk) == 22 and spk[0] == 0x00 and spk[1] == 0x14:
            if has_tap_field:
                raise ValueError(f"PSBT non-Taproot input {k} contains stray Taproot fields")
            if sighash is not None and sighash != 1:
                raise ValueError(f"PSBT input {k}: only SIGHASH_ALL is supported")
            pkh = spk[2:]
            expected_pubs = {pk for pk in bip32_pubs if _hash160(pk) == pkh}
            if not expected_pubs:
                raise ValueError(f"PSBT input {k} missing BIP32 derivation matching UTXO key hash")
            script_code = b"\x19\x76\xa9\x14" + pkh + b"\x88\xac"
            preimage = (tx_ver + hash_prevouts + hash_sequences + prevout + script_code +
                        struct.pack("<Q", amount) + seq + hash_outputs + tx_lock + struct.pack("<I", 1))
            inputs_info.append({"kind": "p2wpkh", "sighash": _dsha256(preimage), "expected_pubkeys": expected_pubs, "pkh": pkh})
        elif len(spk) == 25 and spk[:3] == b"\x76\xa9\x14" and spk[23:] == b"\x88\xac":
            if has_tap_field:
                raise ValueError(f"PSBT non-Taproot input {k} contains stray Taproot fields")
            if sighash is not None and sighash != 1:
                raise ValueError(f"PSBT input {k}: only SIGHASH_ALL is supported")
            pkh = spk[3:23]
            expected_pubs = {pk for pk in bip32_pubs if _hash160(pk) == pkh}
            if not expected_pubs:
                raise ValueError(f"PSBT input {k} missing BIP32 derivation matching UTXO key hash")
            pre = bytearray(tx_ver + _enc_varint(nin))
            for j, (po, sq) in enumerate(tx_ins):
                pre += po + (_enc_varint(len(spk)) + spk if j == k else b"\x00") + sq
            pre += _enc_varint(nout)
            for a, s in tx_outs:
                pre += a + _enc_varint(len(s)) + s
            pre += tx_lock + struct.pack("<I", 1)
            inputs_info.append({"kind": "p2pkh", "sighash": _dsha256(bytes(pre)), "expected_pubkeys": expected_pubs, "pkh": pkh})
        else:
            raise ValueError(f"PSBT input {k}: unsupported scriptPubKey")
    return inputs_info, has_taproot


def _verify_psbt_ecdsa(inp, pub_bytes, r_bytes, s_bytes, r0_33=None, host_data=None):
    """Verify PSBT ECDSA pubkey, low-S, optional s2c nonce commitment, and full ECDSA signature against local sighash."""
    if len(pub_bytes) != 33 or pub_bytes not in inp["expected_pubkeys"]:
        raise RuntimeError("anti-exfil: device returned unexpected pubkey for PSBT input")
    pub_pt = _parse_secp33(pub_bytes)
    if pub_pt is None:
        raise RuntimeError("anti-exfil: invalid device pubkey for PSBT input")
    if len(r_bytes) != 32 or len(s_bytes) != 32:
        raise RuntimeError("anti-exfil: non-canonical r/s length in PSBT signature")
    r_int = int.from_bytes(r_bytes, "big")
    s_int = int.from_bytes(s_bytes, "big")
    if not (1 <= r_int < _SECP_N and 1 <= s_int <= _SECP_N // 2):
        raise RuntimeError("anti-exfil: invalid or non-low-S PSBT signature")
    if r0_33 is not None:
        R0 = _parse_secp33(r0_33)
        if R0 is None:
            raise RuntimeError("anti-exfil: invalid device R0 point")
        t = int.from_bytes(_tagged_hash(b"s2c/ecdsa/point", r0_33 + host_data), "big")
        if not (1 <= t < _SECP_N):
            raise RuntimeError("anti-exfil: s2c tweak out of range")
        R = _secp_add(R0, _secp_mul(t, _SECP_G))
        if R is None or (R[0] % _SECP_N) != r_int:
            raise RuntimeError("ANTI-EXFIL FAILED: device PSBT signature did not use the committed nonce tweak")
    if not _ecdsa_verify(pub_pt, inp["sighash"], r_int, s_int):
        raise RuntimeError("ANTI-EXFIL FAILED: PSBT ECDSA signature does not verify against input sighash/pubkey")


def sign_psbt(dev, psbt, chunk=900):
    inputs_info, has_taproot = _psbt_scan(psbt)
    nin = len(inputs_info)
    for off in range(0, len(psbt), chunk):
        r = result(dev.request(MSG_UPLOAD, tlv(T_OFFSET, struct.pack("<Q", off)) + tlv(T_DATA, psbt[off:off + chunk])))
        if r["status"] != "ok":
            return r, None
    payload = tlv(T_LEN, struct.pack("<Q", len(psbt))) + tlv(T_HASH, hashlib.sha256(psbt).digest())
    use_ae = not has_taproot
    if has_taproot:
        sys.stderr.write("Warning: PSBT contains Taproot (P2TR) input(s); ECDSA s2c anti-exfil is disabled for this PSBT.\n")
    host_datas, r0s = [], []
    if use_ae:
        host_datas = [os.urandom(32) for _ in range(nin)]
        commits = b"".join(_tagged_hash(b"s2c/ecdsa/data", hd) for hd in host_datas)
        payload += tlv(T_AE_COMMIT, commits)
    resp = dev.request(MSG_SIGN_PSBT, payload)
    r = result(resp)
    if r["status"] != "ok":
        return r, None
    if use_ae:
        raw_r0 = resp.get(T_AE_R0)
        if not raw_r0 or len(raw_r0) != 33 * nin:
            raise RuntimeError("anti-exfil: device omitted or truncated PSBT R0 commitments")
        r0s = [raw_r0[33 * k:33 * (k + 1)] for k in range(nin)]
        rev = result(dev.request(MSG_AE_REVEAL, tlv(T_AE_DATA, b"".join(host_datas))))
        if rev["status"] != "ok":
            return rev, None
    sigs, k = [], 0
    while True:
        resp = dev.request(MSG_PSBT_SIG, tlv(T_INDEX, bytes([k])))
        if result(resp)["status"] != "ok":
            break
        if k >= nin:
            raise RuntimeError("anti-exfil: device returned more signatures than PSBT inputs")
        inp = inputs_info[k]
        if T_SIG in resp:
            if use_ae or inp["kind"] != "p2tr":
                raise RuntimeError("anti-exfil: unexpected Taproot signature reply for non-Taproot input")
            sig_b = resp[T_SIG]
            v_b = resp.get(T_V, b"")
            if len(sig_b) != 64 or len(v_b) != 1 or v_b[0] != inp["sighash_type"]:
                raise RuntimeError("invalid Taproot signature or sighash type from device")
            if not _bip340_verify(inp["output_xonly"], inp["sighash"], sig_b):
                raise RuntimeError("Taproot BIP340 Schnorr signature failed verification against BIP341 sighash")
            sigs.append(("tr", sig_b, v_b[0]))
        else:
            if inp["kind"] == "p2tr":
                raise RuntimeError("unexpected ECDSA signature reply for Taproot input")
            _verify_psbt_ecdsa(inp, resp.get(T_PUBKEY, b""), resp.get(T_R, b""), resp.get(T_S, b""),
                               r0s[k] if use_ae else None, host_datas[k] if use_ae else None)
            sigs.append(("ecdsa", resp[T_PUBKEY], resp[T_R], resp[T_S]))
        k += 1
    if k != nin:
        raise RuntimeError(f"PSBT signed {k} of {nin} inputs")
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


_PQ_PK_LENS = {1: 1952, 2: 32}
_PQ_SIG_LENS = {1: 3309, 2: 7856}


def pq_download(dev, total_len, expected_len=None, max_len=8192, chunk=900):
    if total_len <= 0 or total_len > max_len:
        raise RuntimeError(f"PQ download: invalid total length {total_len}")
    if expected_len is not None and total_len != expected_len:
        raise RuntimeError(f"PQ download: length {total_len} does not match expected {expected_len}")
    buf = bytearray()
    off = 0
    while off < total_len:
        want = min(chunk, total_len - off)
        resp = dev.request(MSG_DOWNLOAD, tlv(T_OFFSET, struct.pack("<Q", off)) + tlv(T_LEN, struct.pack("<Q", want)))
        r = result(resp)
        if r["status"] != "ok" or T_DATA not in resp:
            raise RuntimeError(f"PQ download failed at {off}: {r}")
        piece = resp[T_DATA]
        if len(piece) != want:
            raise RuntimeError(f"PQ download chunk mismatch at {off}: got {len(piece)}, want {want}")
        buf.extend(piece)
        off += len(piece)
    return bytes(buf)


def pq_path(alg="mldsa65", account=0, index=0):
    aid = alg if isinstance(alg, int) else PQ_ALG_BY_NAME[alg]
    return f"m/44'/9991'/{aid}'/{account}'/{index}'"


def pq_get_pubkey(dev, path, show=False):
    resp = dev.request(MSG_PQ_SHOW_ADDRESS if show else MSG_PQ_GET_PUBKEY, tlv(T_PATH, path))
    out = result(resp)
    if out["status"] != "ok":
        return out, None
    alg_id = resp[T_PQ_ALG][0]
    total = struct.unpack("<Q", resp[T_LEN])[0]
    pk = pq_download(dev, total, expected_len=_PQ_PK_LENS.get(alg_id))
    expect_hash = hashlib.sha256(bytes([alg_id]) + pk).digest()
    if expect_hash != resp[T_HASH]:
        raise RuntimeError("PQ public key hash mismatch after download")
    out.update(algorithm=PQ_ALGS.get(alg_id, str(alg_id)), pubkey_len=len(pk),
               pubkey_hash=resp[T_HASH].hex(), pubkey=pk.hex())
    return out, pk


def pq_sign_message(dev, path, text):
    data = text.encode() if isinstance(text, str) else text
    resp = dev.request(MSG_PQ_SIGN, tlv(T_PATH, path) + tlv(T_PQ_KIND, bytes([PQ_KIND_MSG])) + tlv(T_MSG, data))
    out = result(resp)
    if out["status"] != "ok":
        return out, None
    alg_id = resp[T_PQ_ALG][0]
    total = struct.unpack("<Q", resp[T_LEN])[0]
    sig = pq_download(dev, total, expected_len=_PQ_SIG_LENS.get(alg_id))
    if hashlib.sha256(sig).digest() != resp[T_HASH]:
        raise RuntimeError("PQ signature hash mismatch after download")
    out.update(algorithm=PQ_ALGS.get(alg_id, "?"), sig_len=len(sig),
               sig_sha256=resp[T_HASH].hex(), signature=sig.hex())
    return out, sig


def pq_sign_vault(dev, path, chain, vault, to, asset, amount, nonce):
    payload = (tlv(T_PATH, path) + tlv(T_PQ_KIND, bytes([PQ_KIND_VAULT])) +
               tlv(T_PQ_CHAIN, chain) + tlv(T_PQ_VAULT, vault) + tlv(T_PQ_TO, to) +
               tlv(T_PQ_ASSET, asset) + tlv(T_PQ_AMOUNT, str(amount)) +
               tlv(T_PQ_NONCE, struct.pack("<Q", nonce)))
    resp = dev.request(MSG_PQ_SIGN, payload)
    out = result(resp)
    if out["status"] != "ok":
        return out, None
    alg_id = resp[T_PQ_ALG][0]
    total = struct.unpack("<Q", resp[T_LEN])[0]
    sig = pq_download(dev, total, expected_len=_PQ_SIG_LENS.get(alg_id))
    if hashlib.sha256(sig).digest() != resp[T_HASH]:
        raise RuntimeError("PQ signature hash mismatch after download")
    out.update(algorithm=PQ_ALGS.get(alg_id, "?"), sig_len=len(sig),
               sig_sha256=resp[T_HASH].hex(), signature=sig.hex())
    return out, sig


def pq_sign_fw(dev, path, header_prefix68):
    """header_prefix68: canonical 68-byte IBFW v2 header prefix (sig_mask=0, reserved=0)."""
    payload = tlv(T_PATH, path) + tlv(T_PQ_KIND, bytes([PQ_KIND_FW])) + tlv(T_RAW, header_prefix68)
    resp = dev.request(MSG_PQ_SIGN, payload)
    out = result(resp)
    if out["status"] != "ok":
        return out, None
    alg_id = resp[T_PQ_ALG][0]
    total = struct.unpack("<Q", resp[T_LEN])[0]
    sig = pq_download(dev, total, expected_len=_PQ_SIG_LENS.get(alg_id))
    if hashlib.sha256(sig).digest() != resp[T_HASH]:
        raise RuntimeError("PQ signature hash mismatch after download")
    out.update(algorithm=PQ_ALGS.get(alg_id, "?"), sig_len=len(sig),
               sig_sha256=resp[T_HASH].hex(), signature=sig.hex())
    return out, sig


def fw_update(dev, img: bytes, chunk: int = 512):
    if len(img) < 16384 + 568 or img[:4] != b"IBFW" or img[4] != 2:
        raise ValueError("Not a valid IBFW v2 signed firmware image")
    payload_sz = struct.unpack_from("<I", img, 12)[0]
    if 16384 + payload_sz != len(img):
        raise ValueError(f"Image size mismatch: header payload_size={payload_sz}, file={len(img)}")
    total = len(img)
    for off in range(0, total, chunk):
        r = result(dev.request(MSG_FW_UPLOAD, tlv(T_OFFSET, struct.pack("<Q", off)) + tlv(T_DATA, img[off:off + chunk])))
        if r["status"] != "ok":
            return r
    digest = hashlib.sha256(img).digest()
    print(f"Uploaded {total} bytes ({total // 1024} KB). Confirm on device screen (hold OK 3s)...", file=sys.stderr)
    return result(dev.request(MSG_FW_COMMIT, tlv(T_LEN, struct.pack("<Q", total)) + tlv(T_HASH, digest)))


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
    h.add_argument("--wei", type=int, default=None, help="1e-8 HYPE for cdeposit/cwithdraw/delegate")
    h.add_argument("--flag", type=int, choices=[0, 1], default=None, help="isUndelegate (delegate) or toPerp (usdclasstransfer)")
    pa = sub.add_parser("pq-address", help="post-quantum address & public key (ML-DSA-65 or SLH-DSA-128s)")
    pa.add_argument("--alg", choices=["mldsa65", "slh128s"], default="mldsa65")
    pa.add_argument("--account", type=int, default=0)
    pa.add_argument("--index", type=int, default=0)
    pa.add_argument("--show", action="store_true")
    pm = sub.add_parser("pq-sign-msg", help="clear-sign a printable message with ML-DSA-65 or SLH-DSA-128s")
    pm.add_argument("text")
    pm.add_argument("--alg", choices=["mldsa65", "slh128s"], default="mldsa65")
    pm.add_argument("--account", type=int, default=0)
    pm.add_argument("--index", type=int, default=0)
    pv = sub.add_parser("pq-sign-vault", help="clear-sign a PQ smart-account / vault transfer")
    pv.add_argument("--chain", required=True)
    pv.add_argument("--vault", required=True, help="verifying vault/contract address (replay domain)")
    pv.add_argument("--to", required=True)
    pv.add_argument("--asset", required=True)
    pv.add_argument("--amount", required=True)
    pv.add_argument("--nonce", type=int, required=True)
    pv.add_argument("--alg", choices=["mldsa65", "slh128s"], default="mldsa65")
    pv.add_argument("--account", type=int, default=0)
    pv.add_argument("--index", type=int, default=0)
    fu = sub.add_parser("fw-update", help="upload & install a 2-of-3 PQ-signed IBFW v2 firmware image over USB-C")
    fu.add_argument("image", help="path to signed ironbond-app.img")
    args = ap.parse_args()

    dev = Device(args.target)
    if args.cmd == "info":
        out = result(dev.request(MSG_INFO))
    elif args.cmd == "address":
        out = result(dev.request(MSG_SHOW_ADDRESS if args.show else MSG_GET_ADDRESS, tlv(T_PATH, args.path)))
    elif args.cmd == "sign-eth":
        raw = bytes.fromhex(args.raw[2:] if args.raw.startswith("0x") else args.raw)
        _, pub, err_out = _eth_account_key(dev, args.path)
        out = err_out if pub is None else ae_sign(
            dev, MSG_SIGN_EVM_TX, tlv(T_PATH, args.path) + tlv(T_RAW, raw),
            v_offset=0, digest=keccak256(raw), pubkey=pub)
    elif args.cmd == "btc-xpub":
        m = re.fullmatch(r"m/(\d+)['h]/(\d+)['h]/(\d+)['h]", args.path)
        if not m:
            raise ValueError(f"unsupported account path: {args.path}")
        purpose, coin, acct = (int(x) for x in m.groups())
        kind = {(44, 3): "pkh", (84, 0): "wpkh", (84, 1): "wpkh", (86, 0): "tr", (86, 1): "tr"}.get((purpose, coin))
        if kind is None:
            raise ValueError(f"unsupported purpose/coin {purpose}'/{coin}' for btc-xpub")
        canon_path = f"m/{purpose}'/{coin}'/{acct}'"
        resp = dev.request(MSG_GET_XPUB, tlv(T_PATH, canon_path))
        out = result(resp)
        if out["status"] == "ok":
            fp = resp[T_FINGERPRINT].hex()
            xpub = resp[T_XPUB].decode()
            out.update(xpub=xpub, fingerprint=fp,
                       descriptor=f"{kind}([{fp}/{purpose}h/{coin}h/{acct}h]{xpub}/<0;1>/*)")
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
        _, pub, err_out = _eth_account_key(dev, args.path)
        digest = keccak256(b"\x19Ethereum Signed Message:\n" + str(len(text)).encode() + text)
        out = err_out if pub is None else ae_sign(
            dev, MSG_SIGN_MESSAGE, tlv(T_PATH, args.path) + tlv(T_MSG, text),
            v_offset=27, digest=digest, pubkey=pub)
    elif args.cmd == "pq-address":
        out, _ = pq_get_pubkey(dev, pq_path(args.alg, args.account, args.index), show=args.show)
    elif args.cmd == "pq-sign-msg":
        out, _ = pq_sign_message(dev, pq_path(args.alg, args.account, args.index), args.text.replace("\\n", "\n"))
    elif args.cmd == "pq-sign-vault":
        out, _ = pq_sign_vault(dev, pq_path(args.alg, args.account, args.index),
                               args.chain, args.vault, args.to, args.asset, args.amount, args.nonce)
    elif args.cmd == "fw-update":
        out = fw_update(dev, open(args.image, "rb").read())
    else:
        out = sign_hl(dev, args.kind, args.path, not args.testnet, args.sig_chain, args.to, args.amount,
                      args.token, args.agent, args.agent_name, args.time, args.wei, args.flag)
    print(json.dumps(out, indent=2))
    return 0 if out["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
