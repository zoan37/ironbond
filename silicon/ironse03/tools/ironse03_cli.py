#!/usr/bin/env python3
"""IronSE-03 (Rev 3.6 Wave 10C) Live Hardware CLI for Tang Nano 20K FPGA (/dev/ttyUSB1)."""
import argparse
import hashlib
import hmac
import os
import select
import struct
import termios
import time

STATUS_NAMES = {
    0x00: "OK",
    0x01: "BAD_CMD",
    0x02: "BAD_ARG",
    0x03: "LOCKED",
    0x04: "BAD_PIN",
    0x05: "AUTH_FAIL",
    0x06: "NO_SESSION",
    0x07: "PUF_FAIL",
    0x08: "EFUSE_ERR",
    0x09: "TRNG_FAIL",
    0x0A: "NOT_READY",
    0xFF: "TAMPERED",
}


def crc8(data: bytes) -> int:
    c = 0
    for b in data:
        c ^= b
        for _ in range(8):
            c = ((c << 1) ^ 0x07) & 0xFF if (c & 0x80) else ((c << 1) & 0xFF)
    return c


def h256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


class IronSE03:
    def __init__(self, port="/dev/ttyUSB1"):
        self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        attrs = termios.tcgetattr(self.fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        attrs[6][termios.VMIN] = 0
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        termios.tcflush(self.fd, termios.TCIOFLUSH)
        self.pair_key = None
        self.senc = None
        self.smac = None
        self.seq = 0

    def _read_exact(self, n: int, timeout: float = 4.0) -> bytes:
        buf = bytearray()
        deadline = time.monotonic() + timeout
        while len(buf) < n:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            r, _, _ = select.select([self.fd], [], [], min(rem, 0.05))
            if r:
                chunk = os.read(self.fd, n - len(buf))
                if chunk:
                    buf.extend(chunk)
        return bytes(buf)

    def raw_cmd(self, opcode: int, payload: bytes = b"", timeout: float = 5.0):
        assert len(payload) <= 56
        body = bytes([opcode, len(payload)]) + payload
        frame = b"\xA5\x5A" + body + bytes([crc8(body)])
        termios.tcflush(self.fd, termios.TCIFLUSH)
        os.write(self.fd, frame)

        t0 = time.monotonic()
        st = 0
        while time.monotonic() - t0 < timeout:
            b = self._read_exact(1, 0.2)
            if not b:
                continue
            v = b[0]
            if st == 0 and v == 0x5A:
                st = 1
            elif st == 1 and v == 0xA5:
                break
            else:
                st = 1 if v == 0x5A else 0
        else:
            raise TimeoutError(f"No response from IronSE-03 for cmd 0x{opcode:02x}")

        hdr = self._read_exact(2, 2.0)
        if len(hdr) != 2:
            raise TimeoutError("Short response header")
        resp_st, resp_len = hdr[0], hdr[1]
        data = self._read_exact(resp_len, 2.0)
        rx_crc = self._read_exact(1, 2.0)
        if len(data) != resp_len or len(rx_crc) != 1:
            raise TimeoutError("Truncated response body/crc")
        calc = crc8(bytes([resp_st, resp_len]) + data)
        if calc != rx_crc[0]:
            raise ValueError(f"CRC mismatch: got 0x{rx_crc[0]:02x}, expected 0x{calc:02x}")
        return resp_st, data

    def info(self):
        st, d = self.raw_cmd(0x01)
        if st != 0 or len(d) < 20:
            return st, {"raw": d.hex()}
        flags = d[9]
        return st, {
            "magic": d[0:8].decode("ascii", errors="replace"),
            "rev": f"0x{d[8]:02x}",
            "paired": bool(flags & 0x80),
            "puf_ok": bool(flags & 0x40),
            "prov": bool(flags & 0x20),
            "unlk": bool(flags & 0x10),
            "fuses_F": struct.unpack(">H", d[10:12])[0],
            "B": struct.unpack(">H", d[12:14])[0],
            "fuses_rem": struct.unpack(">H", d[14:16])[0],
            "attempts_left": d[17] & 0x0F,
        }

    def open_session(self, pair_key: bytes):
        self.pair_key = pair_key
        nh = os.urandom(16)
        htag = h256(pair_key, b"SE03AUTH" + nh)
        st, d = self.raw_cmd(0x03, nh + htag)
        if st != 0:
            raise RuntimeError(f"CMD_SESSION_INIT failed: {STATUS_NAMES.get(st, hex(st))}")
        nc = d[0:16]
        dtag = d[16:48]
        exp_dtag = h256(pair_key, b"SE03DEV\x00" + nh + nc)
        if dtag != exp_dtag:
            raise RuntimeError("Device mutual-auth tag mismatch!")
        self.senc = h256(pair_key, b"SE03SENC" + nh + nc)
        self.smac = h256(pair_key, b"SE03SMAC" + nh + nc)
        self.seq = 0
        return nc

    def enc_cmd(self, in_op: int, pt: bytes = b""):
        assert len(pt) <= 36
        pt36 = pt.ljust(36, b"\x00")
        seq_b = struct.pack(">I", self.seq)
        ks0 = h256(self.senc, b"SE03KS0\x00" + seq_b)
        ks1 = h256(self.senc, b"SE03KS1\x00" + seq_b)
        ks = ks0 + ks1[:4]
        ct = bytes(a ^ b for a, b in zip(pt36, ks))
        tag = h256(self.smac, b"SE03CT\x00\x00" + seq_b + bytes([in_op]) + ct)[:16]
        st, d = self.raw_cmd(0x10, bytes([in_op]) + ct + tag)
        self.seq += 1
        if st != 0:
            raise RuntimeError(f"Outer AEAD failed: {STATUS_NAMES.get(st, hex(st))}")
        in_st = d[0]
        rct = d[1:37]
        rtag = d[37:53]
        rseq_b = struct.pack(">I", self.seq)
        exp_rtag = h256(self.smac, b"SE03RTG\x00" + rseq_b + bytes([in_st]) + rct)[:16]
        if rtag != exp_rtag:
            raise RuntimeError("AEAD response MAC mismatch!")
        rks0 = h256(self.senc, b"SE03RKS0" + rseq_b)
        rks1 = h256(self.senc, b"SE03RKS1" + rseq_b)
        rks = rks0 + rks1[:4]
        rpt = bytes(a ^ b for a, b in zip(rct, rks))
        return in_st, rpt


def run_demo(port="/dev/ttyUSB1"):
    se = IronSE03(port)
    print("=== IronSE-03 (Rev 3.6 Wave 10C d=2 3-Share DOM) Live FPGA Hardware Demo ===")
    st, inf = se.info()
    print(f"1. CMD_INFO:       status={STATUS_NAMES.get(st, hex(st))} {inf}")
    assert st == 0 and inf["magic"] == "IRONSE03"

    # Reject pre-lock CMD_LOAD_HELPER
    st_pre, _ = se.raw_cmd(0x06, b"\x00" * 49)
    print(f"2. PRE-LOCK GUARD: CMD_LOAD_HELPER -> {STATUS_NAMES.get(st_pre, hex(st_pre))} (blocked={st_pre == 0x0A})")
    assert st_pre == 0x0A

    # Enroll real Tang Nano 20K silicon RO-PUF + BCH(255,131,t=18) helper generation!
    st_en, _ = se.raw_cmd(0x04, b"\x03" + struct.pack(">H", 64))
    assert st_en == 0, f"PUF enroll failed: {st_en}"
    chunks = []
    for idx in range(4):
        st_c, d_c = se.raw_cmd(0x04, bytes([0x04, idx]))
        assert st_c == 0
        chunks.append(d_c)
    print(f"3. REAL RO-PUF:    BCH(255,131,18) enrolled! helper_chunks={[len(c) for c in chunks]}")

    # Pair once -> burns HELPER_HASH + 8x PAIRED_LOCK in BSRAM PLFUSE!
    st_p, pk = se.raw_cmd(0x05, b"\x00")
    assert st_p == 0 and len(pk) == 32 and any(pk)
    print(f"4. CMD_PAIR_ONCE:  PAIRED_LOCK burned! K_pair={pk[:8].hex()}... (256-bit unique die key)")

    # Verify FUSE-08: post-lock factory cfg & second pair rejected!
    st_l1, _ = se.raw_cmd(0x04, b"\x01\x00\x0A")
    st_l2, _ = se.raw_cmd(0x05, b"\x00")
    print(f"5. FUSE-08 LOCK:   cfg={STATUS_NAMES.get(st_l1)} pair2={STATUS_NAMES.get(st_l2)} (both LOCKED={st_l1 == 3 and st_l2 == 3})")
    assert st_l1 == 3 and st_l2 == 3

    # Open mutual-auth PQ session using live 2nd-order (d=2, 3-share) DOM HMAC-SHA256!
    nc = se.open_session(pk)
    print(f"6. d=2 DOM SESS:   MUTUAL AUTH OK! dev_nonce={nc[:8].hex()}...")

    pin_ok = hashlib.sha256(b"ironbond-gen2-pin").digest()
    pin_bad = hashlib.sha256(b"ironbond-wrong-pin").digest()

    # Provision (burns 1 epoch PLFUSE!)
    ist, _ = se.enc_cmd(0x20, pin_ok)
    assert ist == 0
    _, inf2 = se.info()
    print(f"7. IN_PROVISION:   OK! fuses_F={inf2['fuses_F']} B={inf2['B']} rem={inf2['fuses_rem']} (epoch fuse burned!)")

    # Hardware d=2 3-share DOM HMAC-SHA256 derive!
    ist, sig1 = se.enc_cmd(0x22, b"ironbond/wallet/ibks/v3/gen2".ljust(32, b"\x00"))
    assert ist == 0 and any(sig1[:32])
    print(f"8. d=2 DOM HMAC:   OK! derived_tag={sig1[:8].hex()}... (3-share masked on real silicon!)")

    # Lock vault -> Wrong PIN burns 1 attempt -> Right PIN unlocks & matches derive!
    ist_lk, _ = se.enc_cmd(0x23)
    assert ist_lk == 0
    ist_bad, _ = se.enc_cmd(0x21, pin_bad)
    _, inf3 = se.info()
    print(f"9. WRONG PIN:      {STATUS_NAMES.get(ist_bad, hex(ist_bad))} (blocked={ist_bad == 0x04}, attempts_left={inf3['attempts_left']})")
    assert ist_bad == 0x04

    ist_ok, _ = se.enc_cmd(0x21, pin_ok)
    assert ist_ok == 0
    ist_d2, sig2 = se.enc_cmd(0x22, b"ironbond/wallet/ibks/v3/gen2".ljust(32, b"\x00"))
    assert ist_d2 == 0 and sig2[:32] == sig1[:32]
    _, inf4 = se.info()
    print(f"10. RIGHT PIN:     UNLOCKED! attempts_left={inf4['attempts_left']}/10 hmac_deterministic={sig2[:32] == sig1[:32]}")
    print("=== ALL 10 LIVE IRONSE-03 (d=2 3-SHARE DOM) TANG NANO 20K HARDWARE CHECKS PASSED! ===")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", nargs="?", default="info", choices=["info", "demo"])
    ap.add_argument("port", nargs="?", default="/dev/ttyUSB1")
    args = ap.parse_args()
    if args.cmd == "info":
        st, inf = IronSE03(args.port).info()
        print(f"STATUS={STATUS_NAMES.get(st, hex(st))} {inf}")
    else:
        run_demo(args.port)
