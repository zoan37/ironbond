#!/usr/bin/env python3
"""IronSE-02 (Rev 2.1) Live Hardware CLI (Mutual-Auth PQ Symmetric Session + AEAD over USB UART)."""
import argparse
import hashlib
import hmac
import os
import select
import struct
import sys
import termios
import time

# Development-only fallback pairing key (PRODUCTION_MODE=1 ASIC uses per-device OTP eFuses).
PAIR_KEY_DEV = bytes.fromhex(
    "49524f4e53453032504149524b45595f323032365f50515f53594d4d45545249"
)

STATUS_NAMES = {
    0x00: "OK",
    0x01: "WRONG_PIN",
    0x02: "LOCKED",
    0x03: "TAMPERED",
    0x04: "UNAUTHORIZED",
    0x05: "BAD_CMD",
    0x06: "NO_SESSION",
    0x07: "REPLAY",
    0x08: "BAD_MAC",
    0x09: "TRNG_FAIL",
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

class IronSE02:
    def __init__(self, port="/dev/ttyUSB1", pair_key=PAIR_KEY_DEV):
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
        self.pair_key = pair_key
        self.sess_key = None
        self.tx_seq = 1
        self.rx_seq = 1

    def _read_exact(self, n: int, timeout: float = 2.0) -> bytes:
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

    def raw_cmd(self, opcode: int, payload: bytes = b""):
        assert len(payload) <= 56
        body = bytes([opcode, len(payload)]) + payload
        frame = b"\xA5\x5A" + body + bytes([crc8(body)])
        termios.tcflush(self.fd, termios.TCIFLUSH)
        os.write(self.fd, frame)

        t0 = time.monotonic()
        st = 0
        while time.monotonic() - t0 < 2.0:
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
            raise TimeoutError("No response frame from IronSE-02")

        hdr = self._read_exact(2, 1.0)
        if len(hdr) != 2:
            raise TimeoutError("Short response header")
        status, length = hdr[0], hdr[1]
        rest = self._read_exact(length + 1, 1.5)
        if len(rest) != length + 1:
            raise TimeoutError(f"Short payload ({len(rest)}/{length+1})")
        pay, rx_crc = rest[:-1], rest[-1]
        if crc8(hdr + pay) != rx_crc:
            raise ValueError("CRC8 mismatch on response")
        return status, pay

    def info(self):
        st, p = self.raw_cmd(0x01)
        if st != 0 or len(p) < 24:
            return st, {}
        flags = p[16]
        return st, {
            "magic": p[0:8].decode("ascii", errors="replace"),
            "die_id": p[8:16].hex(),
            "trng_ready": bool(flags & 0x01),
            "trng_health_ok": bool(flags & 0x02),
            "provisioned": bool(flags & 0x04),
            "unlocked": bool(flags & 0x08),
            "session_active": bool(flags & 0x10),
            "tamper_alarm": bool(flags & 0x20),
            "locked": bool(flags & 0x40),
            "attempts_left": p[17] & 0x0F,
            "nvm_epoch": p[18],
            "hw_rev": p[19],
            "raw_puf_hex": p[20:22].hex(),
            "silicon_rev": f"0x{p[22]:02x}",
            "production_mode": bool(p[23] & 0x01),
            "info_tail_hex": p[20:24].hex(),
        }

    def random(self):
        return self.raw_cmd(0x02)

    def open_session(self):
        host_nonce = os.urandom(16)
        host_auth = h256(self.pair_key, b"SE02INIT" + host_nonce)[:16]
        st, p = self.raw_cmd(0x03, host_nonce + host_auth)
        if st != 0 or len(p) != 32:
            raise RuntimeError(f"SESSION_INIT failed: {STATUS_NAMES.get(st, hex(st))}")
        dev_nonce, auth_tag = p[:16], p[16:32]
        sk = h256(self.pair_key, b"SE02SESS" + host_nonce + dev_nonce)
        exp_ack = h256(sk, b"SE02_ACK" + host_nonce + dev_nonce)[:16]
        if not hmac.compare_digest(auth_tag, exp_ack):
            raise RuntimeError("Device mutual authentication tag MISMATCH!")
        self.sess_key = sk
        self.tx_seq = 1
        self.rx_seq = 1
        return dev_nonce

    def enc_cmd(self, inner_op: int, pt: bytes = b""):
        assert self.sess_key is not None, "Call open_session() first"
        pt32 = pt.ljust(32, b"\x00")[:32]
        seq_b = struct.pack(">I", self.tx_seq)
        ks = h256(self.sess_key, b"SE02_CTR\x01" + seq_b)
        ct = bytes(a ^ b for a, b in zip(pt32, ks))
        tag = h256(self.sess_key, b"SE02_MAC\x01" + seq_b + bytes([inner_op]) + ct)[:16]
        st, p = self.raw_cmd(0x10, seq_b + bytes([inner_op]) + ct + tag)
        if st != 0:
            # Outer refusal (BAD_MAC/REPLAY/NO_SESSION) did not advance device rx_seq!
            return st, b""
        if len(p) != 53:
            self.sess_key = None
            raise RuntimeError(f"Unexpected wrapped response length {len(p)}")
        r_seq = struct.unpack(">I", p[0:4])[0]
        r_st = p[4]
        r_ct = p[5:37]
        r_tag = p[37:53]
        exp_tag = h256(self.sess_key, b"SE02_MAC\x02" + p[0:4] + bytes([r_st]) + r_ct)[:16]
        if r_seq != self.rx_seq or not hmac.compare_digest(r_tag, exp_tag):
            self.sess_key = None
            raise RuntimeError("Tampered or replayed response from device!")
        r_ks = h256(self.sess_key, b"SE02_CTR\x02" + p[0:4])
        r_pt = bytes(a ^ b for a, b in zip(r_ct, r_ks))
        self.tx_seq += 1
        self.rx_seq += 1
        return r_st, r_pt

def run_demo(port="/dev/ttyUSB1", force_demo=False, pair_key=PAIR_KEY_DEV):
    se = IronSE02(port, pair_key=pair_key)
    print("=== IronSE-02 (Rev 2.1 Post-Audit) Live Hardware Demo on Tang Nano 20K ===")
    st, info = se.info()
    print(f"1. INFO:         magic={info.get('magic')} rev={info.get('hw_rev')} die_id={info.get('die_id')} trng_ok={info.get('trng_health_ok')} prod={info.get('production_mode')} tamper={info.get('tamper_alarm')}")
    assert st == 0 and info["magic"] == "IRONSE02" and info["trng_health_ok"]
    if info.get("provisioned") and not force_demo:
        raise SystemExit("Refusing destructive demo on an already-provisioned device (pass --force-demo on dev boards).")

    st1, r1 = se.random()
    st2, r2 = se.random()
    print(f"2. COND RO-TRNG: distinct_256b={r1 != r2} (HMAC-conditioned, zero raw pool leakage)")
    assert st1 == 0 and st2 == 0 and r1 != r2

    st_pt, _ = se.raw_cmd(0x20, b"\x11" * 32)
    print(f"3. PLAINTEXT:    status={STATUS_NAMES.get(st_pt)} (fail-closed refused={st_pt == 0x06})")
    assert st_pt == 0x06

    # Unauthenticated session init must fail
    st_unauth, _ = se.raw_cmd(0x03, os.urandom(16) + b"\x00" * 16)
    print(f"4. UNAUTH INIT:  status={STATUS_NAMES.get(st_unauth)} (blocked={st_unauth == 0x08})")
    assert st_unauth == 0x08

    dev_nonce = se.open_session()
    print(f"5. PQ SESSION:   ESTABLISHED! dev_nonce={dev_nonce[:6].hex()}... (mutual host+device auth=OK)")

    pin_ok = hashlib.sha256(b"ironbond-dev-test-pin").digest()
    pin_no = hashlib.sha256(b"ironbond-wrong-pin").digest()

    st, rel1 = se.enc_cmd(0x20, pin_ok)
    print(f"6. ENC PROVIS:   status={STATUS_NAMES.get(st)} (10 masked LIFO slots armed, secret redacted)")
    assert st == 0

    # Anti-replay check (seq=1)
    st_rep, _ = se.raw_cmd(0x10, struct.pack(">I", 1) + b"\x20" + b"\x00" * 48)
    print(f"7. ANTI-REPLAY:  seq=1 -> status={STATUS_NAMES.get(st_rep)} (blocked={st_rep == 0x07})")
    assert st_rep == 0x07

    # Wrong PIN -> burns 1 slot
    st, p = se.enc_cmd(0x21, pin_no)
    print(f"8. WRONG PIN:    status={STATUS_NAMES.get(st)} attempts_left={p[-1]}")
    assert st == 0x01 and p[-1] == 9

    # Right PIN -> recovers exact release secret & refills 10/10
    st, rel2 = se.enc_cmd(0x21, pin_ok)
    print(f"9. RIGHT PIN:    status={STATUS_NAMES.get(st)} matches_provision={rel2[:16] == rel1[:16]} attempts_left={rel2[-1]}/10")
    assert st == 0 and rel2[:16] == rel1[:16] and rel2[-1] == 10

    # Hardware HMAC-SHA256 derive (redacted output)
    st, key1 = se.enc_cmd(0x22, b"ironbond/wallet/ibks/v3".ljust(32, b"\x00"))
    print(f"10. ENC HW-HMAC: status={STATUS_NAMES.get(st)} derived_256b_ok={len(key1) == 32 and any(key1)}")
    assert st == 0

    # Full 256-bit PUF+PIN+Epoch NVM export -> wipe -> anti-rollback rejection
    st_ct, nvm_ct = se.enc_cmd(0x24)
    st_meta, nvm_meta = se.enc_cmd(0x26)
    assert st_ct == 0 and st_meta == 0
    st_w, _ = se.enc_cmd(0x23)
    assert st_w == 0
    st_i1, _ = se.enc_cmd(0x25, nvm_ct)
    st_i2, _ = se.enc_cmd(0x28, pin_ok)
    st_rb, _ = se.enc_cmd(0x27, nvm_meta)
    print(f"11. 256B NVM:    export=OK wipe=OK post_wipe_rollback={STATUS_NAMES.get(st_rb)} (blocked={st_rb == 0x07})")
    assert st_i1 == 0 and st_i2 == 0 and st_rb == 0x07

    print("=== ALL 11 LIVE IRONSE-02 REV 2.1 HARDENED HARDWARE CHECKS PASSED! ===")
    print("(Press S2 on Tang Nano 20K to trigger 37 ns Dual-Rail Lockstep Zeroization!)")

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="IronSE-02 Rev 2.1 Hardware CLI")
    ap.add_argument("cmd", nargs="?", default="info", choices=["info", "demo"])
    ap.add_argument("port", nargs="?", default="/dev/ttyUSB1")
    ap.add_argument("--force-demo", action="store_true", help="Allow destructive demo on already-provisioned dev board")
    ap.add_argument("--pair-key-hex", default=None, help="64-hex-char device pairing key (defaults to dev key)")
    args = ap.parse_args()
    pk = bytes.fromhex(args.pair_key_hex) if args.pair_key_hex else PAIR_KEY_DEV
    if args.cmd == "info":
        st, info = IronSE02(args.port, pair_key=pk).info()
        print(f"STATUS={STATUS_NAMES.get(st, hex(st))} {info}")
    elif args.cmd == "demo":
        run_demo(args.port, force_demo=args.force_demo, pair_key=pk)
