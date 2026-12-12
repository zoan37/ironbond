#!/usr/bin/env python3
"""IronSE-02 Live Hardware CLI (PQ Symmetric Session + Encrypt-then-MAC AEAD over USB UART)."""
import hashlib
import hmac
import os
import select
import struct
import sys
import termios
import time

PAIR_KEY_DEFAULT = bytes.fromhex(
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
    def __init__(self, port="/dev/ttyUSB1", baud=115200, pair_key=PAIR_KEY_DEFAULT):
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

        # Sync on 0x5A 0xA5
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
        if st != 0 or len(p) < 20:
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
        }

    def random(self):
        return self.raw_cmd(0x02)

    def open_session(self):
        host_nonce = os.urandom(16)
        st, p = self.raw_cmd(0x03, host_nonce)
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
        self.tx_seq += 1
        if st != 0:
            return st, b""
        if len(p) != 53:
            raise RuntimeError(f"Unexpected wrapped response length {len(p)}")
        r_seq = struct.unpack(">I", p[0:4])[0]
        r_st = p[4]
        r_ct = p[5:37]
        r_tag = p[37:53]
        exp_tag = h256(self.sess_key, b"SE02_MAC\x02" + p[0:4] + bytes([r_st]) + r_ct)[:16]
        if r_seq != self.rx_seq or not hmac.compare_digest(r_tag, exp_tag):
            raise RuntimeError("Tampered or replayed response from device!")
        r_ks = h256(self.sess_key, b"SE02_CTR\x02" + p[0:4])
        r_pt = bytes(a ^ b for a, b in zip(r_ct, r_ks))
        self.rx_seq += 1
        return r_st, r_pt

def run_demo(port="/dev/ttyUSB1"):
    se = IronSE02(port)
    print("=== IronSE-02 Live Hardware Demo on Tang Nano 20K ===")
    st, info = se.info()
    print(f"1. INFO:         magic={info.get('magic')} rev={info.get('hw_rev')} die_id={info.get('die_id')} trng_ok={info.get('trng_health_ok')} tamper={info.get('tamper_alarm')}")
    assert st == 0 and info["magic"] == "IRONSE02" and info["trng_health_ok"]

    st1, r1 = se.random()
    st2, r2 = se.random()
    print(f"2. RO-TRNG:      r1={r1[:8].hex()}... r2={r2[:8].hex()}... (distinct={r1 != r2})")
    assert st1 == 0 and st2 == 0 and r1 != r2

    # Plaintext sensitive command MUST be refused
    st_pt, _ = se.raw_cmd(0x20, b"\x11" * 32)
    print(f"3. PLAINTEXT:    status={STATUS_NAMES.get(st_pt)} (fail-closed refused={st_pt == 0x06})")
    assert st_pt == 0x06

    # Open PQ-symmetric authenticated session
    dev_nonce = se.open_session()
    print(f"4. PQ SESSION:   ESTABLISHED! dev_nonce={dev_nonce.hex()} (mutual auth_tag=OK)")

    pin_ok = hashlib.sha256(b"ironbond-pin-2026").digest()
    pin_no = hashlib.sha256(b"wrong-pin-9999").digest()

    st, rel1 = se.enc_cmd(0x20, pin_ok)
    print(f"5. ENC PROVIS:   status={STATUS_NAMES.get(st)} secret={rel1[:16].hex()}... (10 masked slots armed)")
    assert st == 0

    # Test anti-replay refusal (send old seq=1)
    st_rep, _ = se.raw_cmd(0x10, struct.pack(">I", 1) + b"\x20" + b"\x00" * 48)
    print(f"6. ANTI-REPLAY:  seq=1 -> status={STATUS_NAMES.get(st_rep)} (blocked={st_rep == 0x07})")
    assert st_rep == 0x07

    # Wrong PIN -> burns 1 slot
    st, p = se.enc_cmd(0x21, pin_no)
    print(f"7. WRONG PIN:    status={STATUS_NAMES.get(st)} attempts_left={p[-1]}")
    assert st == 0x01 and p[-1] == 9

    # Right PIN -> recovers exact secret & refills 10/10
    st, rel2 = se.enc_cmd(0x21, pin_ok)
    print(f"8. RIGHT PIN:    status={STATUS_NAMES.get(st)} matches_provision={rel2[:16] == rel1[:16]} attempts_left={rel2[-1]}/10")
    assert st == 0 and rel2[:16] == rel1[:16] and rel2[-1] == 10

    # Hardware HMAC-SHA256 derive
    st, key1 = se.enc_cmd(0x22, b"ironbond/wallet/ibks/v3".ljust(32, b"\x00"))
    print(f"9. ENC HW-HMAC:  status={STATUS_NAMES.get(st)} key={key1[:16].hex()}...")
    assert st == 0

    # PUF-wrapped NVM export, wipe, tamper reject, restore
    st, blob = se.enc_cmd(0x24)
    print(f"10. PUF NVM EXP: status={STATUS_NAMES.get(st)} blob={blob[:12].hex()}...")
    assert st == 0
    st, _ = se.enc_cmd(0x23)
    assert st == 0
    bad_blob = bytes([blob[0] ^ 1]) + blob[1:]
    st_bad, _ = se.enc_cmd(0x25, bad_blob)
    st_ok, _ = se.enc_cmd(0x25, blob)
    print(f"11. PUF RESTORE: tampered={STATUS_NAMES.get(st_bad)} | valid={STATUS_NAMES.get(st_ok)}")
    assert st_bad == 0x08 and st_ok == 0

    print("=== ALL 11 LIVE IRONSE-02 TIER-2 HARDWARE CHECKS PASSED! ===")
    print("(Press S2 on Tang Nano 20K to trigger 37 ns Dual-Rail Lockstep Zeroization!)")

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "demo"
    port = sys.argv[2] if len(sys.argv) > 2 else "/dev/ttyUSB1"
    if cmd == "info":
        st, info = IronSE02(port).info()
        print(f"STATUS={STATUS_NAMES.get(st, hex(st))} {info}")
    elif cmd == "demo":
        run_demo(port)
    else:
        print("Usage: ironse02_cli.py [demo|info] [/dev/ttyUSB1]")
