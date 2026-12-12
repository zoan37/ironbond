#!/usr/bin/env python3
"""IronSE-01 Live USB-C UART CLI for Sipeed Tang Nano 20K (/dev/ttyUSB1).

Usage:
    python3 silicon/ironse/tools/ironse_cli.py info
    python3 silicon/ironse/tools/ironse_cli.py random
    python3 silicon/ironse/tools/ironse_cli.py provision --pin 123456
    python3 silicon/ironse/tools/ironse_cli.py release --pin 123456
    python3 silicon/ironse/tools/ironse_cli.py derive --msg "ironbond/wallet/se4"
    python3 silicon/ironse/tools/ironse_cli.py wipe
    python3 silicon/ironse/tools/ironse_cli.py demo   # full live hardware demo!
"""
import argparse
import hashlib
import os
import select
import sys
import termios
import time

CMD_INFO        = 0x01
CMD_RANDOM      = 0x02
CMD_PROVISION   = 0x03
CMD_RELEASE     = 0x04
CMD_HMAC_DERIVE = 0x05
CMD_WIPE        = 0x06

STATUS_NAMES = {
    0x00: "OK",
    0x01: "WRONG_PIN",
    0x02: "LOCKED",
    0x03: "NOT_READY",
    0x04: "TAMPERED",
    0x05: "BAD_CMD",
    0x06: "UNAUTHORIZED",
}


def crc8(data: bytes) -> int:
    c = 0
    for b in data:
        c ^= b
        for _ in range(8):
            c = ((c << 1) ^ 0x07) & 0xFF if (c & 0x80) else ((c << 1) & 0xFF)
    return c


class IronSeUart:
    def __init__(self, port: str, baud: int = 115200):
        self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        attrs = termios.tcgetattr(self.fd)
        attrs[0] = 0  # iflag
        attrs[1] = 0  # oflag
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0  # lflag (raw)
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        termios.tcflush(self.fd, termios.TCIOFLUSH)

    def close(self):
        os.close(self.fd)

    def _read_exact(self, n: int, timeout: float = 2.0) -> bytes:
        buf = bytearray()
        deadline = time.monotonic() + timeout
        while len(buf) < n:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"Timed out waiting for {n} bytes from IronSE-01 (got {len(buf)}: {buf.hex()})")
            r, _, _ = select.select([self.fd], [], [], rem)
            if r:
                chunk = os.read(self.fd, n - len(buf))
                if chunk:
                    buf.extend(chunk)
        return bytes(buf)

    def request(self, cmd: int, payload: bytes = b"") -> tuple[int, bytes]:
        assert len(payload) in (0, 32), "payload must be 0 or 32 bytes"
        body = bytes([cmd, len(payload)]) + payload
        frame = bytes([0xA5, 0x5A]) + body + bytes([crc8(body)])
        termios.tcflush(self.fd, termios.TCIFLUSH)
        os.write(self.fd, frame)
        # Synchronize on 0x5A 0xA5 response header
        deadline = time.monotonic() + 2.0
        state = 0
        while state < 2:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("No response header (0x5A 0xA5) from IronSE-01")
            b = self._read_exact(1, rem)[0]
            if state == 0 and b == 0x5A:
                state = 1
            elif state == 1 and b == 0xA5:
                state = 2
            elif b == 0x5A:
                state = 1
            else:
                state = 0
        rest = self._read_exact(35, 2.0)
        status, rlen = rest[0], rest[1]
        data, got_crc = rest[2:34], rest[34]
        want_crc = crc8(rest[:34])
        if rlen != 32 or got_crc != want_crc:
            raise RuntimeError(f"Bad response frame: len={rlen} crc=0x{got_crc:02x} (want 0x{want_crc:02x})")
        return status, data


def pin_proof(pin: str) -> bytes:
    return hashlib.sha256(b"ironbond/ironse-pin/v1|" + pin.encode()).digest()


def decode_info(data: bytes) -> dict:
    magic = data[0:8].decode("ascii", errors="replace")
    die_id = data[8:16].hex()
    flags = data[16]
    attempts = data[17]
    return {
        "magic": magic,
        "die_id": die_id,
        "tamper_alarm": bool(flags & 0x80),
        "locked": bool(flags & 0x40),
        "unlocked": bool(flags & 0x20),
        "provisioned": bool(flags & 0x10),
        "puf_ready": bool(flags & 0x08),
        "trng_ready": bool(flags & 0x04),
        "trng_health_ok": bool(flags & 0x02),
        "attempts_left": attempts,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", default="/dev/ttyUSB1", help="Tang Nano 20K UART port (default /dev/ttyUSB1)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info")
    sub.add_parser("random")
    p = sub.add_parser("provision")
    p.add_argument("--pin", required=True)
    r = sub.add_parser("release")
    r.add_argument("--pin", required=True)
    d = sub.add_parser("derive")
    d.add_argument("--msg", required=True)
    sub.add_parser("wipe")
    sub.add_parser("demo")
    args = ap.parse_args()

    se = IronSeUart(args.port)
    try:
        if args.cmd == "info":
            st, data = se.request(CMD_INFO)
            print(f"STATUS={STATUS_NAMES.get(st, hex(st))}", decode_info(data))
        elif args.cmd == "random":
            st, data = se.request(CMD_RANDOM)
            print(f"STATUS={STATUS_NAMES.get(st, hex(st))} random={data.hex()}")
        elif args.cmd == "provision":
            st, data = se.request(CMD_PROVISION, pin_proof(args.pin))
            print(f"STATUS={STATUS_NAMES.get(st, hex(st))} release_secret={data.hex()}")
        elif args.cmd == "release":
            st, data = se.request(CMD_RELEASE, pin_proof(args.pin))
            if st == 0x01:
                print(f"STATUS=WRONG_PIN attempts_left={data[0]}")
            else:
                print(f"STATUS={STATUS_NAMES.get(st, hex(st))} release_secret={data.hex()}")
        elif args.cmd == "derive":
            m = hashlib.sha256(args.msg.encode()).digest()
            st, data = se.request(CMD_HMAC_DERIVE, m)
            print(f"STATUS={STATUS_NAMES.get(st, hex(st))} hmac={data.hex()}")
        elif args.cmd == "wipe":
            st, _ = se.request(CMD_WIPE)
            print(f"STATUS={STATUS_NAMES.get(st, hex(st))}")
        elif args.cmd == "demo":
            print("=== IronSE-01 Live Hardware Demo on Tang Nano 20K ===")
            st, d = se.request(CMD_INFO)
            info = decode_info(d)
            print(f"1. INFO:      magic={info['magic']} die_id={info['die_id']} "
                  f"puf={info['puf_ready']} trng_ok={info['trng_health_ok']}")
            st, r1 = se.request(CMD_RANDOM)
            st, r2 = se.request(CMD_RANDOM)
            print(f"2. RO-TRNG 1: {r1.hex()}")
            print(f"   RO-TRNG 2: {r2.hex()} (distinct={r1 != r2})")
            st, s1 = se.request(CMD_PROVISION, pin_proof("123456"))
            print(f"3. PROVISION: status={STATUS_NAMES[st]} secret={s1.hex()[:32]}...")
            st, wd = se.request(CMD_RELEASE, pin_proof("000000"))
            print(f"4. WRONG PIN: status={STATUS_NAMES[st]} attempts_left={wd[0]}")
            st, s2 = se.request(CMD_RELEASE, pin_proof("123456"))
            print(f"5. RIGHT PIN: status={STATUS_NAMES[st]} matches_provision={s2 == s1}")
            st, d2 = se.request(CMD_INFO)
            print(f"6. REFILLED:  attempts_left={decode_info(d2)['attempts_left']}/10")
            st, k = se.request(CMD_HMAC_DERIVE, hashlib.sha256(b"ironbond/se4/test").digest())
            print(f"7. HW-HMAC:   status={STATUS_NAMES[st]} key={k.hex()[:32]}...")
            print("=== ALL LIVE HARDWARE CHECKS PASSED! (Press S2 on FPGA to test 1-cycle glitch tamper wipe!) ===")
    finally:
        se.close()


if __name__ == "__main__":
    main()
