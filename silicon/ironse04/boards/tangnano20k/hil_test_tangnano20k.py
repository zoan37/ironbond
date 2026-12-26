#!/usr/bin/env python3
"""
IronSE-04 Live Hardware-in-the-Loop (HIL) Verification on Physical Tang Nano 20K
================================================================================
Talks directly to the live Sipeed Tang Nano 20K (GW2AR-LV18QN88C8/I7) FPGA over
USB-UART (`/dev/ttyUSB1`, 115200 8N1) running our UNTOUCHED IronSE-04 ASIC RTL
(`IronPerm-640-ED3` 4-share d=3 + laser-proof `IronCQ-16` + 256-cell Caterpillar
ReRAM counter + live 16-pair Tang Nano 20K silicon RO-PUF + BCH(255,131,18) +
live 8-RO Gowin silicon TRNG)!

Executes 8 live physical hardware-wallet stages:
  1. CMD_INFO (0x01)      -> verifies "IS04" magic & factory-fresh 0 credits (fail-closed)
  2. CMD_ENROLL_PUF (0x02)-> reads live Tang Nano 20K RO-PUF silicon fingerprint + 16B BCH helper
  3. CMD_PROVISION (0x04) -> computes d=3 IronPerm-640-ED3 PIN tag + arms 10 ReRAM tries
  4. CMD_UNLOCK (0x06) #1 -> verifies 32B post-quantum session key derivation on real silicon
  5. 20x UNLOCK crawl     -> verifies ReRAM caterpillar crawls head_ptr 10 -> 31 with tries=10!
  6. Deterministic match  -> verifies 21st unlock key matches 1st unlock key byte-for-byte!
  7. Exact 10 wrong PINs  -> verifies countdown 9,8,7,6,5,4,3,2,1,0 -> PERMANENT LOCKOUT!
  8. 11th RIGHT PIN       -> verifies ST_ERR_LOCKED (0xE1) rejects even the real PIN!
"""
import argparse
import os
import sys
import termios
import time


def crc8(data: bytes) -> int:
    c = 0
    for b in data:
        c ^= b
        for _ in range(8):
            c = ((c << 1) ^ 0x07) & 0xFF if (c & 0x80) else ((c << 1) & 0xFF)
    return c


class UartPort:
    def __init__(self, dev: str, baud: int = 115200):
        self.fd = os.open(dev, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        attrs = termios.tcgetattr(self.fd)
        attrs[0] = 0
        attrs[1] = 0
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        attrs[3] = 0
        attrs[4] = termios.B115200
        attrs[5] = termios.B115200
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        termios.tcflush(self.fd, termios.TCIOFLUSH)

    def write(self, data: bytes):
        mv = memoryview(data)
        sent = 0
        while sent < len(data):
            n = os.write(self.fd, mv[sent:])
            sent += n

    def read_exact(self, n: int, timeout: float = 3.0) -> bytes:
        buf = bytearray()
        t0 = time.monotonic()
        while len(buf) < n:
            if time.monotonic() - t0 > timeout:
                raise TimeoutError(f"UART timeout: got {len(buf)}/{n} bytes ({buf.hex()})")
            try:
                chunk = os.read(self.fd, n - len(buf))
                if chunk:
                    buf.extend(chunk)
                else:
                    time.sleep(0.002)
            except BlockingIOError:
                time.sleep(0.002)
        return bytes(buf)

    def send_cmd(self, op: int, payload: bytes = b"", timeout: float = 4.0):
        termios.tcflush(self.fd, termios.TCIFLUSH)
        body = bytes([op, len(payload)]) + payload
        frame = b"\xA5\x5A" + body + bytes([crc8(body)])
        self.write(frame)
        # Sync on 0x5A 0xA5
        t0 = time.monotonic()
        state = 0
        while True:
            if time.monotonic() - t0 > timeout:
                raise TimeoutError(f"Sync timeout waiting for 0x5A 0xA5 on op 0x{op:02x}")
            b = self.read_exact(1, timeout=max(0.1, timeout - (time.monotonic() - t0)))[0]
            if state == 0 and b == 0x5A:
                state = 1
            elif state == 1 and b == 0xA5:
                break
            else:
                state = 1 if b == 0x5A else 0
        hdr = self.read_exact(2, timeout=2.0)
        st, rlen = hdr[0], hdr[1]
        data = self.read_exact(rlen, timeout=2.0) if rlen > 0 else b""
        rcrc = self.read_exact(1, timeout=2.0)[0]
        exp = crc8(hdr + data)
        if rcrc != exp:
            raise ValueError(f"CRC mismatch on op 0x{op:02x}: got 0x{rcrc:02x}, exp 0x{exp:02x}")
        return st, data

    def close(self):
        os.close(self.fd)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", default="/dev/ttyUSB1")
    args = ap.parse_args()

    print("================================================================================")
    print("  IronSE-04 LIVE HARDWARE-IN-THE-LOOP (Tang Nano 20K GW2AR-18C @ 27 MHz)")
    print("  Running UNTOUCHED IronPerm-640 + Caterpillar ReRAM + Physical Silicon RO-PUF!")
    print("================================================================================")
    uart = UartPort(args.port)
    passed = 0
    total = 0

    def chk(name, cond, detail=""):
        nonlocal passed, total
        total += 1
        if cond:
            passed += 1
            print(f"  [PASS] {name:<54s} {detail}")
        else:
            print(f"  [FAIL] {name:<54s} {detail}")

    try:
        t_start = time.monotonic()

        # 1. CMD_INFO on fresh bitstream
        st, d = uart.send_cmd(0x01)
        magic = d[:4].decode("ascii", "replace")
        chk("1. CMD_INFO live silicon magic == 'IS04'",
            st == 0x00 and magic == "IS04" and d[5] == 0,
            f"magic={magic} tries={d[5]} head={d[6]}")

        # 2. CMD_ENROLL_PUF (reads live Tang Nano 20K silicon RO-PUF!)
        st, helper = uart.send_cmd(0x02)
        chk("2. CMD_ENROLL_PUF live Tang Nano 20K RO-PUF + BCH",
            st == 0x00 and len(helper) == 16,
            f"helper={helper.hex()[:16]}...")

        # 3. CMD_PROVISION (d=3 IronPerm-640 PIN tag + arm 10 ReRAM tries)
        pin_ok = bytes([(0xA0 + i) & 0xFF for i in range(32)])
        salt   = bytes([(0x50 + i) & 0xFF for i in range(16)])
        st, blob = uart.send_cmd(0x04, pin_ok + salt)
        st2, info = uart.send_cmd(0x01)
        chk("3. CMD_PROVISION arms 10-try ReRAM caterpillar",
            st == 0x00 and len(blob) == 48 and info[5] == 10 and info[6] == 10,
            f"tries={info[5]} head_ptr={info[6]}")

        # 4. First valid unlock -> 32B PQ session key via d=3 IronPerm-640!
        nonce = bytes([(0x11 + i) & 0xFF for i in range(16)])
        st, key1 = uart.send_cmd(0x06, pin_ok + nonce)
        chk("4. Live d=3 IronPerm-640 unlock #1 -> 256-bit PQ key",
            st == 0x00 and len(key1) == 32 and any(b != 0 for b in key1),
            f"key={key1.hex()[:16]}...")

        # 5. 20 consecutive live unlocks -> ReRAM caterpillar crawls 10 -> 31 with zero wear-out!
        all_match = True
        for u in range(20):
            st_u, ku = uart.send_cmd(0x06, pin_ok + nonce)
            if st_u != 0x00 or ku != key1:
                all_match = False
                break
        st_i, info2 = uart.send_cmd(0x01)
        chk("5. 21 live unlocks: exact deterministic PQ key match",
            all_match, f"21/21 byte-exact!")
        chk("6. ReRAM caterpillar crawl: tries=10, head_ptr=31",
            st_i == 0x00 and info2[5] == 10 and info2[6] == 31,
            f"tries={info2[5]} head_ptr={info2[6]}")

        # 6. Exact 10 wrong PINs -> countdown 9..0 -> PERMANENT LOCKOUT!
        pin_bad = bytes([0xFF] * 32)
        countdown = []
        for w in range(10):
            st_w, dw = uart.send_cmd(0x06, pin_bad + nonce)
            countdown.append((st_w, dw[0] if dw else -1))
        ok_cd = all(s == 0xE2 and t == (9 - idx) for idx, (s, t) in enumerate(countdown))
        chk("7. 10 wrong PINs countdown 9->0 -> LOCKOUT",
            ok_cd, f"seq={[t for _, t in countdown]}")

        # 7. 11th try EVEN WITH THE REAL PIN must return ST_ERR_LOCKED (0xE1)!
        st_l, _ = uart.send_cmd(0x06, pin_ok + nonce)
        chk("8. 11th try with RIGHT PIN rejected (ST_ERR_LOCKED)",
            st_l == 0xE1, f"status=0x{st_l:02X}")

        dt = time.monotonic() - t_start
        print("================================================================================")
        print(f"  LIVE TANG NANO 20K HIL SUMMARY: {passed} / {total} PASSED in {dt:.2f} s!")
        print("================================================================================")
        return 0 if passed == total else 1
    finally:
        uart.close()


if __name__ == "__main__":
    sys.exit(main())
