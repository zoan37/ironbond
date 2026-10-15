#!/usr/bin/env python3
"""Seed inputs for the fuzzers (firmware/fuzz), built from the signing vectors so
the fuzzer starts from requests the device accepts and mutates outward.

    python3 tools/gen_fuzz_corpus.py build/fuzz/corpus
"""
import hashlib
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = b"m/44'/60'/0'/0/0"
APPROVE_TAP, APPROVE_HOLD, REJECT = 0x80 | 3, 0x80 | 3 | (31 << 2), 0x80 | 2  # BTN_APPROVE = 3, BTN_REJECT = 2
VEC = open(os.path.join(ROOT, "firmware/tests/signing_vectors.h")).read()


def tlv(tag, v):
    return bytes([tag]) + struct.pack("<H", len(v)) + v


def frame(mtype, payload):  # fuzz_host op: type, len, payload
    return bytes([0x00, mtype]) + struct.pack("<H", len(payload)) + payload


def wire(mtype, payload, seq=1):  # a real frame, for fuzz_frames
    import zlib
    body = b"CS" + bytes([1, mtype, seq]) + struct.pack("<H", len(payload)) + payload
    return body + struct.pack("<I", zlib.crc32(body))


def tagged(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def requests():
    out = []
    for name, raw in re.findall(r'\{"(\w+)", "([0-9a-f]+)", "[0-9a-f]{64}", "[0-9a-f]{64}", "[0-9a-f]{64}", \d, "\w+"\}', VEC):
        out.append((f"evm_{name}", 0x10, tlv(1, PATH) + tlv(2, bytes.fromhex(raw)), bytes.fromhex(raw)))
    kinds = {"withdraw3": 0, "usdSend": 1, "spotSend": 2, "approveAgent": 3}
    for m in re.finditer(r'\{"(\w+)", "(\w+)", "([^"]*)", "([^"]*)", "([^"]*)", "([^"]*)", "([^"]*)", (\d+)ULL, "[0-9a-f]{64}"', VEC):
        name, kind, dest, amount, token, agent, agent_name, t = m.groups()
        k = kinds[kind]
        p = tlv(1, PATH) + tlv(0x10, bytes([k])) + tlv(0x11, b"\x01") + tlv(0x12, struct.pack("<Q", 0x66eee)) + tlv(0x18, struct.pack("<Q", int(t)))
        p += tlv(0x16, agent.encode()) + tlv(0x17, agent_name.encode()) if k == 3 else tlv(0x13, dest.encode()) + tlv(0x14, amount.encode())
        if k == 2:
            p += tlv(0x15, token.encode())
        out.append((f"hl_{name}", 0x11, p, None))
    for m in re.finditer(r'\{"(\w+)", (\d), (\d+)ULL, "0x(\w{40})", "([^"]*)", "([^"]*)", "0x(\w{40})", "(\w{64})", "(\w{64})", (\d+)ULL, (\d+)ULL', VEC):
        name, kind, chain, token, dname, dver, spender, value, nonce, deadline, exp = m.groups()
        p = tlv(1, PATH) + tlv(0x30, bytes([int(kind)])) + tlv(0x31, struct.pack("<Q", int(chain))) + tlv(0x32, bytes.fromhex(token))
        p += tlv(0x35, bytes.fromhex(spender)) + tlv(0x36, bytes.fromhex(value)) + tlv(0x37, bytes.fromhex(nonce)) + tlv(0x38, struct.pack("<Q", int(deadline)))
        p += tlv(0x33, dname.encode()) + tlv(0x34, dver.encode()) if kind == "0" else tlv(0x39, struct.pack("<Q", int(exp)))
        out.append((f"permit_{name}", 0x12, p, None))
    section = VEC.split("msg_vectors[]")[1].split("};")[0]
    for name, text in re.findall(r'\{"(\w+)", "((?:[^"\\]|\\.)*)", "[0-9a-f]{64}"', section):
        text = text.replace("\\n", "\n").replace('\\"', '"').encode()
        out.append((f"msg_{name}", 0x14, tlv(1, PATH) + tlv(0x50, text), None))
    return out


def main(dest):
    for sub in ("host", "frames", "evm"):
        os.makedirs(os.path.join(dest, sub), exist_ok=True)
    hd = bytes(range(32))
    commit = tagged("s2c/ecdsa/data", hd)
    n = 0
    # Taps page through any warning screen and review pages, then a hold confirms.
    approve = bytes([APPROVE_TAP] * 4 + [APPROVE_HOLD])
    for name, mtype, payload, raw in requests():
        w = lambda sub, fn, data: open(os.path.join(dest, sub, fn), "wb").write(data)
        w("host", f"{name}_approve", frame(mtype, payload) + approve)
        w("host", f"{name}_reject", frame(mtype, payload) + bytes([REJECT]))
        w("host", f"{name}_antiexfil", frame(mtype, payload + tlv(0x40, commit)) + approve + frame(0x13, tlv(0x41, hd)))
        w("frames", name, b"noise\r\n" + wire(mtype, payload) + wire(0x13, tlv(0x41, hd), 2))
        if raw:
            w("evm", name, raw)
        n += 1
    # PSBTs: chunked upload, sign, fetch signatures (plain and with anti-exfil).
    btc = open(os.path.join(ROOT, "firmware/tests/btc_vectors.h")).read()
    for name, hx in re.findall(r'\{"(\w+)", "(70736274ff[0-9a-f]+)"', btc):
        psbt = bytes.fromhex(hx)
        up = b"".join(frame(0x20, tlv(0x60, struct.pack("<Q", o)) + tlv(0x61, psbt[o:o + 400])) for o in range(0, len(psbt), 400))
        sign = tlv(0x62, struct.pack("<Q", len(psbt))) + tlv(0x63, hashlib.sha256(psbt).digest())
        fetch = frame(0x22, tlv(0x64, b"\x00")) + frame(0x22, tlv(0x64, b"\x01"))
        open(os.path.join(dest, "host", f"psbt_{name}"), "wb").write(up + frame(0x21, sign) + approve + fetch)
        nin = psbt.count(bytes.fromhex("fdffffff"))  # inputs (sequence 0xfffffffd) - close enough for a seed
        hds = [bytes([k]) * 32 for k in range(max(nin, 1))]
        ae = tlv(0x40, b"".join(tagged("s2c/ecdsa/data", h) for h in hds))
        open(os.path.join(dest, "host", f"psbt_{name}_antiexfil"), "wb").write(
            up + frame(0x21, sign + ae) + approve + frame(0x13, tlv(0x41, b"".join(hds))) + fetch)
        n += 1
    sol = open(os.path.join(ROOT, "firmware/tests/sol_vectors.h")).read()
    for name, hx in re.findall(r'\{"(\w+)", "([0-9a-f]+)", "(?:OK|WARN|REFUSE)"', sol):
        p = tlv(1, b"m/44'/501'/0'/0'") + tlv(2, bytes.fromhex(hx))
        open(os.path.join(dest, "host", f"sol_{name}"), "wb").write(frame(0x30, p) + approve)
        n += 1
    open(os.path.join(dest, "host", "xpub"), "wb").write(frame(0x23, tlv(1, b"m/84'/0'/0'")) + frame(0x02, tlv(1, b"m/84'/0'/0'/0/0")))
    open(os.path.join(dest, "host", "address"), "wb").write(frame(0x02, tlv(1, PATH)) + frame(0x01, b""))
    print(f"{n} requests -> {dest}/{{host,frames,evm}}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "build/fuzz/corpus")
