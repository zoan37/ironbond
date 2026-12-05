#!/usr/bin/env python3
"""Generate a rich seeded corpus for formal/fuzz/fuzz_parsers.c from real test vectors."""
import os
import re
import struct
import sys
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def write_seed(out_dir, name, selector, payload):
    with open(os.path.join(out_dir, name), "wb") as f:
        f.write(bytes([selector]) + payload)


def make_cs_frame(mtype, seq, payload):
    head = struct.pack("<2sBBBH", b"CS", 1, mtype, seq, len(payload))
    frame = head + payload
    return frame + struct.pack("<I", zlib.crc32(frame))


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "build", "fuzz", "corpus")
    os.makedirs(out_dir, exist_ok=True)
    count = 0

    # 0: proto.c valid CS frames & TLV payloads
    tlv1 = struct.pack("<BH", 0x01, 15) + b"m/44'/60'/0'/0/0"[:15]
    tlv2 = struct.pack("<BH", 0x60, 8) + struct.pack("<Q", 42)
    write_seed(out_dir, "proto_frame_0", 0, make_cs_frame(0x02, 1, tlv1 + tlv2))
    write_seed(out_dir, "proto_tlv_raw", 0, tlv1 + tlv2)
    count += 2

    # 1: EVM unsigned tx vectors from signing_vectors.h
    sv = open(os.path.join(ROOT, "firmware", "tests", "signing_vectors.h")).read()
    for i, hx in enumerate(re.findall(r'\{"\w+",\s*"([0-9a-f]+)",\s*"[0-9a-f]{64}"', sv)):
        if len(hx) >= 20 and len(hx) % 2 == 0:
            write_seed(out_dir, f"evm_{i}", 1, bytes.fromhex(hx))
            count += 1

    # 2: Bitcoin/Dogecoin PSBT vectors from btc_vectors.h
    bv = open(os.path.join(ROOT, "firmware", "tests", "btc_vectors.h")).read()
    for i, hx in enumerate(re.findall(r'\{"[^"]+",\s*"(70736274ff[0-9a-f]+)"', bv)):
        write_seed(out_dir, f"psbt_{i}", 2, bytes.fromhex(hx))
        count += 1

    # 3: Solana message vectors from sol_vectors.h
    sol_path = os.path.join(ROOT, "firmware", "tests", "sol_vectors.h")
    if os.path.exists(sol_path):
        slv = open(sol_path).read()
        for i, hx in enumerate(re.findall(r'"([0-9a-f]{64,})"', slv)):
            if len(hx) % 2 == 0:
                write_seed(out_dir, f"sol_{i}", 3, bytes.fromhex(hx))
                count += 1

    # 4: Monero transfer request header seed
    write_seed(out_dir, "xmr_hdr", 4, b"XMRTX1" + b"\x01\x01" + b"\x00" * 128)
    count += 1

    # 5: Seaport 1.6 raw order seed
    seaport_blob = (
        struct.pack("<Q", 1) + b"\x00" * 20 + b"\x00" +
        struct.pack("<QQ", 1700000000, 1800000000) +
        b"\x00" * 32 + b"\x01" * 32 + b"\x00" * 32 + b"\x00" * 32 +
        bytes([1, 1]) +
        bytes([2]) + b"\x11" * 20 + b"\x00" * 31 + b"\x01" + b"\x00" * 31 + b"\x01" + b"\x00" * 31 + b"\x01" +
        bytes([0]) + b"\x00" * 20 + b"\x00" * 32 + b"\x00" * 24 + struct.pack(">Q", 10**18) +
        b"\x00" * 24 + struct.pack(">Q", 10**18) + b"\x98" * 20
    )
    write_seed(out_dir, "seaport_0", 5, seaport_blob)
    count += 1

    # 6: EIP-4361 SIWE + plain text seeds
    siwe = (
        b"app.uniswap.org wants you to sign in with your Ethereum account:\n"
        b"0x9858EfFD232B4033E47d90003D41EC34EcaEda94\n\nSign in.\n\n"
        b"URI: https://app.uniswap.org/\nVersion: 1\nChain ID: 1\nNonce: 8f3k2j1h\n"
        b"Issued At: 2026-10-15T14:00:00Z"
    )
    write_seed(out_dir, "siwe_0", 6, siwe)
    write_seed(out_dir, "msg_plain", 6, b"Hello Ironbond hardware wallet")
    count += 2

    # 7: Bootloader rollback log + valid ARM vector table seed
    rb_slot = struct.pack("<III", 0x52425630, 1, (~1) & 0xFFFFFFFF)
    rb_slot += struct.pack("<I", zlib.crc32(rb_slot))
    rb_slot2 = struct.pack("<III", 0x52425631, 1, (~1) & 0xFFFFFFFF)
    rb_slot2 += struct.pack("<I", zlib.crc32(rb_slot2))
    write_seed(out_dir, "rb_valid", 7, rb_slot + rb_slot2 + b"\xff" * 64)
    vt = struct.pack("<II", 0x200C0000, 0x08024041) + struct.pack("<14I", *([0x08024045] * 14)) + b"\x00" * 32
    write_seed(out_dir, "arm_vt", 7, vt)
    count += 2

    print(f"seeded {count} corpus inputs into {out_dir}")


if __name__ == "__main__":
    main()
