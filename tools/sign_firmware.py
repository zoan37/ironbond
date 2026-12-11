#!/usr/bin/env python3
"""Create, sign and verify Ironbond hybrid post-quantum firmware images
(format: firmware/boot/include/fwimage.h, Format 2: BIP340 Schnorr + NIST FIPS 204 ML-DSA-65).

Both signers are pure Python with zero external pip dependencies:
  - BIP340 Schnorr: official vendored reference at firmware/third_party/bips/bip-0340/reference.py
  - ML-DSA-65:      independent pure-Python FIPS 204 oracle at tools/mldsa65.py

A release needs 2 of the 3 hybrid firmware keys; each signer slot carries BOTH
a BIP340 Schnorr signature (64 B) AND an ML-DSA-65 signature (3309 B):

    sign_firmware.py keygen key1.hex                       # 64-byte hybrid seed -> prints pubkey file
    sign_firmware.py create build/u585/ironbond-app.bin fw.img --version 0.2.0
    sign_firmware.py sign fw.img --key key1.hex --index 0 --expect-payload-sha256 <sha256>
    sign_firmware.py sign fw.img --key key3.hex --index 2 --expect-payload-sha256 <sha256>
    sign_firmware.py verify fw.img --pubkeys keys.bin

--test-keys uses three public, deterministic hybrid keys for CI. Never ship with them.
"""
import argparse
import hashlib
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Never write __pycache__ into the vendored tree: tools/vendor.py verify flags it.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, "firmware/third_party/bips/bip-0340"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import reference as bip340  # noqa: E402
import mldsa65  # noqa: E402

FW_MAGIC = b"IBFW"
FW_FORMAT = 2
FW_HEADER_SIZE = 16384
FW_KEYS = 3
FW_PQ_SIG_SIZE = mldsa65.SIG_BYTES  # 3309
FW_PQ_PK_SIZE = mldsa65.PK_BYTES    # 1952
FW_PAD_SIZE = FW_HEADER_SIZE - (4 + 1 + 1 + 2 + 4 + 4 + 32 + 20 + FW_KEYS * 64 + FW_KEYS * FW_PQ_SIG_SIZE)
assert FW_PAD_SIZE == 6197

HEADER = struct.Struct(f"<4sBB2xII32s20s{FW_KEYS * 64}s{FW_KEYS * FW_PQ_SIG_SIZE}s{FW_PAD_SIZE}x")
assert HEADER.size == FW_HEADER_SIZE
TAG = b"ironbond/fw/v2"

MASK_AT = 5
RESERVED = slice(6, 8)
SIGS_AT = 68
PQ_SIGS_AT = SIGS_AT + FW_KEYS * 64
PAD_AT = PQ_SIGS_AT + FW_KEYS * FW_PQ_SIG_SIZE
PAD = slice(PAD_AT, FW_HEADER_SIZE)


def test_key(i):
    """Returns (schnorr_sk[32], mldsa65_seed[32]) for deterministic CI test key i."""
    sk_c = hashlib.sha256(b"ironbond/test-fw-key/schnorr/%d" % i).digest()
    sk_pq = hashlib.sha256(b"ironbond/test-fw-key/mldsa65/%d" % i).digest()
    return sk_c, sk_pq


def pubkey_from_seed(key_pair):
    sk_c, sk_pq_seed = key_pair
    pk_c = bip340.pubkey_gen(sk_c)
    pk_pq, _ = mldsa65.keygen_internal(sk_pq_seed)
    return pk_c, pk_pq


def pack_pubkeys(pubkeys):
    if len(pubkeys) != FW_KEYS:
        raise ValueError(f"expected {FW_KEYS} hybrid pubkeys, got {len(pubkeys)}")
    return b"".join(pk_c + pk_pq for pk_c, pk_pq in pubkeys)


def unpack_pubkeys(blob):
    unit = 32 + FW_PQ_PK_SIZE
    if len(blob) != FW_KEYS * unit:
        raise ValueError(f"pubkey bundle must be {FW_KEYS * unit} bytes, got {len(blob)}")
    return [(blob[i * unit:i * unit + 32], blob[i * unit + 32:(i + 1) * unit]) for i in range(FW_KEYS)]


def signing_hash(header):
    """What each hybrid key signs: header with sig_mask, sigs, and pq_sigs zeroed."""
    body = bytearray(header[:FW_HEADER_SIZE])
    body[MASK_AT] = 0
    body[SIGS_AT:PAD_AT] = bytes(PAD_AT - SIGS_AT)
    t = hashlib.sha256(TAG).digest()
    return hashlib.sha256(t + t + bytes(body)).digest()


def parse_version(s):
    parts = s.split(".")
    if len(parts) != 3:
        raise ValueError(f"version must be MAJOR.MINOR.PATCH, got {s!r}")
    a, b, c = (int(x) for x in parts)
    if not all(0 <= x < 256 for x in (a, b, c)):
        raise ValueError(f"version components must be 0..255, got {s!r}")
    return a << 16 | b << 8 | c


def create(payload, version, build_id):
    if len(build_id) != 20:
        raise ValueError(f"build_id must be 20 bytes, got {len(build_id)}")
    fields = (FW_MAGIC, FW_FORMAT, 0, version, len(payload), hashlib.sha256(payload).digest(),
              build_id, bytes(FW_KEYS * 64), bytes(FW_KEYS * FW_PQ_SIG_SIZE))
    return HEADER.pack(*fields) + payload


def check_header(image):
    """The same structural checks as the C verifier (fwimage.c): None if fine, else why not."""
    if len(image) < FW_HEADER_SIZE:
        return "image too short"
    magic, fmt, mask, version, size, phash, _build, sigs, pq_sigs = HEADER.unpack(image[:FW_HEADER_SIZE])
    if magic != FW_MAGIC or fmt != FW_FORMAT or any(image[RESERVED]) or any(image[PAD]) or mask & ~0b111:
        return "not an ironbond firmware image (magic, format, reserved bytes or signature mask)"
    if version == 0 or (version >> 24) != 0:
        return f"invalid firmware version 0x{version:08x} (must be 0.0.1..255.255.255)"
    if size != len(image) - FW_HEADER_SIZE or hashlib.sha256(image[FW_HEADER_SIZE:]).digest() != phash:
        return "bad header or payload"
    for i in range(FW_KEYS):
        if not ((mask >> i) & 1):
            if any(sigs[i * 64:(i + 1) * 64]) or any(pq_sigs[i * FW_PQ_SIG_SIZE:(i + 1) * FW_PQ_SIG_SIZE]):
                return f"unused signature slot {i} contains non-zero bytes"
    return None


def check_distinct_pubkeys(pubkeys):
    """Ensure all FW_KEYS slots carry pairwise-distinct classical and PQ keys."""
    for i in range(len(pubkeys)):
        for j in range(i + 1, len(pubkeys)):
            if pubkeys[i][0] == pubkeys[j][0] or pubkeys[i][1] == pubkeys[j][1]:
                raise ValueError(f"duplicate firmware public key in slots {i} and {j}")


def format_image_summary(image):
    _magic, _fmt, mask, version, size, phash, build, _sigs, _pq_sigs = HEADER.unpack(image[:FW_HEADER_SIZE])
    ver = f"{version >> 16}.{version >> 8 & 255}.{version & 255}"
    return f"version={ver} size={size}B payload_sha256={phash.hex()} build={build.hex()} sig_mask=0b{mask:03b}"


def sign(image, key_pair, index):
    if not (0 <= index < FW_KEYS):
        raise ValueError(f"signer index must be 0..{FW_KEYS - 1}, got {index}")
    why = check_header(image)
    if why:
        raise ValueError(why)
    sk_c, sk_pq_seed = key_pair
    pk_c = bip340.pubkey_gen(sk_c)
    pk_pq, sk_pq = mldsa65.keygen_internal(sk_pq_seed)
    header = bytearray(image[:FW_HEADER_SIZE])
    digest = signing_hash(header)
    sig_c = bip340.schnorr_sign(digest, sk_c, os.urandom(32))
    sig_pq = mldsa65.sign(sk_pq, digest, ctx=TAG, rnd=os.urandom(32))
    # Post-sign self-verification (guards against host memory/CPU faults before writing image).
    if not bip340.schnorr_verify(digest, pk_c, sig_c):
        raise RuntimeError("BIP340 post-sign self-verification failed")
    if not mldsa65.verify(pk_pq, digest, sig_pq, ctx=TAG):
        raise RuntimeError("ML-DSA-65 post-sign self-verification failed")
    header[SIGS_AT + 64 * index:SIGS_AT + 64 * (index + 1)] = sig_c
    header[PQ_SIGS_AT + FW_PQ_SIG_SIZE * index:PQ_SIGS_AT + FW_PQ_SIG_SIZE * (index + 1)] = sig_pq
    header[MASK_AT] |= 1 << index
    return bytes(header) + image[FW_HEADER_SIZE:]


def verify(image, pubkeys, min_version=0):
    why = check_header(image)
    if why:
        return False, why
    try:
        check_distinct_pubkeys(pubkeys)
    except ValueError as e:
        return False, str(e)
    _magic, _fmt, mask, version, _size, phash, build, sigs, pq_sigs = HEADER.unpack(image[:FW_HEADER_SIZE])
    h = signing_hash(image)
    good = 0
    for i in range(FW_KEYS):
        sc = sigs[64 * i:64 * (i + 1)]
        sp = pq_sigs[FW_PQ_SIG_SIZE * i:FW_PQ_SIG_SIZE * (i + 1)]
        if mask >> i & 1:
            pk_c, pk_pq = pubkeys[i]
            if not bip340.schnorr_verify(h, pk_c, sc):
                return False, f"invalid BIP340 signature {i}"
            if not mldsa65.verify(pk_pq, h, sp, ctx=TAG):
                return False, f"invalid ML-DSA-65 signature {i}"
            good += 1
        elif any(sc) or any(sp):
            return False, f"non-zero bytes in unsigned slot {i}"
    if good < 2:
        return False, f"{good} of 3 hybrid signatures (need 2)"
    if version < min_version:
        return False, "downgrade"
    return True, (
        f"version {version >> 16}.{version >> 8 & 255}.{version & 255}, "
        f"{good} hybrid (BIP340+ML-DSA-65) signatures, "
        f"payload_sha256={phash.hex()}, build={build.hex()}"
    )


def load_key_file(path):
    raw = bytes.fromhex(open(path).read().strip())
    if len(raw) != 64:
        raise ValueError("hybrid key file must be 64 bytes (32B BIP340 + 32B ML-DSA-65 seed)")
    return raw[:32], raw[32:]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("out")
    k.add_argument("--pub-out", help="optional binary pubkey output (32B BIP340 + 1952B ML-DSA-65)")
    c = sub.add_parser("create")
    c.add_argument("payload")
    c.add_argument("out")
    c.add_argument("--version", required=True)
    s = sub.add_parser("sign")
    s.add_argument("image")
    sg = s.add_mutually_exclusive_group(required=True)
    sg.add_argument("--key", help="hex hybrid secret key file (64 bytes)")
    sg.add_argument("--test-keys", action="store_true")
    s.add_argument("--index", type=int, required=True)
    s.add_argument("--expect-payload-sha256", help="refuse to sign unless payload SHA-256 matches this hex digest")
    s.add_argument("--expect-version", help="refuse to sign unless header version matches MAJOR.MINOR.PATCH")
    v = sub.add_parser("verify")
    v.add_argument("image")
    vg = v.add_mutually_exclusive_group(required=True)
    vg.add_argument("--pubkeys", help="binary 3-key bundle (3 * 1984 bytes)")
    vg.add_argument("--test-keys", action="store_true")
    v.add_argument("--min-version", default="0.0.0")
    a = sub.add_parser("test-image", help="CI: sign a payload with hybrid test keys 0 and 2")
    a.add_argument("payload")
    a.add_argument("out")
    a.add_argument("keys_out")
    h = sub.add_parser("header", help="emit C header with static const fw_key_t boot_keys[FW_KEYS]")
    h.add_argument("out")
    hg = h.add_mutually_exclusive_group(required=True)
    hg.add_argument("--pubkeys", help="binary 3-key bundle (3 * 1984 bytes)")
    hg.add_argument("--test-keys", action="store_true")
    args = ap.parse_args()

    if args.cmd == "keygen":
        if args.pub_out and os.path.abspath(args.pub_out) == os.path.abspath(args.out):
            ap.error("--pub-out must not alias secret key output path")
        seed = os.urandom(64)
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, seed.hex().encode() + b"\n")
        os.close(fd)
        pk_c, pk_pq = pubkey_from_seed((seed[:32], seed[32:]))
        if args.pub_out:
            pfd = os.open(args.pub_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            os.write(pfd, pk_c + pk_pq)
            os.close(pfd)
        print(f"schnorr={pk_c.hex()} mldsa65_sha256={hashlib.sha256(pk_pq).hexdigest()}")
    elif args.cmd == "create":
        try:
            build = bytes.fromhex(subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"],
                                                 capture_output=True, text=True).stdout.strip())
            if len(build) != 20:
                build = bytes(20)
        except ValueError:
            build = bytes(20)
        payload = open(args.payload, "rb").read()
        if len(payload) > 0xDA000:
            raise ValueError(f"payload ({len(payload)} B) exceeds STM32U585 A/B app slot (892928 B)")
        open(args.out, "wb").write(create(payload, parse_version(args.version), build))
    elif args.cmd == "sign":
        if not args.test_keys and not args.key:
            ap.error("provide --key <file> or --test-keys")
        if not args.test_keys and (not args.expect_payload_sha256 or not args.expect_version):
            ap.error("production signing requires --expect-payload-sha256 <hex> and --expect-version <MAJOR.MINOR.PATCH>")
        kp = test_key(args.index) if args.test_keys else load_key_file(args.key)
        with open(args.image, "rb") as f:
            raw_img = f.read()
        why = check_header(raw_img)
        if why:
            raise ValueError(why)
        hdr_fields = HEADER.unpack(raw_img[:FW_HEADER_SIZE])
        hdr_ver, phash_hex = hdr_fields[3], hdr_fields[5].hex()
        if args.expect_version and hdr_ver != parse_version(args.expect_version):
            got_v = f"{hdr_ver >> 16}.{hdr_ver >> 8 & 255}.{hdr_ver & 255}"
            raise ValueError(f"version mismatch: image has {got_v}, expected {args.expect_version}")
        if args.expect_payload_sha256 and phash_hex != args.expect_payload_sha256.strip().lower():
            raise ValueError(f"payload SHA-256 mismatch: image has {phash_hex}, expected {args.expect_payload_sha256}")
        signed = sign(raw_img, kp, args.index)
        img_dir = os.path.dirname(os.path.abspath(args.image)) or "."
        fd, tmp = tempfile.mkstemp(prefix=".ib-sign-", dir=img_dir)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(signed)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, args.image)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        print(f"signed slot {args.index}: {format_image_summary(signed)}")
    elif args.cmd == "verify":
        if not args.test_keys and not args.pubkeys:
            ap.error("provide --pubkeys <file> or --test-keys")
        pubs = [pubkey_from_seed(test_key(i)) for i in range(FW_KEYS)] if args.test_keys \
            else unpack_pubkeys(open(args.pubkeys, "rb").read())
        ok, msg = verify(open(args.image, "rb").read(), pubs, parse_version(args.min_version))
        print(("ok: " if ok else "FAIL: ") + msg)
        return 0 if ok else 1
    elif args.cmd == "test-image":
        img = create(open(args.payload, "rb").read(), parse_version("1.2.3"), bytes(20))
        img = sign(sign(img, test_key(0), 0), test_key(2), 2)
        open(args.out, "wb").write(img)
        pubs = [pubkey_from_seed(test_key(i)) for i in range(FW_KEYS)]
        open(args.keys_out, "wb").write(pack_pubkeys(pubs))
        ok, msg = verify(img, pubs)
        if not ok:
            raise RuntimeError(f"test-image self-verify failed: {msg}")
    elif args.cmd == "header":
        if not args.test_keys and not args.pubkeys:
            ap.error("provide --pubkeys <file> or --test-keys")
        pubs = [pubkey_from_seed(test_key(i)) for i in range(FW_KEYS)] if args.test_keys \
            else unpack_pubkeys(open(args.pubkeys, "rb").read())
        check_distinct_pubkeys(pubs)
        lines = [
            "// Generated by tools/sign_firmware.py header.",
            "#pragma once",
            '#include "fwimage.h"',
            "",
            "static const fw_key_t boot_keys[FW_KEYS] = {",
        ]
        for idx, (pk_c, pk_pq) in enumerate(pubs):
            lines.append(f"    [{idx}] = {{")
            lines.append("        .schnorr = {" + ", ".join(f"0x{b:02x}" for b in pk_c) + "},")
            lines.append("        .mldsa65 = {")
            for off in range(0, len(pk_pq), 16):
                chunk = pk_pq[off:off + 16]
                lines.append("            " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
            lines.append("        },")
            lines.append("    },")
        lines.append("};")
        open(args.out, "w").write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
