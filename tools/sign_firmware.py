#!/usr/bin/env python3
"""Create, sign and verify clearsign firmware images (format: firmware/boot/include/fwimage.h).

Schnorr signing/verification is the official BIP340 reference implementation,
vendored and hash-pinned at firmware/third_party/bips/bip-0340/reference.py.
Standard library otherwise. A release needs 2 of the 3 firmware keys; each key
holder signs separately, on their own machine:

    sign_firmware.py keygen key1.hex                       # prints the x-only public key
    sign_firmware.py create build/u585/clearsign-u585.bin fw.img --version 0.2.0
    sign_firmware.py sign fw.img --key key1.hex --index 0
    sign_firmware.py sign fw.img --key key3.hex --index 2
    sign_firmware.py verify fw.img --pubkeys <k0>,<k1>,<k2>

--test-keys uses three public, deterministic keys for CI. Never ship with them.
"""
import argparse
import hashlib
import os
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Never write __pycache__ into the vendored tree: tools/vendor.py verify flags it,
# and a stale .pyc is exactly the kind of file that could run instead of the source.
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, "firmware/third_party/bips/bip-0340"))
import reference as bip340  # noqa: E402

HEADER = struct.Struct("<4sBB2xII32s20s192s764x")
assert HEADER.size == 1024
TAG = b"clearsign/fw/v1"


def test_key(i):
    return hashlib.sha256(b"clearsign/test-fw-key/%d" % i).digest()


MASK_AT, SIGS_AT, RESERVED, PAD = 5, 68, slice(6, 8), slice(260, 1024)  # offsets in the header (fwimage.h)


def signing_hash(header):
    """What each key signs: the header as it is, with sig_mask and sigs zeroed (fw_signing_hash)."""
    body = bytearray(header[:1024])
    body[MASK_AT] = 0
    body[SIGS_AT:SIGS_AT + 192] = bytes(192)
    t = hashlib.sha256(TAG).digest()
    return hashlib.sha256(t + t + bytes(body)).digest()


def parse_version(s):
    a, b, c = (int(x) for x in s.split("."))
    assert all(0 <= x < 256 for x in (a, b, c))
    return a << 16 | b << 8 | c


def create(payload, version, build_id):
    fields = (b"CSFW", 1, 0, version, len(payload), hashlib.sha256(payload).digest(), build_id, bytes(192))
    return HEADER.pack(*fields) + payload


def check_header(image):
    """The same structural checks as the C verifier (fwimage.c): None if fine, else why not."""
    if len(image) < 1024:
        return "image too short"
    magic, fmt, mask, _version, size, phash, _build, _sigs = HEADER.unpack(image[:1024])
    if magic != b"CSFW" or fmt != 1 or any(image[RESERVED]) or any(image[PAD]) or mask & ~0b111:
        return "not a clearsign firmware image (magic, format, reserved bytes or signature mask)"
    if size != len(image) - 1024 or hashlib.sha256(image[1024:]).digest() != phash:
        return "bad header or payload"
    return None


def sign(image, seckey, index):
    assert 0 <= index < 3
    why = check_header(image)
    if why:
        raise ValueError(why)
    header = bytearray(image[:1024])
    header[SIGS_AT + 64 * index:SIGS_AT + 64 * index + 64] = bip340.schnorr_sign(signing_hash(header), seckey, os.urandom(32))
    header[MASK_AT] |= 1 << index
    return bytes(header) + image[1024:]


def verify(image, pubkeys, min_version=0):
    why = check_header(image)
    if why:
        return False, why
    _magic, _fmt, mask, version, _size, _phash, _build, sigs = HEADER.unpack(image[:1024])
    h = signing_hash(image)
    good = 0
    for i in range(3):
        if mask >> i & 1:
            if not bip340.schnorr_verify(h, pubkeys[i], sigs[64 * i:64 * i + 64]):
                return False, f"invalid signature {i}"
            good += 1
    if good < 2:
        return False, f"{good} of 3 signatures (need 2)"
    if version < min_version:
        return False, "downgrade"
    return True, f"version {version >> 16}.{version >> 8 & 255}.{version & 255}, {good} signatures"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen")
    k.add_argument("out")
    c = sub.add_parser("create")
    c.add_argument("payload")
    c.add_argument("out")
    c.add_argument("--version", required=True)
    s = sub.add_parser("sign")
    s.add_argument("image")
    s.add_argument("--key", help="hex secret key file")
    s.add_argument("--index", type=int, required=True)
    s.add_argument("--test-keys", action="store_true")
    v = sub.add_parser("verify")
    v.add_argument("image")
    v.add_argument("--pubkeys", help="k0,k1,k2 (hex x-only)")
    v.add_argument("--test-keys", action="store_true")
    v.add_argument("--min-version", default="0.0.0")
    a = sub.add_parser("test-image", help="CI: sign a payload with test keys 0 and 2")
    a.add_argument("payload")
    a.add_argument("out")
    args = ap.parse_args()

    if args.cmd == "keygen":
        sk = os.urandom(32)
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, sk.hex().encode() + b"\n")
        os.close(fd)
        print(bip340.pubkey_gen(sk).hex())
    elif args.cmd == "create":
        try:
            build = bytes.fromhex(subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip())
        except ValueError:
            build = bytes(20)
        open(args.out, "wb").write(create(open(args.payload, "rb").read(), parse_version(args.version), build))
    elif args.cmd == "sign":
        sk = test_key(args.index) if args.test_keys else bytes.fromhex(open(args.key).read().strip())
        with open(args.image, "rb") as f:  # read (and sign) in full before anything is written
            signed = sign(f.read(), sk, args.index)
        tmp = args.image + ".signing"
        with open(tmp, "wb") as f:
            f.write(signed)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, args.image)  # atomic: the old image stays whole until the new one is
    elif args.cmd == "verify":
        pubs = [bip340.pubkey_gen(test_key(i)) for i in range(3)] if args.test_keys else [bytes.fromhex(x) for x in args.pubkeys.split(",")]
        ok, msg = verify(open(args.image, "rb").read(), pubs, parse_version(args.min_version))
        print(("ok: " if ok else "FAIL: ") + msg)
        return 0 if ok else 1
    elif args.cmd == "test-image":
        img = create(open(args.payload, "rb").read(), parse_version("1.2.3"), bytes(20))
        img = sign(sign(img, test_key(0), 0), test_key(2), 2)
        open(args.out, "wb").write(img)
        print(",".join(bip340.pubkey_gen(test_key(i)).hex() for i in range(3)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
