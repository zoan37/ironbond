#!/usr/bin/env python3
"""Monero transfers through the device: the host's side (docs/monero.md, stage 2b).

The device decides and shows where funds go, derives every output, checks every
input, and signs (CLSAG). This module does the public, heavy parts:
  - picks decoys and fetches rings from monerod,
  - the range proof (Bulletproofs+, a port of Monero's bulletproofs_plus.cc),
  - serializes the transaction for broadcast.
None of it can redirect funds: a bad ring or range proof makes the transaction
invalid on chain, and the device signs a hash it computed over its own outputs.

Needs PyNaCl (libsodium) and pycryptodome (keccak).
"""
import json
import os
import random
import struct
import urllib.request

import nacl.bindings as nb
from Crypto.Hash import keccak as _keccak

L = 2**252 + 27742317777372353535851937790883648493
P25519 = 2**255 - 19
INV8 = pow(8, -1, L)
G = nb.crypto_scalarmult_ed25519_base_noclamp((1).to_bytes(32, "little"))
H = bytes.fromhex("8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94")
IDENTITY = (1).to_bytes(32, "little")


def keccak(data):
    k = _keccak.new(digest_bits=256)
    k.update(data)
    return k.digest()


def hs(data):  # hash to scalar
    return int.from_bytes(keccak(data), "little") % L


def sc(x):
    return (x % L).to_bytes(32, "little")


def scint(b):
    return int.from_bytes(b, "little")


def varint(n):
    out = b""
    while n >= 0x80:
        out += bytes([(n & 0x7F) | 0x80])
        n >>= 7
    return out + bytes([n])


# ---- points --------------------------------------------------------------------------------
# libsodium for the arithmetic on prime-order points (G, H, the range-proof generators).

def mul(s, P):
    s %= L
    if s == 0 or P == IDENTITY:
        return IDENTITY
    return nb.crypto_scalarmult_ed25519_noclamp(sc(s), P)


def mulG(s):
    s %= L
    return IDENTITY if s == 0 else nb.crypto_scalarmult_ed25519_base_noclamp(sc(s))


def add(P, Q):
    if P == IDENTITY:
        return Q
    if Q == IDENTITY:
        return P
    return nb.crypto_core_ed25519_add(P, Q)


def multiexp(pairs):
    acc = IDENTITY
    for s, P in pairs:
        acc = add(acc, mul(s, P))
    return acc


# Monero's hash_to_p3: ge_fromfe_frombytes_vartime(keccak(data)), times 8. A port of
# the reference (crypto-ops.c), in plain integers mod p; checked against Monero's
# own hash_to_point / hash_to_ec vectors (selftest below).
_A = 486662
_SQRTM1 = pow(2, (P25519 - 1) // 4, P25519)


def _sqrt(x):
    r = pow(x, (P25519 + 3) // 8, P25519)
    if r * r % P25519 != x % P25519:
        r = r * _SQRTM1 % P25519
    assert r * r % P25519 == x % P25519
    return r


_FFFB1 = _sqrt(-2 * _A * (_A + 2) % P25519)
_FFFB2 = _sqrt(2 * _A * (_A + 2) % P25519)
_FFFB3 = _sqrt(-_SQRTM1 * _A * (_A + 2) % P25519)
_FFFB4 = _sqrt(_SQRTM1 * _A * (_A + 2) % P25519)
_ROOTS = None  # (fffb1..4) after the selftest picks the right square roots


def _fromfe(s, roots):
    p = P25519
    f1, f2, f3, f4 = roots
    u = int.from_bytes(s, "little") % p
    v = 2 * u * u % p
    w = (v + 1) % p
    x = (w * w - 2 * _A * _A * u * u) % p
    rx = w * pow(x, 3, p) * pow(w * pow(x, 7, p), (p - 5) // 8, p) % p  # (w/x)^((p+3)/8)
    x = rx * rx % p * x % p
    if (w - x) % p:
        if (w + x) % p:
            x = x * _SQRTM1 % p
            rx = rx * (f3 if (w - x) % p else f4) % p
            z, sign = (-_A) % p, 1
        else:
            rx = rx * f1 % p
            rx, z, sign = rx * u % p, (-_A) * v % p, 0
    else:
        rx = rx * f2 % p
        rx, z, sign = rx * u % p, (-_A) * v % p, 0
    if (rx & 1) != sign:
        rx = (-rx) % p
    rz, ry = (z + w) % p, (z - w) % p
    rx = rx * rz % p
    zi = pow(rz, p - 2, p)
    X, Y = rx * zi % p, ry * zi % p
    return (Y | ((X & 1) << 255)).to_bytes(32, "little")


def _ed_add(P, Q):  # affine Edwards addition (for x8 of possibly small-order-tainted points)
    p = P25519
    d = -121665 * pow(121666, p - 2, p) % p
    (x1, y1), (x2, y2) = P, Q
    t = d * x1 * x2 * y1 * y2 % p
    return ((x1 * y2 + y1 * x2) * pow(1 + t, p - 2, p) % p, (y1 * y2 + x1 * x2) * pow(1 - t, p - 2, p) % p)


def _decode(b):
    p = P25519
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    d = -121665 * pow(121666, p - 2, p) % p
    x = _sqrt((y * y - 1) * pow(d * y * y + 1, p - 2, p) % p)
    if (x & 1) != b[31] >> 7:
        x = (-x) % p
    return (x, y)


def _encode(P):
    x, y = P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def hash_to_point(h32, roots=None):  # no cofactor (tests' "hash_to_point")
    return _fromfe(h32, roots or _ROOTS)


def hash_to_p3(data, roots=None):  # Hp(data) = 8 * fromfe(keccak(data))
    Pt = _decode(_fromfe(keccak(data), roots or _ROOTS))
    for _ in range(3):
        Pt = _ed_add(Pt, Pt)
    return _encode(Pt)


def _pick_roots():
    """Choose the square-root signs that reproduce Monero's vectors."""
    global _ROOTS
    here = os.path.dirname(os.path.abspath(__file__))
    text = open(os.path.join(here, "..", "firmware", "tests", "xmr_ki_vectors.h")).read()
    import re
    sect = text.split("xv_hash_to_point[] = {")[1].split("};")[0]
    vecs = [tuple(bytes(int(x, 16) for x in g.split(", ")) for g in pair)
            for pair in re.findall(r"\{\{([0-9a-fx, ]+)\}, \{([0-9a-fx, ]+)\}\}", sect)]
    p = P25519
    for s1 in (1, -1):
        for s2 in (1, -1):
            for s3 in (1, -1):
                for s4 in (1, -1):
                    roots = (s1 * _FFFB1 % p, s2 * _FFFB2 % p, s3 * _FFFB3 % p, s4 * _FFFB4 % p)
                    if all(_fromfe(a, roots) == b for a, b in vecs):
                        _ROOTS = roots
                        return len(vecs)
    raise RuntimeError("no root choice reproduces Monero's hash_to_point vectors")


_pick_roots()


# ---- Bulletproofs+ (port of Monero's bulletproofs_plus.cc, prover only) -----------------------

_GENS = []  # (Gi, Hi) pairs, generated on demand


def _gens(n):
    while len(_GENS) < n:
        i = len(_GENS)
        g = [hash_to_p3(keccak(H + b"bulletproof_plus" + varint(i * 2 + k))) for k in (0, 1)]
        _GENS.append((g[1], g[0]))  # Hi = exponent 2i, Gi = 2i+1
    return [g for g, _ in _GENS[:n]], [h for _, h in _GENS[:n]]


_TRANSCRIPT0 = None


def _rand():
    return int.from_bytes(os.urandom(64), "little") % L  # host randomness: the range proof hides only amounts the host knows


def bp_plus_prove(amounts, masks):
    """Range proof for amounts with commitment masks (ints). Returns a dict of
    A, A1, B, r1, s1, d1 (32 bytes each), L, R (lists)."""
    global _TRANSCRIPT0
    if _TRANSCRIPT0 is None:
        _TRANSCRIPT0 = hash_to_p3(keccak(b"bulletproof_plus_transcript"))
    N = 64
    M = 1
    while M < len(amounts):
        M *= 2
    MN = M * N
    Gi, Hi = _gens(MN)
    V = [add(mulG(g * INV8), mul(v * INV8, H)) for v, g in zip(amounts, masks)]
    aL = [(amounts[j] >> i) & 1 if j < len(amounts) else 0 for j in range(M) for i in range(N)]
    aR = [(a - 1) % L for a in aL]
    while True:
        t = hs(_TRANSCRIPT0 + sc(hs(b"".join(V))))
        alpha = _rand()
        A = add(multiexp([(aL[i] * INV8, Gi[i]) for i in range(MN)] + [(aR[i] * INV8, Hi[i]) for i in range(MN)]),
                mulG(alpha * INV8))
        y = t = hs(sc(t) + A)
        z = t = hs(sc(y))
        if y == 0 or z == 0:
            continue
        z2 = z * z % L
        d = [0] * MN
        d[0] = z2
        for i in range(1, N):
            d[i] = d[i - 1] * 2 % L
        for j in range(1, M):
            for i in range(N):
                d[j * N + i] = d[(j - 1) * N + i] * z2 % L
        ypow = [1]
        for _ in range(MN + 1):
            ypow.append(ypow[-1] * y % L)
        aL1 = [(a - z) % L for a in aL]
        aR1 = [(aR[i] + z + d[i] * ypow[MN - i]) % L for i in range(MN)]
        alpha1 = alpha
        temp = 1
        for g in masks:
            temp = temp * z2 % L
            alpha1 = (alpha1 + ypow[MN + 1] * temp * g) % L
        yinv = pow(y, -1, L)
        yinvpow = [1]
        for _ in range(MN):
            yinvpow.append(yinvpow[-1] * yinv % L)
        Gp, Hp, ap, bp = list(Gi), list(Hi), aL1, aR1
        Ls, Rs = [], []
        n = MN
        ok = True
        while n > 1:
            n //= 2
            wip = lambda a, b: sum(a[i] * b[i] % L * ypow[i + 1] for i in range(len(a))) % L
            cL = wip(ap[:n], bp[n:])
            cR = wip([a * ypow[n] % L for a in ap[n:]], bp[:n])
            dL, dR = _rand(), _rand()

            def lr(yv, G0, H0, a0, b0, c, dd):
                return multiexp([(ap[a0 + i] * yv * INV8, Gp[G0 + i]) for i in range(n)] +
                                [(bp[b0 + i] * INV8, Hp[H0 + i]) for i in range(n)] + [(c * INV8, H), (dd * INV8, G)])
            Lr = lr(yinvpow[n], n, 0, 0, n, cL, dL)
            Rr = lr(ypow[n], 0, n, n, 0, cR, dR)
            Ls.append(Lr)
            Rs.append(Rr)
            ch = t = hs(sc(t) + Lr + Rr)
            if ch == 0:
                ok = False
                break
            chi = pow(ch, -1, L)
            Gp = [add(mul(chi, Gp[i]), mul(yinvpow[n] * ch, Gp[n + i])) for i in range(n)]
            Hp = [add(mul(ch, Hp[i]), mul(chi, Hp[n + i])) for i in range(n)]
            ap = [(ap[i] * ch + ap[n + i] * chi * ypow[n]) % L for i in range(n)]
            bp = [(bp[i] * chi + bp[n + i] * ch) % L for i in range(n)]
            alpha1 = (alpha1 + dL * ch * ch + dR * chi * chi) % L
        if not ok:
            continue
        r, s_, d_, eta = _rand(), _rand(), _rand(), _rand()
        A1 = multiexp([(r * INV8, Gp[0]), (s_ * INV8, Hp[0]), (d_ * INV8, G),
                       ((r * y * bp[0] + s_ * y * ap[0]) * INV8, H)])
        B = add(mulG(eta * INV8), mul(r * y * s_ * INV8, H))
        e = hs(sc(t) + A1 + B)
        if e == 0:
            continue
        return {"V": V, "A": A, "A1": A1, "B": B, "r1": sc(r + ap[0] * e), "s1": sc(s_ + bp[0] * e),
                "d1": sc(eta + d_ * e + alpha1 * e * e), "L": Ls, "R": Rs}


def bp_hash(bp):  # what the CLSAG message commits to (V is in outPk)
    return keccak(bp["A"] + bp["A1"] + bp["B"] + bp["r1"] + bp["s1"] + bp["d1"] + b"".join(bp["L"]) + b"".join(bp["R"]))


def bp_bytes(bp):
    return (bp["A"] + bp["A1"] + bp["B"] + bp["r1"] + bp["s1"] + bp["d1"] + varint(len(bp["L"])) + b"".join(bp["L"]) +
            varint(len(bp["R"])) + b"".join(bp["R"]))


# ---- daemon -----------------------------------------------------------------------------------

class Daemon:
    def __init__(self, url):
        self.url = url.rstrip("/")

    def rpc(self, method, params=None):
        r = self._post("/json_rpc", {"jsonrpc": "2.0", "id": "0", "method": method, "params": params or {}})
        if "error" in r:
            raise RuntimeError(f"{method}: {r['error']}")
        return r["result"]

    def _post(self, path, body):
        req = urllib.request.Request(self.url + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.load(r)

    def other(self, path, body):
        return self._post("/" + path, body)


# ---- decoys: wallet2's gamma picker ------------------------------------------------------------

GAMMA_SHAPE, GAMMA_SCALE = 19.28, 1 / 1.61
SPENDABLE_AGE, BLOCK_TIME = 10, 120


def pick_decoys(daemon, real_index, count=15, rng=random.SystemRandom()):
    """Global indices of `count` decoys for a RingCT output, as wallet2 picks them:
    ages from a gamma distribution over log-seconds, mapped to outputs."""
    dist = daemon.rpc("get_output_distribution", {"amounts": [0], "cumulative": True, "binary": False})["distributions"][0]
    cum = dist["distribution"]
    height = dist["start_height"] + len(cum)
    # only outputs old enough to be spent (matching wallet2: cum[len(cum) - SPENDABLE_AGE])
    usable_blocks = len(cum) - (SPENDABLE_AGE - 1)
    if usable_blocks < 1:
        raise RuntimeError("chain too short for decoys")
    num_outs = cum[usable_blocks - 1]
    if num_outs < count + 1:
        raise RuntimeError("not enough outputs on chain for a ring")
    blocks = min(len(cum), 365 * 720)
    outs_in_span = cum[-1] - (cum[len(cum) - blocks - 1] if len(cum) - blocks - 1 >= 0 else 0)
    avg_time = BLOCK_TIME * blocks / max(outs_in_span, 1)
    picked = set()
    tries = 0
    import bisect
    while len(picked) < count:
        tries += 1
        if tries > 100000:
            raise RuntimeError("could not pick decoys")
        x = math.exp(rng.gammavariate(GAMMA_SHAPE, GAMMA_SCALE))
        if x > SPENDABLE_AGE * BLOCK_TIME:
            x -= SPENDABLE_AGE * BLOCK_TIME
        else:
            x = rng.uniform(0, 15 * BLOCK_TIME)  # recent-spend window
        back = int(x / avg_time)
        if back >= num_outs:
            continue
        target = num_outs - 1 - back
        blk = bisect.bisect_right(cum, target)  # block containing that output
        lo = cum[blk - 1] if blk > 0 else 0
        hi = cum[blk]
        g = rng.randrange(lo, hi) if hi > lo else lo
        if g != real_index and g < num_outs:
            picked.add(g)
    out = list(picked)
    rng.shuffle(out)
    return out


import math  # noqa: E402  (used by pick_decoys)


def ring_for(daemon, real_index):
    """Sorted global indices (decoys + real), and the ring's keys/commitments.
    Decoys must be spendable now: the daemon's "unlocked" flag (coinbase outputs
    stay locked for 60 blocks), as wallet2 checks.
    Real output is mixed into the first get_outs batch in randomized order so an
    observing daemon never sees a solo [real_index] lookup."""
    rng = random.SystemRandom()
    chosen = {}
    real_out = None
    for attempt in range(50):
        cand = [g for g in pick_decoys(daemon, real_index, count=30) if g not in chosen]
        rng.shuffle(cand)
        batch = list(cand)
        if real_out is None:
            batch.append(real_index)
            rng.shuffle(batch)
        outs = daemon.other("get_outs", {"outputs": [{"amount": 0, "index": g} for g in batch], "get_txid": False})["outs"]
        by_idx = dict(zip(batch, outs))
        if real_out is None:
            real_out = by_idx[real_index]
        for g in cand:
            if by_idx[g].get("unlocked") and len(chosen) < 15:
                chosen[g] = by_idx[g]
        if len(chosen) == 15:
            break
    else:
        raise RuntimeError("not enough unlocked outputs for a ring")
    chosen[real_index] = real_out
    idx = sorted(chosen)
    return idx, [bytes.fromhex(chosen[g]["key"]) for g in idx], [bytes.fromhex(chosen[g]["mask"]) for g in idx]


# ---- the transaction ----------------------------------------------------------------------------

def extra_len(n_out, n_add, with_pid):
    return 33 + (2 + 32 * n_add if n_add else 0) + (11 if with_pid else 0)


def tx_weight(inputs, n_out, extra_n, fee):
    """Exact serialized size (+ the range-proof clawback for >2 outputs)."""
    M, nlr = 1, 6
    while M < n_out:
        M, nlr = M * 2, nlr + 1
    pre = len(varint(2)) + 1 + len(varint(len(inputs)))
    for idx in inputs:
        rel = [idx[0]] + [idx[k] - idx[k - 1] for k in range(1, len(idx))]
        pre += 1 + 1 + 1 + sum(len(varint(r)) for r in rel) + 32
    pre += len(varint(n_out)) + n_out * 35 + len(varint(extra_n)) + extra_n
    base = 1 + len(varint(fee)) + 8 * n_out + 32 * n_out
    prunable = 1 + 6 * 32 + 2 * (len(varint(nlr)) + 32 * nlr) + len(inputs) * (16 * 32 + 64) + 32 * len(inputs)
    size = pre + base + prunable
    if M > 2:
        bp_base = 32 * (6 + 7 * 2) // 2
        size += (bp_base * M - 32 * (6 + 2 * nlr)) * 4 // 5
    return size


def encode_request(fee, dests, srcs):
    """The device's upload format (monero_tx.c). dests: (address|None, amount, (major, minor)|None)."""
    out = b"XMRTX1" + struct.pack("<QBB", fee, len(dests), len(srcs))
    for addr, amount, change in dests:
        if change is not None:
            out += b"\x01" + struct.pack("<II", *change)
        else:
            a = addr.encode()
            out += b"\x00" + bytes([len(a)]) + a
        out += struct.pack("<Q", amount)
    for s in srcs:
        out += s["tx_pub"] + struct.pack("<IIIQBBB", s["out_index"], s["major"], s["minor"], s["amount"],
                                         1 if s["coinbase"] else 0, 16, s["real"])
        out += b"".join(struct.pack("<Q", g) for g in s["ring_idx"])
        out += b"".join(s["ring_P"]) + b"".join(s["ring_C"])
    return out


def serialize(srcs, ki, outs, extra, fee, bp, clsags, pseudo):
    tx = varint(2) + varint(0) + varint(len(srcs))
    for s, k in zip(srcs, ki):
        idx = s["ring_idx"]
        rel = [idx[0]] + [idx[i] - idx[i - 1] for i in range(1, len(idx))]
        tx += b"\x02" + varint(0) + varint(len(rel)) + b"".join(varint(r) for r in rel) + k
    tx += varint(len(outs))
    for o in outs:
        tx += varint(0) + b"\x03" + o["key"] + o["view_tag"]
    tx += varint(len(extra)) + extra
    prefix_len = len(tx)
    tx += b"\x06" + varint(fee) + b"".join(o["enc"] for o in outs) + b"".join(o["commit"] for o in outs)
    tx += varint(1) + bp_bytes(bp)
    for c in clsags:
        tx += c  # s[16] || c1 || D
    tx += b"".join(pseudo)
    return tx, prefix_len


# ---- the device -------------------------------------------------------------------------------

MSG_UPLOAD, MSG_XMR_TX_SIGN, MSG_XMR_TX_PART, MSG_XMR_TX_BP, MSG_XMR_TX_CLSAG = 0x20, 0x44, 0x45, 0x46, 0x47
T_PATH, T_DATA, T_OFFSET, T_LEN, T_HASH, T_INDEX = 0x01, 0x61, 0x60, 0x62, 0x63, 0x64
T_XMR_TXPUB, T_XMR_OUTKEY, T_XMR_KI, T_XMR_PART = 0x6B, 0x6C, 0x6D, 0x6F
T_XMR_COMMIT, T_XMR_ENC, T_XMR_MASK, T_XMR_PSEUDO, T_XMR_VIEWTAG = 0x70, 0x71, 0x72, 0x73, 0x74


def sign_with_device(dev, cw, path, fee, dests, srcs, tamper=None):
    """dev: an ironbond Device; cw: the ironbond module. srcs must be sorted by key
    image, decreasing (with s["key_image"]). Returns (tx bytes, info) or raises."""
    import hashlib
    blob = encode_request(fee, dests, srcs)
    for off in range(0, len(blob), 900):
        r = cw.result(dev.request(MSG_UPLOAD, cw.tlv(T_OFFSET, struct.pack("<Q", off)) + cw.tlv(T_DATA, blob[off:off + 900])))
        if r["status"] != "ok":
            raise RuntimeError(f"upload: {r}")
    r = cw.result(dev.request(MSG_XMR_TX_SIGN, cw.tlv(T_PATH, path) + cw.tlv(T_LEN, struct.pack("<Q", len(blob))) +
                              cw.tlv(T_HASH, hashlib.sha256(blob).digest())))
    if r["status"] != "ok":
        raise RuntimeError(f"device: {r.get('status')}: {r.get('message')}")
    part = lambda kind, i=None: dev.request(MSG_XMR_TX_PART, cw.tlv(T_XMR_PART, bytes([kind])) +
                                            (cw.tlv(T_INDEX, bytes([i])) if i is not None else b""))
    p0 = part(0)
    R, extra = p0[T_XMR_TXPUB], p0[T_DATA]
    outs = []
    for j in range(len(dests)):
        p = part(1, j)
        outs.append({"key": p[T_XMR_OUTKEY], "view_tag": p[T_XMR_VIEWTAG], "commit": p[T_XMR_COMMIT],
                     "enc": p[T_XMR_ENC], "mask": scint(p[T_XMR_MASK])})
    ki, pseudo = [], []
    for i in range(len(srcs)):
        p = part(2, i)
        ki.append(p[T_XMR_KI])
        pseudo.append(p[T_XMR_PSEUDO])
    bp = bp_plus_prove([d[1] for d in dests], [o["mask"] for o in outs])
    for o, v in zip(outs, bp["V"]):  # the proof's V is C/8: same commitments the device made?
        if mul(8, v) != o["commit"]:
            raise RuntimeError("range proof doesn't match the device's commitments")
    r = cw.result(dev.request(MSG_XMR_TX_BP, cw.tlv(T_HASH, bp_hash(bp))))
    if r["status"] != "ok":
        raise RuntimeError(f"device (range proof hash): {r}")
    clsags = []
    for i in range(len(srcs)):
        resp = dev.request(MSG_XMR_TX_CLSAG, cw.tlv(T_INDEX, bytes([i])))
        if cw.result(resp)["status"] != "ok":
            raise RuntimeError(f"device (CLSAG {i}): {cw.result(resp)}")
        clsags.append(resp[T_DATA])
    if tamper:
        tamper(outs)
    tx, prefix_len = serialize(srcs, ki, outs, extra, fee, bp, clsags, pseudo)
    return tx, {"R": R, "extra": extra, "key_images": ki, "txid": txid(tx, prefix_len, len(outs), fee)}


def txid(tx, prefix_len, n_out, fee):
    """v2 transaction hash: H(H(prefix) || H(RingCT base) || H(prunable))."""
    base_len = 1 + len(varint(fee)) + 40 * n_out
    pre, base, prun = tx[:prefix_len], tx[prefix_len:prefix_len + base_len], tx[prefix_len + base_len:]
    return keccak(keccak(pre) + keccak(base) + keccak(prun)).hex()


# ---- a view-only wallet's knowledge: which outputs are ours, and how to spend them -------------

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode_monero(s):
    """Monero base58: 11-character blocks -> 8 bytes (the last block shorter)."""
    sizes = {2: 1, 3: 2, 5: 3, 6: 4, 7: 5, 9: 6, 10: 7, 11: 8}
    out = b""
    for i in range(0, len(s), 11):
        block = s[i:i + 11]
        n = 0
        for ch in block:
            n = n * 58 + B58.index(ch)
        out += n.to_bytes(sizes[len(block)], "big")
    return out


def _read_varint(buf, i):
    """Read a Monero LEB128 varint starting at index i; returns (value, next_i) or (None, len(buf))."""
    val, shift = 0, 0
    while i < len(buf) and shift < 64:
        b = buf[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, i
        shift += 7
    return None, len(buf)


def parse_extra_all(extra):
    """tx extra -> (list of all main 0x01 tx pubkeys, additional 0x04 pubkeys).
    Handles merge-mining (0x03), minergate (0xde), and multiple 0x01 tags cleanly so
    malformed or unusual dust outputs never abort wallet sync."""
    mains, extra_keys, i = [], [], 0
    n_extra = len(extra)
    while i < n_extra:
        tag = extra[i]
        i += 1
        if tag == 0x00:  # TX_EXTRA_TAG_PADDING (1-byte zero padding)
            continue
        elif tag == 0x01:  # TX_EXTRA_TAG_PUBKEY (32 bytes)
            if i + 32 > n_extra:
                break
            mains.append(bytes(extra[i:i + 32]))
            i += 32
        elif tag == 0x02 or tag == 0xde:  # TX_EXTRA_NONCE / TX_EXTRA_MYSTERIOUS_MINERGATE (varint length + bytes)
            n, i = _read_varint(extra, i)
            if n is None or i + n > n_extra:
                break
            i += n
        elif tag == 0x03:  # TX_EXTRA_MERGE_MINING_TAG (varint length + payload; Monero cryptonote format)
            n, i = _read_varint(extra, i)
            if n is None or i + n > n_extra:
                break
            i += n
        elif tag == 0x04:  # TX_EXTRA_TAG_ADDITIONAL_PUBKEYS (varint count + 32*n bytes)
            n, i = _read_varint(extra, i)
            if n is None or i + 32 * n > n_extra:
                break
            extra_keys = [bytes(extra[i + 32 * k:i + 32 * k + 32]) for k in range(n)]
            i += 32 * n
        else:
            break
    return mains, extra_keys


def parse_extra(extra):
    """tx extra -> (first main tx pubkey, additional pubkeys)."""
    mains, extra_keys = parse_extra_all(extra)
    return (mains[0] if mains else None), extra_keys


def onetime_pub(view, R, index, spend_pub):  # Hs(8aR || i) G + B
    try:
        d = nb.crypto_scalarmult_ed25519_noclamp(sc(8), nb.crypto_scalarmult_ed25519_noclamp(view, R))
        return add(mulG(hs(d + varint(index))), spend_pub)
    except Exception:
        return None


def owned_outputs(daemon, transfers, view, spend_pub_for, tx_cache=None, skip_spent=False):
    """For each transfer a view-only wallet found (incoming_transfers, verbose), what
    the device needs to spend it: the tx key it was paid with, its index in the tx,
    the subaddress, coinbase or not. spend_pub_for((major, minor)) -> 32 bytes."""
    cache = tx_cache if tx_cache is not None else {}
    out = []
    for t in transfers:
        if skip_spent and t.get("spent", False):
            continue
        tx_hash = t["tx_hash"]
        tx = cache.get(tx_hash)
        if tx is None:
            tx = json.loads(daemon.other("get_transactions", {"txs_hashes": [tx_hash], "decode_as_json": True})["txs"][0]["as_json"])
            cache[tx_hash] = tx
        P = bytes.fromhex(t["pubkey"])
        keys = [o["target"].get("tagged_key", {}).get("key") or o["target"].get("key") for o in tx["vout"]]
        main_Rs, extra_Rs = parse_extra_all(tx["extra"])
        sub = (t["subaddr_index"]["major"], t["subaddr_index"]["minor"])
        spend_pub = spend_pub_for(sub)
        # Iterate ALL vout indices matching P.hex(): Monero consensus permits duplicate
        # output public keys inside one tx, so checking only keys.index() would allow an
        # unsolicited decoy copy at index 0 to break derivation for the owned copy at index > 0.
        found = None
        for idx, k in enumerate(keys):
            if k != P.hex():
                continue
            cands = ([extra_Rs[idx]] if idx < len(extra_Rs) else []) + main_Rs
            R = next((c for c in cands if c is not None and len(c) == 32 and onetime_pub(view, c, idx, spend_pub) == P), None)
            if R is not None:
                found = (idx, R)
                break
        if found is None:
            continue
        index, R = found
        out.append({"tx_hash": tx_hash, "global": t["global_index"], "amount": t["amount"], "tx_pub": R, "out_index": index, "major": sub[0],
                    "minor": sub[1], "coinbase": "gen" in tx["vin"][0], "P": P, "spent": t.get("spent", False),
                    "unlocked": t.get("unlocked", True), "frozen": bool(t.get("frozen", False)),
                    "key_image": bytes.fromhex(t["key_image"]) if t.get("key_image") else None})
    return out


def make_srcs(daemon, outs, ring_cache=None):
    """Rings for the outputs being spent, sorted by key image (decreasing), as consensus requires.
    Caches fetched rings by global output index so retries or additional inputs never re-query
    earlier real outputs (preventing get_outs intersection attacks by a remote daemon)."""
    cache = ring_cache if ring_cache is not None else {}
    srcs = []
    for o in outs:
        gid = o["global"]
        cached = cache.get(gid)
        if cached is None:
            idx, P, C = ring_for(daemon, gid)
            real = idx.index(gid)
            if P[real] != o["P"]:
                raise RuntimeError("daemon's output key doesn't match the wallet's")
            cached = (idx, P, C, real)
            cache[gid] = cached
        idx, P, C, real = cached
        srcs.append({**o, "ring_idx": idx, "ring_P": P, "ring_C": C, "real": real})
    return sorted(srcs, key=lambda s: s["key_image"], reverse=True)


def _quantize_fee(raw_fee, mask):
    if mask <= 1:
        return raw_fee
    return ((raw_fee + mask - 1) // mask) * mask


def plan_transfer(daemon, available, pay, change_sub=(0, 0), fee_per_byte=None, ring_cache=None):
    """Pick inputs (largest first) for payments [(address, piconero)], with change.
    Returns (srcs, dests, fee)."""
    quant_mask = 1
    if fee_per_byte is None:
        est = daemon.rpc("get_fee_estimate")
        fee_per_byte = int(est["fee"])
        raw_mask = est.get("quantization_mask", 1)
        if isinstance(raw_mask, int) and raw_mask > 0:
            quant_mask = raw_mask
    if fee_per_byte <= 0:
        raise RuntimeError(f"invalid fee_per_byte: {fee_per_byte}")
    want = sum(a for _, a in pay)
    pool = sorted(
        (o for o in available if not o["spent"] and o["unlocked"] and not o.get("frozen", False) and o["key_image"]),
        key=lambda o: -o["amount"],
    )
    if sum(o["amount"] for o in pool) <= want:
        raise RuntimeError(f"not enough unlocked funds: have {sum(o['amount'] for o in pool) / 1e12} XMR")
    # Classify distinct destination (spend, view) key pairs using the same deduplication rule as firmware/wallet/monero_tx.c.
    seen_dsts = set()
    n_sub = 0
    n_std = 0
    for a, _ in pay:
        dec = b58decode_monero(a)
        keys = (dec[1:33], dec[33:65])
        if keys in seen_dsts:
            continue
        seen_dsts.add(keys)
        if dec[0] == 42:
            n_sub += 1
        else:
            n_std += 1
    n_out = len(pay) + 1
    n_add = n_out if n_sub > 0 and (n_std > 0 or n_sub > 1) else 0
    with_pid = len(pay) == 1
    cache = ring_cache if ring_cache is not None else {}
    chosen = []
    chosen_sum = 0
    for o in pool:
        chosen.append(o)
        chosen_sum += o["amount"]
        if len(chosen) > 16:
            raise RuntimeError("would need more than 16 inputs; sweep small outputs first")
        if chosen_sum <= want:
            continue  # do not query rings until selected inputs can at least cover principal
        srcs = make_srcs(daemon, chosen, ring_cache=cache)
        fee = 0
        for _ in range(5):
            raw_fee = tx_weight([s["ring_idx"] for s in srcs], n_out, extra_len(n_out, n_add, with_pid), fee) * fee_per_byte
            new_fee = _quantize_fee(raw_fee, quant_mask)
            if new_fee == fee:
                break
            fee = new_fee
        if chosen_sum >= want + fee:
            change = chosen_sum - want - fee
            dests = [(a, amt, None) for a, amt in pay] + [(None, change, change_sub)]
            random.SystemRandom().shuffle(dests)  # randomize output position so change isn't always last
            return srcs, dests, fee
    raise RuntimeError(f"not enough unlocked funds: have {sum(o['amount'] for o in pool) / 1e12} XMR")
