#!/usr/bin/env python3
"""Pure-Python NIST FIPS 204 ML-DSA-65 (standard library only).

Used by tools/sign_firmware.py (offline firmware signing) and tools/pq_sim_test.py
as an independent cross-implementation oracle against C mldsa-native.
"""
import hashlib

Q = 8380417
N = 256
D = 13
TAU = 49
GAMMA1 = 1 << 19          # 524288
GAMMA2 = (Q - 1) // 32    # 261888
K = 6
L = 5
ETA = 4
BETA = TAU * ETA          # 196
OMEGA = 55
LAMBDA_BITS = 192
C_TILDE_BYTES = LAMBDA_BITS // 4  # 48

PK_BYTES = 1952
SK_BYTES = 4032
SIG_BYTES = 3309

# Precompute bit-reversed zetas (FIPS 204 Appendix B, root = 1753 mod Q)
def _bitrev8(x):
    return int(f"{x:08b}"[::-1], 2)

ZETAS = [pow(1753, _bitrev8(i), Q) for i in range(256)]
INV_256 = pow(256, -1, Q)


def _shake128(data, outlen):
    return hashlib.shake_128(data).digest(outlen)


def _shake256(data, outlen):
    return hashlib.shake_256(data).digest(outlen)


def _ntt(a):
    w = list(a)
    k = 0
    length = 128
    while length >= 1:
        start = 0
        while start < 256:
            k += 1
            zeta = ZETAS[k]
            for j in range(start, start + length):
                t = (zeta * w[j + length]) % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length >>= 1
    return w


def _invntt(a):
    w = list(a)
    k = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            k -= 1
            zeta = (-ZETAS[k]) % Q
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = (zeta * (t - w[j + length])) % Q
            start += 2 * length
        length <<= 1
    return [(x * INV_256) % Q for x in w]


def _poly_add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def _poly_mul_ntt(a, b):
    return [(x * y) % Q for x, y in zip(a, b)]


def _center(x):
    x %= Q
    return x - Q if x > Q // 2 else x


def _norm_inf(v):
    return max(abs(_center(x)) for p in v for x in p)


def _power2round(r):
    r %= Q
    r0 = r % (1 << D)
    if r0 > (1 << (D - 1)):
        r0 -= 1 << D
    r1 = (r - r0) >> D
    return r1, r0


def _decompose(r):
    r %= Q
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * GAMMA2), r0


def _highbits(r):
    return _decompose(r)[0]


def _lowbits(r):
    return _decompose(r)[1]


def _make_hint(z, r):
    return 1 if _highbits(r) != _highbits((r + z) % Q) else 0


def _use_hint(h, r):
    m = (Q - 1) // (2 * GAMMA2)
    r1, r0 = _decompose(r)
    if h == 1:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


def _rej_ntt_poly(rho, s, r):
    # FIPS 204 Algorithm 30 (RejNTTPoly)
    stream = _shake128(rho + bytes([s, r]), 1024)
    a = []
    pos = 0
    while len(a) < 256:
        if pos + 3 > len(stream):
            stream = _shake128(rho + bytes([s, r]), len(stream) + 512)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        v = b0 | (b1 << 8) | ((b2 & 0x7F) << 16)
        if v < Q:
            a.append(v)
    return a


def _expand_a(rho):
    return [[_rej_ntt_poly(rho, j, i) for j in range(L)] for i in range(K)]


def _rej_bounded_poly(rho_p, nonce):
    # FIPS 204 Algorithm 31 (RejBoundedPoly, eta = 4)
    stream = _shake256(rho_p + nonce.to_bytes(2, "little"), 512)
    a = []
    pos = 0
    while len(a) < 256:
        if pos >= len(stream):
            stream = _shake256(rho_p + nonce.to_bytes(2, "little"), len(stream) + 256)
        z = stream[pos]
        pos += 1
        z0, z1 = z & 0x0F, z >> 4
        if z0 < 9:
            a.append((ETA - z0) % Q)
        if z1 < 9 and len(a) < 256:
            a.append((ETA - z1) % Q)
    return a


def _expand_s(rho_p):
    s1 = [_rej_bounded_poly(rho_p, i) for i in range(L)]
    s2 = [_rej_bounded_poly(rho_p, L + i) for i in range(K)]
    return s1, s2


def _bit_pack(coeffs, b_lo, bits):
    # Pack 256 values v = b_lo - coeff into `bits`-bit unsigned integers, LSB first.
    val = 0
    shift = 0
    for c in coeffs:
        v = b_lo - _center(c)
        val |= v << shift
        shift += bits
    return val.to_bytes((256 * bits) // 8, "little")


def _simple_bit_pack(coeffs, bits):
    val = 0
    shift = 0
    for c in coeffs:
        val |= c << shift
        shift += bits
    return val.to_bytes((256 * bits) // 8, "little")


def _simple_bit_unpack(data, bits):
    val = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(val >> (i * bits)) & mask for i in range(256)]


def _bit_unpack(data, b_lo, bits):
    return [(b_lo - x) % Q for x in _simple_bit_unpack(data, bits)]


def _expand_mask(rho_pp, mu):
    # FIPS 204 Algorithm 34 (ExpandMask, gamma1 = 2^19 -> 20 bits/coeff = 640 bytes/poly)
    y = []
    for r in range(L):
        v = _shake256(rho_pp + (mu + r).to_bytes(2, "little"), 640)
        y.append(_bit_unpack(v, GAMMA1, 20))
    return y


def _sample_in_ball(c_tilde):
    # FIPS 204 Algorithm 29 (SampleInBall)
    stream = _shake256(c_tilde, 512)
    signs = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * 256
    for i in range(256 - TAU, 256):
        while True:
            if pos >= len(stream):
                stream = _shake256(c_tilde, len(stream) + 256)
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = (Q - 1) if (signs & 1) else 1
        signs >>= 1
    return c


def _pk_encode(rho, t1):
    return rho + b"".join(_simple_bit_pack(p, 10) for p in t1)


def _pk_decode(pk):
    if len(pk) != PK_BYTES:
        raise ValueError(f"ML-DSA-65 pubkey must be {PK_BYTES} bytes, got {len(pk)}")
    rho = pk[:32]
    t1 = [_simple_bit_unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(K)]
    return rho, t1


def _sk_encode(rho, K_key, tr, s1, s2, t0):
    return (rho + K_key + tr +
            b"".join(_bit_pack(p, ETA, 4) for p in s1) +
            b"".join(_bit_pack(p, ETA, 4) for p in s2) +
            b"".join(_bit_pack(p, 1 << (D - 1), 13) for p in t0))


def _sk_decode(sk):
    if len(sk) != SK_BYTES:
        raise ValueError(f"ML-DSA-65 seckey must be {SK_BYTES} bytes, got {len(sk)}")
    rho, K_key, tr = sk[:32], sk[32:64], sk[64:128]
    off = 128
    s1 = [_bit_unpack(sk[off + 128 * i:off + 128 * (i + 1)], ETA, 4) for i in range(L)]
    off += 128 * L
    s2 = [_bit_unpack(sk[off + 128 * i:off + 128 * (i + 1)], ETA, 4) for i in range(K)]
    off += 128 * K
    t0 = [_bit_unpack(sk[off + 416 * i:off + 416 * (i + 1)], 1 << (D - 1), 13) for i in range(K)]
    return rho, K_key, tr, s1, s2, t0


def _hint_bit_pack(h):
    y = bytearray(OMEGA + K)
    idx = 0
    for i in range(K):
        for j in range(256):
            if h[i][j]:
                y[idx] = j
                idx += 1
        y[OMEGA + i] = idx
    return bytes(y)


def _hint_bit_unpack(y):
    if len(y) != OMEGA + K:
        return None
    h = [[0] * 256 for _ in range(K)]
    idx = 0
    for i in range(K):
        limit = y[OMEGA + i]
        if limit < idx or limit > OMEGA:
            return None
        first = idx
        while idx < limit:
            if idx > first and y[idx] <= y[idx - 1]:
                return None
            h[i][y[idx]] = 1
            idx += 1
    for j in range(idx, OMEGA):
        if y[j] != 0:
            return None
    return h


def _sig_encode(c_tilde, z, h):
    return c_tilde + b"".join(_bit_pack(p, GAMMA1, 20) for p in z) + _hint_bit_pack(h)


def _sig_decode(sig):
    if len(sig) != SIG_BYTES:
        return None
    c_tilde = sig[:C_TILDE_BYTES]
    off = C_TILDE_BYTES
    z = [_bit_unpack(sig[off + 640 * i:off + 640 * (i + 1)], GAMMA1, 20) for i in range(L)]
    off += 640 * L
    h = _hint_bit_unpack(sig[off:])
    if h is None:
        return None
    return c_tilde, z, h


def _w1_encode(w1):
    # ML-DSA-65: gamma2 = (q-1)/32 -> w1 in [0..15] -> 4 bits/coeff = 128 bytes/poly
    return b"".join(_simple_bit_pack(p, 4) for p in w1)


def _mat_vec_ntt(A_hat, v_hat):
    out = []
    for i in range(K):
        acc = [0] * 256
        for j in range(L):
            acc = _poly_add(acc, _poly_mul_ntt(A_hat[i][j], v_hat[j]))
        out.append(acc)
    return out


def keygen_internal(seed):
    """FIPS 204 Algorithm 6 (ML-DSA.KeyGen_internal) for ML-DSA-65."""
    assert len(seed) == 32
    expanded = _shake256(seed + bytes([K, L]), 128)
    rho, rho_p, K_key = expanded[:32], expanded[32:96], expanded[96:128]
    A_hat = _expand_a(rho)
    s1, s2 = _expand_s(rho_p)
    s1_hat = [_ntt(p) for p in s1]
    As1 = [_invntt(p) for p in _mat_vec_ntt(A_hat, s1_hat)]
    t = [_poly_add(As1[i], s2[i]) for i in range(K)]
    t1 = [[_power2round(c)[0] for c in p] for p in t]
    t0 = [[_power2round(c)[1] % Q for c in p] for p in t]
    pk = _pk_encode(rho, t1)
    tr = _shake256(pk, 64)
    sk = _sk_encode(rho, K_key, tr, s1, s2, t0)
    return pk, sk


def sign_internal(sk, msg, rnd=None):
    """FIPS 204 Algorithm 7 (ML-DSA.Sign_internal) for ML-DSA-65."""
    if rnd is None:
        rnd = bytes(32)
    assert len(rnd) == 32
    rho, K_key, tr, s1, s2, t0 = _sk_decode(sk)
    s1_hat = [_ntt(p) for p in s1]
    s2_hat = [_ntt(p) for p in s2]
    t0_hat = [_ntt(p) for p in t0]
    A_hat = _expand_a(rho)
    mu = _shake256(tr + msg, 64)
    rho_pp = _shake256(K_key + rnd + mu, 64)

    kappa = 0
    while True:
        y = _expand_mask(rho_pp, kappa)
        kappa += L
        y_hat = [_ntt(p) for p in y]
        w = [_invntt(p) for p in _mat_vec_ntt(A_hat, y_hat)]
        w1 = [[_highbits(c) for c in p] for p in w]
        c_tilde = _shake256(mu + _w1_encode(w1), C_TILDE_BYTES)
        c = _sample_in_ball(c_tilde)
        c_hat = _ntt(c)
        cs1 = [_invntt(_poly_mul_ntt(c_hat, p)) for p in s1_hat]
        cs2 = [_invntt(_poly_mul_ntt(c_hat, p)) for p in s2_hat]
        z = [_poly_add(y[i], cs1[i]) for i in range(L)]
        r0 = [[_lowbits(c) for c in _poly_sub(w[i], cs2[i])] for i in range(K)]
        if _norm_inf(z) >= GAMMA1 - BETA or _norm_inf(r0) >= GAMMA2 - BETA:
            continue
        ct0 = [_invntt(_poly_mul_ntt(c_hat, p)) for p in t0_hat]
        if _norm_inf(ct0) >= GAMMA2:
            continue
        w_cs2_ct0 = [_poly_add(_poly_sub(w[i], cs2[i]), ct0[i]) for i in range(K)]
        neg_ct0 = [[(-x) % Q for x in p] for p in ct0]
        h = [[_make_hint(neg_ct0[i][j], w_cs2_ct0[i][j]) for j in range(256)] for i in range(K)]
        if sum(sum(row) for row in h) > OMEGA:
            continue
        return _sig_encode(c_tilde, z, h)


def verify_internal(pk, msg, sig):
    """FIPS 204 Algorithm 8 (ML-DSA.Verify_internal) for ML-DSA-65."""
    if len(pk) != PK_BYTES:
        return False
    dec = _sig_decode(sig)
    if dec is None:
        return False
    c_tilde, z, h = dec
    if _norm_inf(z) >= GAMMA1 - BETA:
        return False
    rho, t1 = _pk_decode(pk)
    A_hat = _expand_a(rho)
    tr = _shake256(pk, 64)
    mu = _shake256(tr + msg, 64)
    c = _sample_in_ball(c_tilde)
    c_hat = _ntt(c)
    z_hat = [_ntt(p) for p in z]
    Az = _mat_vec_ntt(A_hat, z_hat)
    t1_shifted_hat = [_ntt([(x << D) % Q for x in p]) for p in t1]
    w_approx = [_invntt(_poly_sub(Az[i], _poly_mul_ntt(c_hat, t1_shifted_hat[i]))) for i in range(K)]
    w1_p = [[_use_hint(h[i][j], w_approx[i][j]) for j in range(256)] for i in range(K)]
    c_tilde_p = _shake256(mu + _w1_encode(w1_p), C_TILDE_BYTES)
    return c_tilde_p == c_tilde


def sign(sk, msg, ctx=b"", rnd=None):
    """FIPS 204 Algorithm 2 (pure ML-DSA-65.Sign)."""
    if len(ctx) > 255:
        raise ValueError("context > 255 bytes")
    m_prime = bytes([0x00, len(ctx)]) + ctx + msg
    return sign_internal(sk, m_prime, rnd=rnd)


def verify(pk, msg, sig, ctx=b""):
    """FIPS 204 Algorithm 3 (pure ML-DSA-65.Verify)."""
    if len(ctx) > 255:
        return False
    m_prime = bytes([0x00, len(ctx)]) + ctx + msg
    return verify_internal(pk, m_prime, sig)
