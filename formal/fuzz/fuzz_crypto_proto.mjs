#!/usr/bin/env node
// Adversarial Chrome Extension Crypto & USB Transport Fuzzer.
// Hammers shipping extension/src/{proto,chacha20poly1305,secp256k1,antiexfil}.js
// with targeted attacks (duplicate TLVs, TLV > 64KB truncation, ChaCha20 subarray
// DataView over-reads, negative pointFromX, malformed anti-exfil rogue-device replies,
// fragmented/corrupted CRC32 streams) + 15,000 randomized fuzz iterations.
import assert from 'node:assert/strict';
import {
  MSG, T, crc32, tlv, u8, u64le, concat, encodeFrame, parseTlv,
  FrameReader, decodeResponse, Client,
} from '../../extension/src/proto.js';
import { seal, open, chacha20 } from '../../extension/src/chacha20poly1305.js';
import { P, N, add, mulG, pointFromX, parsePoint, recover, serialize33, toBytes } from '../../extension/src/secp256k1.js';
import { AntiExfilError, addressOf, canonicalSignature, verify, signWithAntiExfil } from '../../extension/src/antiexfil.js';

let seed = 0x51a7f00d;
function rnd() {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
const rndInt = (n) => Math.floor(rnd() * n);
const rndBytes = (n) => {
  const b = new Uint8Array(n);
  for (let i = 0; i < n; i++) b[i] = rndInt(256);
  return b;
};

let targeted = 0;
function mustThrow(name, fn, expectedErr = Error) {
  targeted++;
  let threw = false;
  try {
    fn();
  } catch (e) {
    threw = true;
    if (!(e instanceof expectedErr))
      throw new Error(`${name}: wrong error type ${e?.constructor?.name} (expected ${expectedErr.name}): ${e?.message}`);
  }
  if (!threw) throw new Error(`${name}: expected throw but succeeded`);
}

async function mustReject(name, fn, expectedErr = Error) {
  targeted++;
  let threw = false;
  try {
    await fn();
  } catch (e) {
    threw = true;
    if (!(e instanceof expectedErr))
      throw new Error(`${name}: wrong rejection type ${e?.constructor?.name} (expected ${expectedErr.name}): ${e?.message}`);
  }
  if (!threw) throw new Error(`${name}: expected rejection but resolved`);
}

// ============================================================================
// 1. Targeted proto.js attacks
// ============================================================================
// Duplicate TLV tag MUST be rejected (matching firmware proto.c)
mustThrow('proto duplicate STATUS TLV', () =>
  parseTlv(concat(tlv(T.STATUS, u8(0)), tlv(T.STATUS, u8(2))))
);
mustThrow('proto duplicate ADDRESS TLV', () =>
  decodeResponse(concat(tlv(T.STATUS, u8(0)), tlv(T.ADDRESS, '0x1111'), tlv(T.ADDRESS, '0x2222')))
);
// Truncated TLV header / value
mustThrow('proto truncated TLV header 1B', () => parseTlv(Uint8Array.of(0x25)));
mustThrow('proto truncated TLV header 2B', () => parseTlv(Uint8Array.of(0x25, 0x01)));
mustThrow('proto truncated TLV value', () => parseTlv(Uint8Array.of(0x25, 0x05, 0x00, 0x01, 0x02)));
// tlv() length > 0xffff MUST NOT silently truncate!
mustThrow('proto tlv > 65535B', () => tlv(T.TEXT, new Uint8Array(65536)));
// Malformed decodeResponse field lengths (32B Taproot x-only & 33B compressed are valid)
mustThrow('proto PUBKEY wrong len 31', () =>
  decodeResponse(concat(tlv(T.STATUS, u8(0)), tlv(T.PUBKEY, new Uint8Array(31))))
);
mustThrow('proto PUBKEY wrong len 34', () =>
  decodeResponse(concat(tlv(T.STATUS, u8(0)), tlv(T.PUBKEY, new Uint8Array(34))))
);
{
  targeted++;
  const r32 = decodeResponse(concat(tlv(T.STATUS, u8(0)), tlv(T.PUBKEY, new Uint8Array(32))));
  if (!r32.pubkey || r32.pubkey.length !== 32) throw new Error('proto PUBKEY 32B Taproot must succeed');
}
mustThrow('proto AE_R0 wrong len 34', () =>
  decodeResponse(concat(tlv(T.STATUS, u8(0)), tlv(T.AE_R0, new Uint8Array(34))))
);
mustThrow('proto partial sig (R without S/V)', () =>
  decodeResponse(concat(tlv(T.STATUS, u8(0)), tlv(T.R, new Uint8Array(32))))
);
mustThrow('proto bad STATUS length 2', () =>
  decodeResponse(tlv(T.STATUS, Uint8Array.of(0, 0)))
);
// u64le bounds
for (const bad of [-1, -1n, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, 1n << 64n]) {
  mustThrow(`u64le bad ${String(bad)}`, () => u64le(bad), RangeError);
}
// encodeFrame > MAX_PAYLOAD
mustThrow('encodeFrame > 1024B', () => encodeFrame(MSG.INFO, 1, new Uint8Array(1025)));

// FrameReader fragmentation + noise + CRC corruption + resync
{
  targeted++;
  const f1 = encodeFrame(MSG.INFO | 0x80, 7, tlv(T.STATUS, u8(0)));
  const fBad = new Uint8Array(f1);
  fBad[fBad.length - 1] ^= 1;
  const f2 = encodeFrame(MSG.GET_ADDRESS | 0x80, 8, concat(tlv(T.STATUS, u8(0)), tlv(T.ADDRESS, '0xabc')));
  const stream = concat(Uint8Array.of(0x43, 0x53, 0x99, 0x00, 0xff), fBad, Uint8Array.of(0x43), f1, f2);
  const rd = new FrameReader();
  const got = [];
  for (let i = 0; i < stream.length; i++) got.push(...rd.push(stream.subarray(i, i + 1)));
  assert.equal(got.length, 2);
  assert.equal(got[0].seq, 7);
  assert.equal(got[1].seq, 8);
}

// ============================================================================
// 2. Targeted chacha20poly1305.js attacks (subarray DataView over-read!)
// ============================================================================
{
  const bigBuf = new Uint8Array(64).fill(0xaa);
  const shortKey = bigBuf.subarray(0, 16);   // underlying ArrayBuffer has 64 bytes!
  const shortNonce = bigBuf.subarray(0, 8);  // underlying ArrayBuffer has 64 bytes!
  const goodKey = bigBuf.subarray(8, 40);    // 32B subarray with non-zero byteOffset
  const goodNonce = bigBuf.subarray(40, 52); // 12B subarray with non-zero byteOffset
  const pt = new Uint8Array([1, 2, 3, 4]);
  const ct = seal(goodKey, goodNonce, pt);

  mustThrow('chacha seal short key subarray over-read', () => seal(shortKey, goodNonce, pt));
  mustThrow('chacha seal short nonce subarray over-read', () => seal(goodKey, shortNonce, pt));
  mustThrow('chacha open short key subarray over-read', () => open(shortKey, goodNonce, ct));
  mustThrow('chacha open short nonce subarray over-read', () => open(goodKey, shortNonce, ct));
  mustThrow('chacha20 short key subarray over-read', () => chacha20(shortKey, 1, goodNonce, pt));
  mustThrow('chacha seal non-Uint8Array key', () => seal('a'.repeat(32), goodNonce, pt));
  mustThrow('chacha open non-Uint8Array sealed', () => open(goodKey, goodNonce, null));

  // Verify non-zero byteOffset subarray roundtrip + tamper refusal
  targeted++;
  assert.deepEqual(open(goodKey, goodNonce, ct), pt);
  const tampered = new Uint8Array(ct);
  tampered[0] ^= 1;
  assert.equal(open(goodKey, goodNonce, tampered), null);
  const badTag = new Uint8Array(ct);
  badTag[badTag.length - 1] ^= 1;
  assert.equal(open(goodKey, goodNonce, badTag), null);
  assert.equal(open(goodKey, goodNonce, ct, Uint8Array.of(1)), null);
}

// ============================================================================
// 3. Targeted secp256k1.js attacks
// ============================================================================
{
  targeted++;
  assert.equal(pointFromX(-1n, false), null, 'pointFromX must reject negative x');
  assert.equal(pointFromX(-5n, true), null, 'pointFromX must reject negative x');
  assert.equal(pointFromX(P, false), null, 'pointFromX must reject x >= P');
  assert.equal(parsePoint(null), null, 'parsePoint must reject null');
  assert.equal(parsePoint(undefined), null, 'parsePoint must reject undefined');
  assert.equal(parsePoint('02' + '11'.repeat(32)), null, 'parsePoint must reject string');
  assert.equal(parsePoint(new Uint8Array(32)), null);
  assert.equal(parsePoint(new Uint8Array(34)), null);
  assert.equal(parsePoint(Uint8Array.of(4, ...new Uint8Array(32))), null);
  assert.equal(recover(1n, 0n, 1n, 0), null);
  assert.equal(recover(1n, N, 1n, 0), null);
  assert.equal(recover(1n, 1n, 0n, 0), null);
  assert.equal(recover(1n, 1n, N, 0), null);
  assert.equal(recover(1n, 1n, 1n, 2), null);
  assert.equal(recover(1n, 1n, 1n, -1), null);
  assert.equal(addressOf(null), null);
}

// ============================================================================
// 4. Targeted antiexfil.js attacks (hostile/rogue device)
// ============================================================================
const priv = 0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeffn;
const pub33 = serialize33(mulG(priv));
const r0pt = serialize33(mulG(7n));
const digest32 = rndBytes(32);
const hostData32 = rndBytes(32);

mustThrow('canonicalSignature null', () => canonicalSignature(null, 0), AntiExfilError);
mustThrow('canonicalSignature uppercase hex', () =>
  canonicalSignature({ r: '0x' + 'A'.repeat(64), s: '0x' + '1'.repeat(64), v: 0 }, 0), AntiExfilError
);
mustThrow('canonicalSignature r=0', () =>
  canonicalSignature({ r: '0x' + '0'.repeat(64), s: '0x' + '1'.repeat(64), v: 0 }, 0), AntiExfilError
);
mustThrow('canonicalSignature s=0', () =>
  canonicalSignature({ r: '0x' + '1'.repeat(64), s: '0x' + '0'.repeat(64), v: 0 }, 0), AntiExfilError
);
mustThrow('canonicalSignature r>=N', () =>
  canonicalSignature({ r: '0x' + 'f'.repeat(64), s: '0x' + '1'.repeat(64), v: 0 }, 0), AntiExfilError
);
mustThrow('canonicalSignature bad v', () =>
  canonicalSignature({ r: '0x' + '1'.repeat(64), s: '0x' + '1'.repeat(64), v: 2 }, 0), AntiExfilError
);

await mustReject('verify null r0', () =>
  verify({ r0: null, hostData: hostData32, digest: digest32, pubkey: pub33, r: 1n, s: 1n, recid: 0 }),
  AntiExfilError
);
await mustReject('verify wrong hostData len', () =>
  verify({ r0: r0pt, hostData: new Uint8Array(16), digest: digest32, pubkey: pub33, r: 1n, s: 1n, recid: 0 }),
  AntiExfilError
);
await mustReject('verify wrong digest len', () =>
  verify({ r0: r0pt, hostData: hostData32, digest: new Uint8Array(31), pubkey: pub33, r: 1n, s: 1n, recid: 0 }),
  AntiExfilError
);
await mustReject('verify high-s', () =>
  verify({ r0: r0pt, hostData: hostData32, digest: digest32, pubkey: pub33, r: 1n, s: N - 1n, recid: 0 }),
  AntiExfilError
);

// Rogue device scenarios via signWithAntiExfil
await mustReject('rogue device skips r0', () =>
  signWithAntiExfil({ request: async () => ({ status: 'ok' }) }, { type: MSG.SIGN_EVM_TX, payload: new Uint8Array(0) },
    { digest: digest32, pubkey: pub33, vOffset: 0 }),
  AntiExfilError
);
await mustReject('rogue device returns bad r0 + fixed sig', () => {
  let step = 0;
  const mock = {
    async request() {
      if (step++ === 0) return { status: 'ok', r0: r0pt };
      return { status: 'ok', r: '0x' + '1'.repeat(64), s: '0x' + '2'.repeat(64), v: 0 };
    },
  };
  return signWithAntiExfil(mock, { type: MSG.SIGN_EVM_TX, payload: new Uint8Array(0) },
    { digest: digest32, pubkey: pub33, vOffset: 0 });
}, AntiExfilError);

// ============================================================================
// 5. 15,000 randomized fuzz iterations across all 4 modules
// ============================================================================
const N_ITERS = 15000;
let validFrames = 0, aeadOk = 0;
const reader = new FrameReader();
for (let i = 0; i < N_ITERS; i++) {
  const op = i % 5;
  if (op === 0) {
    // Random bytes into FrameReader (must never throw)
    const frames = reader.push(rndBytes(rndInt(48)));
    validFrames += frames.length;
  } else if (op === 1) {
    // Random bytes into parseTlv / decodeResponse (must return Map/obj or throw Error cleanly)
    const raw = rndBytes(rndInt(80));
    try { decodeResponse(raw); } catch (e) { assert(e instanceof Error); }
  } else if (op === 2) {
    // Random ChaCha20-Poly1305 roundtrip + 1-bit tamper rejection (using non-zero byteOffset subarrays)
    const buf = rndBytes(128);
    const offK = rndInt(32), offN = 32 + rndInt(16);
    const key = buf.subarray(offK, offK + 32);
    const nonce = buf.subarray(offN, offN + 12);
    const pt = rndBytes(rndInt(96));
    const aad = rndBytes(rndInt(32));
    const ct = seal(key, nonce, pt, aad);
    const dec = open(key, nonce, ct, aad);
    assert.deepEqual(dec, pt);
    aeadOk++;
    const bad = new Uint8Array(ct);
    bad[rndInt(bad.length)] ^= 1 << rndInt(8);
    assert.equal(open(key, nonce, bad, aad), null);
  } else if (op === 3) {
    // Random points into parsePoint / addressOf / recover (must never throw)
    const b = rndBytes(rndInt(40));
    const pt = parsePoint(b);
    if (pt) {
      assert(pt[0] >= 0n && pt[0] < P && pt[1] >= 0n && pt[1] < P);
      assert.equal(serialize33(pt).length, 33);
    }
    addressOf(b);
  } else {
    // Random canonicalSignature inputs (must return valid {r,s,recid} or throw AntiExfilError)
    const out = {
      r: rnd() < 0.5 ? '0x' + Array.from(rndBytes(32), (x) => x.toString(16).padStart(2, '0')).join('') : null,
      s: rnd() < 0.5 ? '0x' + Array.from(rndBytes(32), (x) => x.toString(16).padStart(2, '0')).join('') : 123,
      v: rndInt(4),
    };
    try {
      const sig = canonicalSignature(out, 0);
      assert(sig.r > 0n && sig.r < N && sig.s > 0n && sig.s < N && (sig.recid === 0 || sig.recid === 1));
    } catch (e) {
      assert(e instanceof AntiExfilError);
    }
  }
}

console.log(
  `PASS: ${targeted} targeted crypto/proto attacks + ${N_ITERS} randomized fuzz iterations ` +
  `(${aeadOk} AEAD roundtrips+tamper checks, ${validFrames} random frames, 0 unhandled crashes).`
);
