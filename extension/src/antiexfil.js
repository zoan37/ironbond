// Anti-exfil signing, host side (same construction as secp256k1-zkp's ecdsa_s2c):
// the host's fresh randomness goes into every nonce, so a malicious device can't
// leak key bits through its signatures. Every signature is then checked here:
//   r is x(R0 + TaggedHash("s2c/ecdsa/point", R0||host_data)*G)   (nonce has our randomness)
//   s is low (s <= n/2)                                            (no 1-bit choice of s or n-s)
//   (r, s, v) recovers to this account's key over OUR digest       (no data hidden in s or v)
import { MSG, T, concat, tlv } from './proto.js';
import { N, add, mulG, parsePoint, recover, serialize33, serialize64, toBig } from './secp256k1.js';
import { keccak256 } from './keccak.js';

const enc = new TextEncoder();
async function sha256(...parts) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', concat(...parts)));
}
async function taggedHash(tag, ...parts) {
  const t = await sha256(enc.encode(tag));
  return sha256(t, t, ...parts);
}
export const hostCommit = (hostData) => taggedHash('s2c/ecdsa/data', hostData);

export class AntiExfilError extends Error {
  constructor(msg) { super(`Device signature failed the anti-exfil check: ${msg}. Do not use this device.`); this.code = 4100; }
}

// Address from a compressed public key (checks the device's GET_ADDRESS answer).
export function addressOf(pub33) {
  const pt = parsePoint(pub33);
  if (!pt) return null;
  const h = keccak256(serialize64(pt));
  return '0x' + Array.from(h.slice(12), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function verify({ r0, hostData, digest, pubkey, r, s, recid }) {
  if (!(hostData instanceof Uint8Array) || hostData.length !== 32)
    throw new AntiExfilError('bad host randomness');
  if (!(digest instanceof Uint8Array) || digest.length !== 32)
    throw new AntiExfilError('bad request digest');
  const R0 = parsePoint(r0), Q = parsePoint(pubkey);
  if (!R0 || !Q) throw new AntiExfilError('bad nonce point or public key');
  if (typeof r !== 'bigint' || typeof s !== 'bigint' || r <= 0n || r >= N || s <= 0n || s >= N)
    throw new AntiExfilError('signature scalar out of range');
  const t = toBig(await taggedHash('s2c/ecdsa/point', serialize33(R0), hostData));
  const R = add(R0, mulG(t));
  if (!R || R[0] % N !== r) throw new AntiExfilError('nonce does not include our randomness');
  if (s > N / 2n) throw new AntiExfilError('high s');
  const rec = recover(toBig(digest), r, s, recid);
  if (!rec || rec[0] !== Q[0] || rec[1] !== Q[1]) throw new AntiExfilError('signature is not for this key and request');
}

// The device's (r, s, v) in exactly one encoding: r and s 32 bytes each, v one of
// vOffset, vOffset + 1. Anything else (e.g. zero bytes prepended to r) could carry
// hidden data through to the dapp even when the numbers verify.
export function canonicalSignature(out, vOffset) {
  const word = /^0x[0-9a-f]{64}$/;
  if (!out || typeof out !== 'object' || typeof out.r !== 'string' || typeof out.s !== 'string' ||
      !word.test(out.r) || !word.test(out.s))
    throw new AntiExfilError('r or s is not exactly 32 bytes');
  if (out.v !== vOffset && out.v !== vOffset + 1) throw new AntiExfilError('bad recovery id');
  const r = BigInt(out.r), s = BigInt(out.s);
  if (r <= 0n || r >= N || s <= 0n || s >= N) throw new AntiExfilError('r or s out of curve order');
  return { r, s, recid: out.v - vOffset };
}
const word = (x) => '0x' + x.toString(16).padStart(64, '0');

// Run one signing request with anti-exfil. vOffset: 0 for transactions, 27 for typed data.
// Returns {status: 'ok', r, s, v} rebuilt from the verified values only, or the device's
// non-ok answer ({status, message}); throws AntiExfilError on a bad signature.
export async function signWithAntiExfil(client, req, { digest, pubkey, vOffset }) {
  const hostData = crypto.getRandomValues(new Uint8Array(32));
  const first = await client.request(req.type, concat(req.payload, tlv(T.AE_COMMIT, await hostCommit(hostData))));
  if (first.status !== 'ok') return { status: first.status, message: first.message };
  if (!first.r0) throw new AntiExfilError('device skipped the anti-exfil step');
  const out = await client.request(MSG.AE_REVEAL, tlv(T.AE_DATA, hostData));
  if (out.status !== 'ok') return { status: out.status, message: out.message };
  const { r, s, recid } = canonicalSignature(out, vOffset);
  await verify({ r0: first.r0, hostData, digest, pubkey, r, s, recid });
  return { status: 'ok', r: word(r), s: word(s), v: vOffset + recid };
}
