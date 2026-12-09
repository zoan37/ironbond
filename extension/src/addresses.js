// Independent multi-chain receive-address encoding and verification helpers.
// Public keys / public addresses only: lets the extension verify every chain's
// receive address returned over USB against its pubkey or checksum before display.
import { keccak256 } from './keccak.js';
import { parsePoint, pointFromX, serialize64, toBig } from './secp256k1.js';

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map([...BASE58_ALPHABET].map((c, i) => [c, i]));
const XMR_BLOCK_CHARS = [0, 2, 3, 5, 6, 7, 9, 10, 11];

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

// Pure-JS RIPEMD-160 (Bitcoin / Dogecoin HASH160 = RIPEMD160(SHA256(pubkey33))).
export function ripemd160(msg) {
  const rl = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13];
  const rr = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11];
  const sl = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6];
  const sr = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11];
  const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
  const f = (j, x, y, z) => j < 16 ? (x ^ y ^ z) : j < 32 ? ((x & y) | (~x & z)) : j < 48 ? ((x | ~y) ^ z) : j < 64 ? ((x & z) | (y & ~z)) : (x ^ (y | ~z));
  const kl = (j) => j < 16 ? 0 : j < 32 ? 0x5a827999 : j < 48 ? 0x6ed9eba1 : j < 64 ? 0x8f1bbcdc : 0xa953fd4e;
  const kr = (j) => j < 16 ? 0x50a28be6 : j < 32 ? 0x5c4dd124 : j < 48 ? 0x6d703ef3 : j < 64 ? 0x7a6d76e9 : 0;
  const padLen = ((msg.length + 9 + 63) & ~63);
  const buf = new Uint8Array(padLen);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, (msg.length << 3) >>> 0, true);
  dv.setUint32(padLen - 4, Math.floor(msg.length / 0x20000000), true);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const x = new Uint32Array(16);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) x[i] = dv.getUint32(off + i * 4, true);
    let al = h0, bl = h1, cl = h2, dl = h3, el = h4;
    let ar = h0, br = h1, cr = h2, dr = h3, er = h4;
    for (let j = 0; j < 80; j++) {
      let t = (rotl((al + f(j, bl, cl, dl) + x[rl[j]] + kl(j)) >>> 0, sl[j]) + el) >>> 0;
      al = el; el = dl; dl = rotl(cl, 10); cl = bl; bl = t;
      t = (rotl((ar + f(79 - j, br, cr, dr) + x[rr[j]] + kr(j)) >>> 0, sr[j]) + er) >>> 0;
      ar = er; er = dr; dr = rotl(cr, 10); cr = br; br = t;
    }
    const t = (h1 + cl + dr) >>> 0;
    h1 = (h2 + dl + er) >>> 0; h2 = (h3 + el + ar) >>> 0; h3 = (h4 + al + br) >>> 0; h4 = (h0 + bl + cr) >>> 0; h0 = t;
  }
  const out = new Uint8Array(20), odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4].forEach((h, i) => odv.setUint32(i * 4, h, true));
  return out;
}

export function bech32EncodeSegwit(hrp, witver, prog) {
  if (!hrp || witver < 0 || witver > 16 || !(prog instanceof Uint8Array)) return null;
  const polymod = (vals) => {
    const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let chk = 1;
    for (const v of vals) {
      const b = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk ^= GEN[i];
    }
    return chk >>> 0;
  };
  const data = [witver];
  let acc = 0, bits = 0;
  for (const b of prog) {
    acc = (acc << 8) | b; bits += 8;
    while (bits >= 5) { bits -= 5; data.push((acc >>> bits) & 31); }
  }
  if (bits > 0) data.push((acc << (5 - bits)) & 31);
  const exp = [...[...hrp].map((c) => c.charCodeAt(0) >>> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31)];
  const spec = witver === 0 ? BECH32_CONST : BECH32M_CONST;
  const pm = polymod([...exp, ...data, 0, 0, 0, 0, 0, 0]) ^ spec;
  const chk = [0, 1, 2, 3, 4, 5].map((i) => (pm >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...data, ...chk].map((d) => BECH32_CHARSET[d]).join('')}`;
}

export function base58Encode(bytes) {
  if (!(bytes instanceof Uint8Array)) return null;
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits = [];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }
  return '1'.repeat(zeros) + digits.reverse().map((d) => BASE58_ALPHABET[d]).join('');
}

export function base58Decode(str) {
  if (typeof str !== 'string' || !str.length) return null;
  let zeros = 0;
  while (zeros < str.length && str[zeros] === '1') zeros++;
  const bytes = [];
  for (let i = zeros; i < str.length; i++) {
    const val = BASE58_MAP.get(str[i]);
    if (val === undefined) return null;
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>>= 8;
    }
  }
  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[zeros + i] = bytes[bytes.length - 1 - i];
  return out;
}

export async function base58CheckEncode(payload) {
  const h1 = await sha256(payload);
  const h2 = await sha256(h1);
  const full = new Uint8Array(payload.length + 4);
  full.set(payload, 0);
  full.set(h2.slice(0, 4), payload.length);
  return base58Encode(full);
}

// EIP-55 checksummed Ethereum address from a 33-byte compressed secp256k1 pubkey.
export function ethChecksumAddressOf(pubkey33) {
  const pt = parsePoint(pubkey33);
  if (!pt) return null;
  const raw = keccak256(serialize64(pt)).slice(12);
  const lower = Array.from(raw, (b) => b.toString(16).padStart(2, '0')).join('');
  const hash = Array.from(keccak256(new TextEncoder().encode(lower)), (b) => b.toString(16).padStart(2, '0')).join('');
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    const c = lower[i];
    out += c >= 'a' && parseInt(hash[i], 16) >= 8 ? c.toUpperCase() : c;
  }
  return out;
}

// Bitcoin Native SegWit (BIP84, bc1q...) from a 33-byte compressed secp256k1 pubkey.
export async function btcSegwitOf(pubkey33) {
  if (!(pubkey33 instanceof Uint8Array) || pubkey33.length !== 33) return null;
  if (!parsePoint(pubkey33)) return null;
  return bech32EncodeSegwit('bc', 0, ripemd160(await sha256(pubkey33)));
}

// Bitcoin Taproot (BIP86, bc1p...) from a 32-byte x-only tweaked output pubkey.
export function btcTaprootOf(xonly32) {
  if (!(xonly32 instanceof Uint8Array) || xonly32.length !== 32) return null;
  if (!pointFromX(toBig(xonly32), false)) return null;
  return bech32EncodeSegwit('bc', 1, xonly32);
}

// Dogecoin mainnet legacy P2PKH (0x1e -> D...) from a 33-byte compressed secp256k1 pubkey.
export async function dogeAddressOf(pubkey33) {
  if (!(pubkey33 instanceof Uint8Array) || pubkey33.length !== 33) return null;
  if (!parsePoint(pubkey33)) return null;
  const payload = new Uint8Array(21);
  payload[0] = 0x1e;
  payload.set(ripemd160(await sha256(pubkey33)), 1);
  return base58CheckEncode(payload);
}

// Solana Base58 Ed25519 public key (canonical 32-byte encoding).
export function isValidSolAddress(addr) {
  if (typeof addr !== 'string' || addr.length < 32 || addr.length > 44) return false;
  const dec = base58Decode(addr);
  return !!dec && dec.length === 32 && base58Encode(dec) === addr;
}

// Monero mainnet primary address (95-char block Base58, network byte 0x12, 4-byte Keccak-256 checksum).
export function isValidXmrAddress(addr) {
  if (typeof addr !== 'string' || addr.length !== 95) return false;
  const out = new Uint8Array(69);
  let pos = 0;
  for (let b = 0; b < 9; b++) {
    const chars = b < 8 ? 11 : 7;
    const blen = b < 8 ? 8 : 5;
    let v = 0n;
    for (let i = 0; i < chars; i++) {
      const d = BASE58_MAP.get(addr[pos + i]);
      if (d === undefined) return false;
      v = v * 58n + BigInt(d);
    }
    if (v >= (1n << BigInt(blen * 8))) return false;
    for (let i = blen - 1; i >= 0; i--) {
      out[b * 8 + i] = Number(v & 0xffn);
      v >>= 8n;
    }
    pos += chars;
  }
  if (out[0] !== 0x12) return false;
  const chk = keccak256(out.slice(0, 65));
  for (let i = 0; i < 4; i++) if (out[65 + i] !== chk[i]) return false;
  // Verify canonical re-encoding matches addr exactly.
  let re = '';
  for (let b = 0; b < 9; b++) {
    const blen = b < 8 ? 8 : 5;
    const chars = XMR_BLOCK_CHARS[blen];
    let v = 0n;
    for (let i = 0; i < blen; i++) v = (v << 8n) | BigInt(out[b * 8 + i]);
    const buf = new Array(chars);
    for (let i = chars - 1; i >= 0; i--) { buf[i] = BASE58_ALPHABET[Number(v % 58n)]; v /= 58n; }
    re += buf.join('');
  }
  return re === addr;
}

// Post-Quantum Ironbond address (Bech32m "ibpq", witness version = alg 1=ML-DSA-65 / 2=SLH-DSA-128s, 32-byte key hash).
export function pqAddressOf(alg, hash32) {
  if ((alg !== 1 && alg !== 2) || !(hash32 instanceof Uint8Array) || hash32.length !== 32) return null;
  return bech32EncodeSegwit('ibpq', alg, hash32);
}
