// Pure-JS Monero view-only balance scanner & commitment verifier (zero external deps).
//
// Security & privacy properties:
// - The private view key stays strictly in browser RAM and is NEVER sent to any node.
// - Scans blocks + mempool from any standard monerod RPC (local or remote), skipping
//   ~99.6% of RingCT v2 outputs via 1-byte view tags.
// - Supports primary address (0/0) and subaddresses (0/1..0/maxMinor).
// - Verifies every decrypted RingCT amount against the on-chain Pedersen commitment
//   (mask*G + amount*H === outPk), so a malicious node cannot spoof your balance.
// - Optional spent-status check uses device-signed key images + /is_key_image_spent.
import { keccak256 } from './keccak.js';

const P = (1n << 255n) - 19n;
export const L = (1n << 252n) + 27742317777372353535851937790883648493n;

const mod = (a, m = P) => ((a % m) + m) % m;

function powMod(base, exp, m = P) {
  let r = 1n, b = mod(base, m), e = exp;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

const inv = (a) => powMod(a, P - 2n, P);
const D = mod(-121665n * inv(121666n));
const D2 = mod(2n * D);
const SQRTM1 = powMod(2n, (P - 1n) / 4n);
const SQRT_EXP = (P + 3n) / 8n;

// Extended twisted Edwards coordinates: (X, Y, Z, T) representing (X/Z, Y/Z) with X*Y = Z*T.
export const ED_ZERO = [0n, 1n, 1n, 0n];

const Gy = mod(4n * inv(5n));
const Gx = (() => {
  const y2 = mod(Gy * Gy);
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const x2 = mod(u * inv(v));
  let x = powMod(x2, SQRT_EXP);
  if (mod(x * x) !== x2) x = mod(x * SQRTM1);
  if (x & 1n) x = P - x;
  return x;
})();
export const ED_G = [Gx, Gy, 1n, mod(Gx * Gy)];

export function bytesToHex(b) {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(h) {
  if (typeof h !== 'string' || h.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(h)) return null;
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function bytesToLeBigInt(b) {
  let v = 0n;
  for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]);
  return v;
}

export function scalarToBytes(s) {
  let v = mod(s, L);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}

export function hashToScalar(bytes) {
  return bytesToLeBigInt(keccak256(bytes)) % L;
}

export function varint(n) {
  let v = BigInt(n);
  if (v < 0n) throw new RangeError('varint: negative');
  const out = [];
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
  return Uint8Array.from(out);
}

export function edAdd(p1, p2) {
  const [X1, Y1, Z1, T1] = p1;
  const [X2, Y2, Z2, T2] = p2;
  const A = mod((Y1 - X1) * (Y2 - X2));
  const B = mod((Y1 + X1) * (Y2 + X2));
  const C = mod(T1 * D2 * T2);
  const D_ = mod(2n * Z1 * Z2);
  const E = mod(B - A);
  const F = mod(D_ - C);
  const G = mod(D_ + C);
  const H = mod(B + A);
  return [mod(E * F), mod(G * H), mod(F * G), mod(E * H)];
}

export function edNeg(p) {
  return [mod(-p[0]), p[1], p[2], mod(-p[3])];
}

export function edSub(p1, p2) {
  return edAdd(p1, edNeg(p2));
}

export function edDouble(p) {
  const [X1, Y1, Z1] = p;
  const A = mod(X1 * X1);
  const B = mod(Y1 * Y1);
  const C = mod(2n * Z1 * Z1);
  const H = mod(A + B);
  const E = mod(H - mod((X1 + Y1) * (X1 + Y1)));
  const G = mod(A - B);
  const F = mod(C + G);
  return [mod(E * F), mod(G * H), mod(F * G), mod(E * H)];
}

export function edMul8(p) {
  return edDouble(edDouble(edDouble(p)));
}

export function edMul(point, scalar) {
  let s = mod(scalar, L);
  let res = ED_ZERO;
  let addend = point;
  while (s > 0n) {
    if (s & 1n) res = edAdd(res, addend);
    addend = edDouble(addend);
    s >>= 1n;
  }
  return res;
}

// Precomputed 4-bit windowed base-point table (64 nibbles x 16 points) for fast edMulG.
const G_WIN = (() => {
  const tbl = new Array(64);
  let base = ED_G;
  for (let i = 0; i < 64; i++) {
    const row = new Array(16);
    row[0] = ED_ZERO;
    row[1] = base;
    for (let k = 2; k < 16; k++) row[k] = edAdd(row[k - 1], base);
    tbl[i] = row;
    base = edDouble(edDouble(edDouble(edDouble(base))));
  }
  return tbl;
})();

export function edMulG(scalar) {
  let s = mod(scalar, L);
  let res = ED_ZERO;
  for (let i = 0; i < 64 && s > 0n; i++) {
    const nib = Number(s & 0xfn);
    if (nib) res = edAdd(res, G_WIN[i][nib]);
    s >>= 4n;
  }
  return res;
}

export function edEncode(p) {
  const zi = inv(p[2]);
  const x = mod(p[0] * zi);
  const y = mod(p[1] * zi);
  const out = new Uint8Array(32);
  let v = y;
  for (let i = 0; i < 32; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
  if (x & 1n) out[31] |= 0x80;
  return out;
}

export function edDecode(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) return null;
  const sign = (bytes[31] >> 7) & 1;
  const copy = bytes.slice();
  copy[31] &= 0x7f;
  const y = bytesToLeBigInt(copy);
  if (y >= P) return null;
  const y2 = mod(y * y);
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const x2 = mod(u * inv(v));
  let x = powMod(x2, SQRT_EXP);
  if (mod(x * x) !== x2) {
    x = mod(x * SQRTM1);
    if (mod(x * x) !== x2) return null;
  }
  if (x === 0n && sign === 1) return null;
  if (Number(x & 1n) !== sign) x = P - x;
  return [x, y, 1n, mod(x * y)];
}

// Monero's second generator H for RingCT Pedersen commitments (C = mask*G + amount*H).
const XMR_H_BYTES = hexToBytes('8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94');
const ED_H = edDecode(XMR_H_BYTES);

// ---- Monero Base58 address decode & view-key validation ----
const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B58_MAP = new Map([...B58_ALPHABET].map((c, i) => [c, i]));
const XMR_BLOCK_BYTES = new Map([[0, 0], [2, 1], [3, 2], [5, 3], [6, 4], [7, 5], [9, 6], [10, 7], [11, 8]]);

export function xmrBase58Decode(str) {
  if (typeof str !== 'string' || !str.length) return null;
  const full = Math.floor(str.length / 11);
  const rest = str.length % 11;
  const restBytes = XMR_BLOCK_BYTES.get(rest);
  if (restBytes === undefined) return null;
  const out = new Uint8Array(full * 8 + restBytes);
  let pos = 0, o = 0;
  for (let b = 0; b <= full; b++) {
    const chars = b < full ? 11 : rest;
    const blen = b < full ? 8 : restBytes;
    if (!chars) break;
    let v = 0n;
    for (let i = 0; i < chars; i++) {
      const d = B58_MAP.get(str[pos + i]);
      if (d === undefined) return null;
      v = v * 58n + BigInt(d);
    }
    if (v >= (1n << BigInt(blen * 8))) return null;
    for (let i = blen - 1; i >= 0; i--) {
      out[o + i] = Number(v & 0xffn);
      v >>= 8n;
    }
    pos += chars;
    o += blen;
  }
  return out;
}

export function xmrDecodeAddress(addr) {
  const raw = xmrBase58Decode(addr);
  if (!raw || (raw.length !== 69 && raw.length !== 77)) return null;
  const chk = keccak256(raw.subarray(0, raw.length - 4));
  for (let i = 0; i < 4; i++) if (raw[raw.length - 4 + i] !== chk[i]) return null;
  let kind = null;
  if (raw[0] === 0x12 && raw.length === 69) kind = 'standard';
  else if (raw[0] === 0x2a && raw.length === 69) kind = 'subaddress';
  else if (raw[0] === 0x13 && raw.length === 77) kind = 'integrated';
  else return null;
  const spendPub = raw.slice(1, 33);
  const viewPub = raw.slice(33, 65);
  if (!edDecode(spendPub) || !edDecode(viewPub)) return null;
  return { kind, spendPub, viewPub };
}

// Verify that a device-exported 32-byte private view key matches the primary address's public view key.
export function xmrVerifyViewKey(primaryAddr, viewSecBytes) {
  if (!(viewSecBytes instanceof Uint8Array) || viewSecBytes.length !== 32) return false;
  const dec = xmrDecodeAddress(primaryAddr);
  if (!dec || dec.kind !== 'standard') return false;
  const derived = edEncode(edMulG(bytesToLeBigInt(viewSecBytes)));
  for (let i = 0; i < 32; i++) if (derived[i] !== dec.viewPub[i]) return false;
  return true;
}

const enc = new TextEncoder();
const SUBADDR_PREFIX = enc.encode('SubAddr\0');
const VIEWTAG_PREFIX = enc.encode('view_tag');
const AMOUNT_PREFIX = enc.encode('amount');
const MASK_PREFIX = enc.encode('commitment_mask');

function concatBytes(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function u32le(v) {
  return Uint8Array.of(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
}

// Precompute Map<hex(spendPub), { major: 0, minor }> for primary (0,0) + subaddresses 0/1..0/maxMinor.
export function xmrBuildSubaddressTable(spendPubBytes, viewSecBytes, maxMinor = 50) {
  const S = edDecode(spendPubBytes);
  if (!S) throw new Error('invalid spend public key');
  const map = new Map();
  map.set(bytesToHex(spendPubBytes), { major: 0, minor: 0 });
  for (let minor = 1; minor <= maxMinor; minor++) {
    const m = hashToScalar(concatBytes(SUBADDR_PREFIX, viewSecBytes, u32le(0), u32le(minor)));
    const Dpt = edAdd(S, edMulG(m));
    map.set(bytesToHex(edEncode(Dpt)), { major: 0, minor });
  }
  return map;
}

function readVarint(buf, i) {
  let val = 0n, shift = 0n;
  while (i < buf.length && shift < 64n) {
    const b = buf[i++];
    val |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return [Number(val), i];
    shift += 7n;
  }
  return [null, buf.length];
}

// Mirrors tools/xmr_tx.py:parse_extra_all (handles padding, multiple 0x01, nonce, merge-mining, minergate, 0x04).
export function parseTxExtra(extra) {
  const buf = extra instanceof Uint8Array ? extra : Uint8Array.from(extra || []);
  const mains = [];
  let additionals = [];
  for (let i = 0; i < buf.length;) {
    const tag = buf[i++];
    if (tag === 0x00) continue;
    if (tag === 0x01) {
      if (i + 32 > buf.length) break;
      mains.push(buf.slice(i, i + 32));
      i += 32;
    } else if (tag === 0x02 || tag === 0x03 || tag === 0xde) {
      const [n, ni] = readVarint(buf, i);
      if (n === null || ni + n > buf.length) break;
      i = ni + n;
    } else if (tag === 0x04) {
      const [n, ni] = readVarint(buf, i);
      if (n === null || ni + 32 * n > buf.length) break;
      additionals = [];
      for (let k = 0; k < n; k++) additionals.push(buf.slice(ni + 32 * k, ni + 32 * k + 32));
      i = ni + 32 * n;
    } else {
      break;
    }
  }
  return { mains, additionals };
}

export function xmrKeyDerivation(txPubBytes, viewSecScalar) {
  const R = edDecode(txPubBytes);
  if (!R) return null;
  return edEncode(edMul8(edMul(R, viewSecScalar)));
}

export function xmrViewTag(derivBytes, outIndex) {
  return keccak256(concatBytes(VIEWTAG_PREFIX, derivBytes, varint(outIndex)))[0];
}

export function xmrCommitment(maskScalar, amountBigInt) {
  const mG = edMulG(maskScalar);
  const vH = edMul(ED_H, amountBigInt);
  return edEncode(edAdd(mG, vH));
}

// Scan one parsed Monero transaction JSON object (from monerod get_transactions / get_block / get_transaction_pool).
// Returns matched outputs whose RingCT Pedersen commitments (or coinbase cleartext amounts) verify.
export function scanTransaction(txObj, { txHash, height = null, inPool = false }, viewSecScalar, subTable) {
  if (!txObj || !Array.isArray(txObj.vout) || !txObj.vout.length) return [];
  const { mains, additionals } = parseTxExtra(txObj.extra);
  if (!mains.length && !additionals.length) return [];

  const isCoinbase = Array.isArray(txObj.vin) && txObj.vin.length > 0 && txObj.vin[0] && 'gen' in txObj.vin[0];
  const rct = txObj.rct_signatures;

  // Precompute 8*a*R for each main tx pubkey once per transaction (huge speedup!).
  const mainDerivs = [];
  for (const R of mains) {
    const d = xmrKeyDerivation(R, viewSecScalar);
    if (d) mainDerivs.push({ R, deriv: d });
  }

  const found = [];
  for (let idx = 0; idx < txObj.vout.length; idx++) {
    const vout = txObj.vout[idx];
    const target = vout?.target;
    const keyHex = target?.tagged_key?.key || target?.key;
    if (typeof keyHex !== 'string' || keyHex.length !== 64) continue;
    const vtHex = target?.tagged_key?.view_tag;
    const hasVt = typeof vtHex === 'string' && vtHex.length === 2;
    const expectedVt = hasVt ? parseInt(vtHex, 16) : -1;

    // Candidate (R, deriv) pairs: output's additional tx pubkey (if present) first, then main tx pubkeys.
    const cands = [];
    if (idx < additionals.length) {
      const d = xmrKeyDerivation(additionals[idx], viewSecScalar);
      if (d) cands.push({ R: additionals[idx], deriv: d });
    }
    for (const md of mainDerivs) cands.push(md);

    let outKeyPt = null;
    let outKeyBytes = null;
    for (const { R, deriv } of cands) {
      if (hasVt && xmrViewTag(deriv, idx) !== expectedVt) continue;

      if (!outKeyPt) {
        outKeyBytes = hexToBytes(keyHex);
        if (!outKeyBytes) break;
        outKeyPt = edDecode(outKeyBytes);
        if (!outKeyPt) break;
      }

      const s = hashToScalar(concatBytes(deriv, varint(idx)));
      const DcandHex = bytesToHex(edEncode(edSub(outKeyPt, edMulG(s))));
      const sub = subTable.get(DcandHex);
      if (!sub) continue;

      // Decrypt and cryptographically verify amount against Pedersen commitment.
      let amount = null;
      if (isCoinbase) {
        if (typeof vout.amount === 'number' && Number.isSafeInteger(vout.amount) && vout.amount >= 0) {
          amount = BigInt(vout.amount);
        } else if (typeof vout.amount === 'string' && /^\d+$/.test(vout.amount)) {
          amount = BigInt(vout.amount);
        }
      } else if (rct && Array.isArray(rct.ecdhInfo) && Array.isArray(rct.outPk) && idx < rct.ecdhInfo.length && idx < rct.outPk.length) {
        const ecdh = rct.ecdhInfo[idx];
        const outPkEntry = rct.outPk[idx];
        const outPkHex = typeof outPkEntry === 'string' ? outPkEntry : outPkEntry?.mask;
        if (typeof outPkHex !== 'string' || outPkHex.length !== 64) continue;

        const sBytes = scalarToBytes(s);
        let mask = null;
        if (typeof ecdh?.amount === 'string' && ecdh.amount.length === 16) {
          // RingCT v2 (CLSAG / BP+ / Bulletproofs): 8-byte XOR-encrypted amount + derived mask.
          const encAmt = hexToBytes(ecdh.amount);
          if (!encAmt) continue;
          const amtKey = keccak256(concatBytes(AMOUNT_PREFIX, sBytes));
          const plain = new Uint8Array(8);
          for (let b = 0; b < 8; b++) plain[b] = encAmt[b] ^ amtKey[b];
          amount = bytesToLeBigInt(plain);
          mask = hashToScalar(concatBytes(MASK_PREFIX, sBytes));
        } else if (typeof ecdh?.amount === 'string' && ecdh.amount.length === 64 && typeof ecdh?.mask === 'string' && ecdh.mask.length === 64) {
          // Legacy RingCT v1 (32-byte encrypted mask & amount).
          const encAmt = hexToBytes(ecdh.amount);
          const encMask = hexToBytes(ecdh.mask);
          if (!encAmt || !encMask) continue;
          const h1 = hashToScalar(sBytes);
          const h2 = hashToScalar(scalarToBytes(h1));
          mask = mod(bytesToLeBigInt(encMask) - h1, L);
          const rawAmt = mod(bytesToLeBigInt(encAmt) - h2, L);
          if (rawAmt >= (1n << 64n)) continue;
          amount = rawAmt;
        }
        if (amount === null || mask === null) continue;
        // CRITICAL: verify mask*G + amount*H === outPk[idx] so a hostile node cannot spoof balances!
        const expectedC = bytesToHex(xmrCommitment(mask, amount));
        if (expectedC !== outPkHex.toLowerCase()) continue;
      }

      if (amount === null) continue;
      found.push({
        txHash: String(txHash || ''),
        height,
        inPool: Boolean(inPool),
        outIndex: idx,
        major: sub.major,
        minor: sub.minor,
        amount,
        txPub: R,
        outKey: outKeyBytes,
        coinbase: isCoinbase,
        keyImage: null,
        spent: null,
      });
      break;
    }
  }
  return found;
}

export function formatXmr(piconero) {
  const v = BigInt(piconero);
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const whole = abs / 1000000000000n;
  const frac = (abs % 1000000000000n).toString().padStart(12, '0').replace(/0+$/, '') || '0';
  return `${neg ? '-' : ''}${whole}.${frac} XMR`;
}

// ---- monerod JSON-RPC client ----

export function normalizeDaemonUrl(raw) {
  let u;
  try { u = new URL(String(raw || '').trim()); } catch { throw new Error('Invalid monerod URL'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('monerod URL must be http:// or https://');
  if (u.username || u.password) throw new Error('Do not put credentials in monerod URL');
  return u.origin + u.pathname.replace(/\/+$/, '');
}

export function isLocalDaemonUrl(raw) {
  try {
    const h = new URL(raw).hostname;
    return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '[::1]';
  } catch {
    return false;
  }
}

async function daemonPost(baseUrl, path, body, { fetchFn = fetch, signal } = {}) {
  const res = await fetchFn(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  });
  if (!res.ok) throw new Error(`monerod HTTP ${res.status} on ${path}`);
  return res.json();
}

export async function daemonGetInfo(baseUrl, opts = {}) {
  const r = await daemonPost(baseUrl, '/json_rpc', { jsonrpc: '2.0', id: '0', method: 'get_info', params: {} }, opts);
  if (r.error) throw new Error(`get_info: ${r.error.message || JSON.stringify(r.error)}`);
  if (typeof r.result?.height !== 'number' || !Number.isSafeInteger(r.result.height) || r.result.height < 1) {
    throw new Error('monerod returned invalid height');
  }
  return r.result;
}

export async function daemonIsKeyImageSpent(baseUrl, keyImageHexes, opts = {}) {
  if (!keyImageHexes.length) return [];
  const r = await daemonPost(baseUrl, '/is_key_image_spent', { key_images: keyImageHexes }, opts);
  if (!Array.isArray(r.spent_status) || r.spent_status.length !== keyImageHexes.length) {
    throw new Error('monerod returned malformed spent_status');
  }
  return r.spent_status;
}

// Scan [restoreHeight .. chainHeight-1] + mempool from a standard monerod RPC.
export async function scanMoneroChain(daemonUrl, {
  spendPub, viewSecBytes, restoreHeight, maxSubaddresses = 50,
  concurrency = 6, txBatchSize = 50, onProgress, signal, fetchFn = fetch,
}) {
  const baseUrl = normalizeDaemonUrl(daemonUrl);
  const viewSecScalar = bytesToLeBigInt(viewSecBytes);
  const subTable = xmrBuildSubaddressTable(spendPub, viewSecBytes, maxSubaddresses);
  const info = await daemonGetInfo(baseUrl, { fetchFn, signal });
  const chainHeight = info.height;
  const start = Math.max(0, Math.min(Math.floor(Number(restoreHeight) || 0), chainHeight));

  const outputs = [];
  const seen = new Set();
  const pushUnique = (list) => {
    for (const o of list) {
      const k = `${o.txHash}:${o.outIndex}`;
      if (!seen.has(k)) { seen.add(k); outputs.push(o); }
    }
  };

  // 1. Scan confirmed blocks [start .. chainHeight - 1].
  const totalBlocks = Math.max(0, chainHeight - start);
  let scannedBlocks = 0;
  let pendingHashes = []; // { hash, height }

  const flushTxBatch = async () => {
    while (pendingHashes.length) {
      if (signal?.aborted) throw new Error('Scan cancelled');
      const batch = pendingHashes.splice(0, txBatchSize);
      const heightByHash = new Map(batch.map((x) => [x.hash, x.height]));
      const r = await daemonPost(baseUrl, '/get_transactions', {
        txs_hashes: batch.map((x) => x.hash),
        decode_as_json: true,
      }, { fetchFn, signal });
      for (const tx of r.txs || []) {
        if (!tx?.as_json) continue;
        let parsed;
        try { parsed = JSON.parse(tx.as_json); } catch { continue; }
        const h = typeof tx.block_height === 'number' ? tx.block_height : (heightByHash.get(tx.tx_hash) ?? null);
        pushUnique(scanTransaction(parsed, { txHash: tx.tx_hash, height: h, inPool: Boolean(tx.in_pool) }, viewSecScalar, subTable));
      }
    }
  };

  for (let h = start; h < chainHeight; h += concurrency) {
    if (signal?.aborted) throw new Error('Scan cancelled');
    const heights = [];
    for (let k = 0; k < concurrency && h + k < chainHeight; k++) heights.push(h + k);
    const blocks = await Promise.all(heights.map((bh) =>
      daemonPost(baseUrl, '/json_rpc', { jsonrpc: '2.0', id: '0', method: 'get_block', params: { height: bh } }, { fetchFn, signal })
        .then((r) => {
          if (r.error) throw new Error(`get_block(${bh}): ${r.error.message || JSON.stringify(r.error)}`);
          return { bh, result: r.result };
        }),
    ));
    for (const { bh, result } of blocks) {
      let blkJson = null;
      if (typeof result?.json === 'string') {
        try { blkJson = JSON.parse(result.json); } catch { /* ignore */ }
      }
      if (blkJson?.miner_tx) {
        pushUnique(scanTransaction(blkJson.miner_tx, {
          txHash: result.miner_tx_hash || `coinbase-${bh}`,
          height: bh,
          inPool: false,
        }, viewSecScalar, subTable));
      }
      const hashes = Array.isArray(result?.tx_hashes) ? result.tx_hashes : (Array.isArray(blkJson?.tx_hashes) ? blkJson.tx_hashes : []);
      for (const th of hashes) {
        if (typeof th === 'string' && th.length === 64) pendingHashes.push({ hash: th, height: bh });
      }
      scannedBlocks++;
    }
    if (pendingHashes.length >= txBatchSize) await flushTxBatch();
    if (onProgress) onProgress({ scannedBlocks, totalBlocks, currentHeight: Math.min(h + concurrency, chainHeight), chainHeight, found: outputs.length });
  }
  await flushTxBatch();

  // 2. Scan mempool so unconfirmed incoming transfers appear immediately!
  try {
    const pool = await daemonPost(baseUrl, '/get_transaction_pool', {}, { fetchFn, signal });
    for (const tx of pool.transactions || []) {
      if (!tx?.tx_json) continue;
      let parsed;
      try { parsed = JSON.parse(tx.tx_json); } catch { continue; }
      pushUnique(scanTransaction(parsed, { txHash: tx.id_hash || '', height: null, inPool: true }, viewSecScalar, subTable));
    }
  } catch {
    // Some restricted public nodes disable /get_transaction_pool; confirmed scan still succeeds.
  }

  return { chainHeight, startHeight: start, outputs };
}

export function summarizeOutputs(outputs, chainHeight) {
  let total = 0n, unlocked = 0n, pending = 0n, spentTotal = 0n;
  for (const o of outputs) {
    if (o.spent === true) {
      spentTotal += o.amount;
      continue;
    }
    total += o.amount;
    const confs = (o.inPool || o.height === null) ? 0 : Math.max(0, chainHeight - o.height);
    const need = o.coinbase ? 60 : 10;
    if (confs >= need) unlocked += o.amount;
    else pending += o.amount;
  }
  return { total, unlocked, pending, spentTotal };
}
