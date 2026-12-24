// ironbond protocol codec (mirror of firmware/ui/include/proto.h). Pure, no I/O:
// works in the extension (Web Serial / WebHID) and in Node tests (TCP to the simulator).
export const MSG = {
  INFO: 0x01, GET_ADDRESS: 0x02, SHOW_ADDRESS: 0x03,
  SIGN_EVM_TX: 0x10, SIGN_HL: 0x11, SIGN_PERMIT: 0x12, AE_REVEAL: 0x13, SIGN_MESSAGE: 0x14, SIGN_SEAPORT: 0x15, SIGN_EIP712: 0x16,
  XMR_WATCH_KEY: 0x41, XMR_KI_SYNC: 0x42, XMR_KEY_IMAGE: 0x43,
  PQ_GET_PUBKEY: 0x50, PQ_SHOW_ADDRESS: 0x51,
};
export const T = {
  PATH: 0x01, RAW: 0x02,
  HL_KIND: 0x10, HL_MAINNET: 0x11, HL_SIG_CHAIN: 0x12, HL_DEST: 0x13, HL_AMOUNT: 0x14,
  HL_TOKEN: 0x15, HL_AGENT: 0x16, HL_AGENT_NAME: 0x17, HL_TIME: 0x18, HL_WEI: 0x19, HL_FLAG: 0x1a,
  HL_SRC_DEX: 0x1b, HL_DST_DEX: 0x1c, HL_FROM_SUB: 0x1d,
  P_KIND: 0x30, P_CHAIN: 0x31, P_TOKEN: 0x32, P_NAME: 0x33, P_VERSION: 0x34, P_SPENDER: 0x35,
  P_VALUE: 0x36, P_NONCE: 0x37, P_DEADLINE: 0x38, P_EXPIRATION: 0x39,
  R: 0x20, S: 0x21, V: 0x22, ADDRESS: 0x23, TEXT: 0x24, STATUS: 0x25, PUBKEY: 0x26,
  AE_COMMIT: 0x40, AE_DATA: 0x41, AE_R0: 0x42, MSG: 0x50,
  LEN: 0x62, HASH: 0x63, SIG: 0x67,
  XMR_SUB: 0x69, XMR_VIEW: 0x6a, XMR_TXPUB: 0x6b, XMR_OUTKEY: 0x6c, XMR_KI: 0x6d, XMR_INDEX: 0x6e,
  PQ_ALG: 0x80,
};
export const STATUS = ['ok', 'rejected', 'refused', 'busy', 'bad request'];
const VERSION = 1;
const MAX_PAYLOAD = 1024;
const enc = new TextEncoder();
const dec = new TextDecoder();

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(bytes) {
  let c = 0xffffffff;
  for (const b of bytes) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function tlv(tag, value) {
  const v = typeof value === 'string' ? enc.encode(value) : value;
  if (!(v instanceof Uint8Array)) throw new TypeError('tlv: value must be string or Uint8Array');
  if (v.length > 0xffff) throw new RangeError('tlv: value too large');
  const out = new Uint8Array(3 + v.length);
  out[0] = tag;
  out[1] = v.length & 0xff;
  out[2] = v.length >> 8;
  out.set(v, 3);
  return out;
}

export function u8(v) { return Uint8Array.of(v); }

export function u64le(v) {
  if (typeof v === 'number' && (!Number.isSafeInteger(v) || v < 0))
    throw new RangeError('u64le: unsafe or negative number');
  let x = BigInt(v);
  if (x < 0n || x >= 1n << 64n)
    throw new RangeError('u64le: value out of uint64 range');
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function encodeFrame(type, seq, payload) {
  if (payload.length > MAX_PAYLOAD) throw new Error('payload too large');
  const head = Uint8Array.of(0x43, 0x53, VERSION, type, seq, payload.length & 0xff, payload.length >> 8);
  const body = concat(head, payload);
  const crc = crc32(body);
  return concat(body, Uint8Array.of(crc & 0xff, (crc >>> 8) & 0xff, (crc >>> 16) & 0xff, crc >>> 24));
}

export function parseTlv(payload) {
  if (!(payload instanceof Uint8Array)) throw new TypeError('parseTlv: payload must be Uint8Array');
  const out = new Map();
  for (let i = 0; i < payload.length;) {
    if (i + 3 > payload.length) throw new Error('truncated TLV header');
    const tag = payload[i], n = payload[i + 1] | (payload[i + 2] << 8);
    if (i + 3 + n > payload.length) throw new Error('truncated TLV value');
    if (out.has(tag)) throw new Error(`duplicate TLV tag 0x${tag.toString(16)}`);
    out.set(tag, payload.slice(i + 3, i + 3 + n));
    i += 3 + n;
  }
  return out;
}

// Incremental frame reader with resync (the ESP32 dev board mixes log text into the stream).
export class FrameReader {
  constructor() { this.buf = new Uint8Array(0); }
  push(bytes) {
    this.buf = concat(this.buf, bytes);
    const frames = [];
    for (;;) {
      let i = 0;
      while (i + 1 < this.buf.length && !(this.buf[i] === 0x43 && this.buf[i + 1] === 0x53)) i++;
      this.buf = this.buf.slice(i);
      if (this.buf.length < 7) break;
      const n = this.buf[5] | (this.buf[6] << 8);
      if (this.buf[2] !== VERSION || n > MAX_PAYLOAD) { this.buf = this.buf.slice(1); continue; }
      if (this.buf.length < 11 + n) break;
      const body = this.buf.slice(0, 7 + n);
      const crc = (this.buf[7 + n] | (this.buf[8 + n] << 8) | (this.buf[9 + n] << 16) | (this.buf[10 + n] << 24)) >>> 0;
      if (crc !== crc32(body)) { this.buf = this.buf.slice(1); continue; }
      frames.push({ type: body[3], seq: body[4], payload: body.slice(7) });
      this.buf = this.buf.slice(11 + n);
    }
    return frames;
  }
}

const hex = (b) => '0x' + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

export function decodeResponse(payload) {
  const t = parseTlv(payload);
  const st = t.get(T.STATUS);
  if (st && st.length !== 1) throw new Error('malformed status TLV');
  const out = { status: (st ? STATUS[st[0]] : undefined) ?? 'unknown' };
  if (t.has(T.TEXT)) out.message = dec.decode(t.get(T.TEXT));
  if (t.has(T.ADDRESS)) out.address = dec.decode(t.get(T.ADDRESS));
  if (t.has(T.R) || t.has(T.S) || t.has(T.V)) {
    const r = t.get(T.R), s = t.get(T.S), v = t.get(T.V);
    if (!r || !s || !v || r.length !== 32 || s.length !== 32 || v.length !== 1) {
      throw new Error('malformed signature TLV');
    }
    out.r = hex(r);
    out.s = hex(s);
    out.v = v[0];
  }
  if (t.has(T.PUBKEY)) {
    const pk = t.get(T.PUBKEY);
    if (pk.length !== 32 && pk.length !== 33) throw new Error('malformed pubkey TLV');
    out.pubkey = pk;
  }
  if (t.has(T.AE_R0)) {
    const r0 = t.get(T.AE_R0);
    if (r0.length !== 33) throw new Error('malformed anti-exfil r0 TLV');
    out.r0 = r0;
  }
  if (t.has(T.HASH)) {
    const h = t.get(T.HASH);
    if (h.length !== 32) throw new Error('malformed hash TLV');
    out.hash = h;
  }
  if (t.has(T.PQ_ALG)) {
    const a = t.get(T.PQ_ALG);
    if (a.length !== 1) throw new Error('malformed pq alg TLV');
    out.pqAlg = a[0];
  }
  if (t.has(T.XMR_VIEW)) {
    const v = t.get(T.XMR_VIEW);
    if (v.length !== 32) throw new Error('malformed xmr view key TLV');
    out.xmrViewKey = v;
  }
  if (t.has(T.XMR_KI)) {
    const ki = t.get(T.XMR_KI);
    if (ki.length !== 32) throw new Error('malformed xmr key image TLV');
    out.xmrKeyImage = ki;
  }
  if (t.has(T.SIG)) {
    const sig = t.get(T.SIG);
    if (sig.length !== 64) throw new Error('malformed sig TLV');
    out.sig = sig;
  }
  return out;
}

// Request/response over any byte transport: write(Uint8Array) and an onData hook.
export class Client {
  constructor(write) {
    this.write = write;
    this.reader = new FrameReader();
    this.seq = 0;
    this.pending = null;
  }
  abort(reason = 'device disconnected') {
    if (!this.pending) return;
    const p = this.pending;
    this.pending = null;
    if (p.timer) clearTimeout(p.timer);
    p.reject(new Error(reason));
  }
  onData(bytes) {
    for (const f of this.reader.push(bytes)) {
      if (this.pending && f.type === (this.pending.type | 0x80) && f.seq === this.pending.seq) {
        const p = this.pending;
        this.pending = null;
        if (p.timer) clearTimeout(p.timer);
        let decoded;
        try {
          decoded = decodeResponse(f.payload);
        } catch (e) {
          p.reject(e instanceof Error ? e : new Error(String(e)));
          continue;
        }
        p.resolve(decoded);
      }
    }
  }
  request(type, payload = new Uint8Array(0), timeoutMs = 300000) {
    if (this.pending) return Promise.reject(new Error('a request is already in flight'));
    const nextSeq = (this.seq + 1) & 0xff;
    let frame;
    try {
      frame = encodeFrame(type, nextSeq, payload);
    } catch (e) {
      return Promise.reject(e);
    }
    this.seq = nextSeq;
    return new Promise((resolve, reject) => {
      const timer = timeoutMs > 0 ? setTimeout(() => {
        if (this.pending?.seq === nextSeq) {
          this.pending = null;
          reject(new Error('device request timed out'));
        }
      }, timeoutMs) : null;
      this.pending = { type, seq: nextSeq, resolve, reject, timer };
      Promise.resolve().then(() => this.write(frame)).catch((e) => {
        if (this.pending?.seq === nextSeq) {
          this.pending = null;
          if (timer) clearTimeout(timer);
          reject(e instanceof Error ? e : new Error(String(e)));
        }
      });
    });
  }
}
