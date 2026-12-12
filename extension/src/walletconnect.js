// WalletConnect v2 (Sign protocol), wallet side, so apps like Rabby can use the
// device as a signer: Rabby shows a wc: link, you paste it into the Ironbond tab,
// and Rabby's requests then come here and go to the device like a dapp's.
//
// Dependency-free, like the rest of the extension: WebCrypto for X25519, Ed25519,
// HKDF and SHA-256; our own ChaCha20-Poly1305. Interoperability is tested against
// WalletConnect's official SDK (extension/test/walletconnect.interop.test.mjs).
//
// Protocol, in short:
// - The relay (wss://relay.walletconnect.org) moves opaque, encrypted messages
//   between "topics". It never sees keys or contents.
// - The pairing link carries a topic and a symmetric key. On it, the app proposes
//   a session (wc_sessionPropose, with its X25519 public key).
// - Approving: we answer with our X25519 public key; both sides derive the session
//   key (X25519 + HKDF-SHA256); session topic = SHA-256(session key). We send
//   wc_sessionSettle there, and the app's requests arrive there as wc_sessionRequest.
// - Every message: base64(0x00 || nonce(12) || ChaCha20-Poly1305(key, nonce, JSON)).
import { open, seal } from './chacha20poly1305.js';

const te = new TextEncoder();
const td = new TextDecoder();
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const unhex = (h) => Uint8Array.from(String(h).match(/../g) ?? [], (x) => parseInt(x, 16));
function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const b64url = (bytes) => b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function base58(bytes) {
  let n = bytes.reduce((acc, b) => (acc << 8n) | BigInt(b), 0n);
  let out = '';
  while (n > 0n) { out = B58[Number(n % 58n)] + out; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; out = '1' + out; }
  return out;
}

// ---- pairing link ----------------------------------------------------------------------

export function parsePairingUri(uri) {
  if (typeof uri !== 'string') throw new Error('Not a WalletConnect v2 link (wc:…@2?…).');
  const m = /^wc:([0-9a-f]{64})@2\?(.+)$/i.exec(uri.trim());
  if (!m) throw new Error('Not a WalletConnect v2 link (wc:…@2?…).');
  const q = new URLSearchParams(m[2]);
  const symKey = q.get('symKey') ?? '';
  if (!/^[0-9a-f]{64}$/i.test(symKey)) throw new Error('The link has no valid symKey.');
  if ((q.get('relay-protocol') ?? 'irn') !== 'irn') throw new Error('Unsupported relay protocol.');
  const rawExpiry = q.get('expiryTimestamp');
  const nowSec = Date.now() / 1000;
  const expiry = rawExpiry === null ? 0 : Number(rawExpiry);
  if (rawExpiry !== null && (!Number.isFinite(expiry) || expiry <= 0 || expiry > nowSec + 7 * 86400))
    throw new Error('Invalid or overly long WalletConnect link expiry (>7 days).');
  if (expiry && expiry < nowSec) throw new Error('This link has expired; get a fresh one.');
  return { topic: m[1].toLowerCase(), symKey: unhex(symKey), expiry };
}

// ---- envelopes ---------------------------------------------------------------------------

export function encodeEnvelope(key, obj, iv = crypto.getRandomValues(new Uint8Array(12))) {
  const sealed = seal(key, iv, te.encode(JSON.stringify(obj)));
  const out = new Uint8Array(1 + 12 + sealed.length);
  out[0] = 0;
  out.set(iv, 1);
  out.set(sealed, 13);
  return b64(out);
}

// null for anything we can't open (wrong key, tampered, or a type we don't use).
export function decodeEnvelope(key, message) {
  if (typeof message !== 'string') return null;
  let bytes;
  try { bytes = unb64(message); } catch { return null; }
  if (bytes.length < 13 + 16 || bytes[0] !== 0) return null;
  const plain = open(key, bytes.subarray(1, 13), bytes.subarray(13));
  if (!plain) return null;
  try {
    const parsed = JSON.parse(td.decode(plain));
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch { return null; }
}

// ---- keys --------------------------------------------------------------------------------

export async function x25519KeyPair() {
  const kp = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  return { privateKey: kp.privateKey, publicKey: hex(new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey))) };
}

// Session key = HKDF-SHA256(X25519(ours, theirs)), no salt, no info.
export async function deriveSymKey(privateKey, peerPublicKeyHex) {
  const peer = await crypto.subtle.importKey('raw', unhex(peerPublicKeyHex), { name: 'X25519' }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'X25519', public: peer }, privateKey, 256);
  const ikm = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new Uint8Array(0) }, ikm, 256));
}

export const topicOf = async (symKey) => hex(await sha256(symKey));

// The relay authenticates clients by an Ed25519 did:key and a short JWT (no account).
export async function relayJwt(edPrivateKey, edPublicKeyRaw, aud, ttl = 86400, now = Math.floor(Date.now() / 1000)) {
  const iss = 'did:key:z' + base58(Uint8Array.of(0xed, 0x01, ...edPublicKeyRaw));
  const header = b64url(te.encode(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })));
  const payload = b64url(te.encode(JSON.stringify({ iss, sub: hex(crypto.getRandomValues(new Uint8Array(32))), aud, iat: now, exp: now + ttl })));
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', edPrivateKey, te.encode(`${header}.${payload}`)));
  return `${header}.${payload}.${b64url(sig)}`;
}

// ---- the wallet --------------------------------------------------------------------------

const TAGS = {  // [request, response] relay tags, as WalletConnect's SDK
  wc_sessionPropose: [1100, 1101], wc_sessionSettle: [1102, 1103], wc_sessionUpdate: [1104, 1105],
  wc_sessionExtend: [1106, 1107], wc_sessionRequest: [1108, 1109], wc_sessionEvent: [1110, 1111],
  wc_sessionDelete: [1112, 1113], wc_sessionPing: [1114, 1115], wc_pairingDelete: [1000, 1001], wc_pairingPing: [1002, 1003],
};
const REJECT_TAG = 1120;
const TTL = { short: 300, request: 900, day: 86400 };
const SESSION_DAYS = 7;
export const SUPPORTED_METHODS = ['eth_sendTransaction', 'personal_sign', 'eth_signTypedData', 'eth_signTypedData_v4',
  'eth_accounts', 'eth_requestAccounts', 'eth_chainId', 'wallet_switchEthereumChain'];
const EVENTS = ['chainChanged', 'accountsChanged'];

export const payloadId = () => Date.now() * 1000 + Math.floor(Math.random() * 1000);

const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const strList = (v, label) => {
  if (v === undefined) return [];
  if (!Array.isArray(v) || !v.every((x) => typeof x === 'string'))
    throw Object.assign(new Error(`Malformed ${label}`), { code: 5000 });
  return v;
};

// What we can offer for a proposal: the eip155 chains and methods both sides have.
// Throws (with the code to reject with) if a required part is missing.
export function sessionNamespaces(params, address, chainIds) {
  if (!isPlainObject(params)) throw Object.assign(new Error('Malformed session proposal'), { code: 5000 });
  const req = params.requiredNamespaces === undefined ? {} : params.requiredNamespaces;
  const opt = params.optionalNamespaces === undefined ? {} : params.optionalNamespaces;
  if (!isPlainObject(req) || !isPlainObject(opt))
    throw Object.assign(new Error('Malformed namespaces'), { code: 5000 });
  for (const ns of Object.keys(req)) if (ns !== 'eip155') throw Object.assign(new Error(`Unsupported namespace ${ns}`), { code: 5104 });
  if (req.eip155 !== undefined && !isPlainObject(req.eip155))
    throw Object.assign(new Error('Malformed required eip155 namespace'), { code: 5000 });
  if (opt.eip155 !== undefined && !isPlainObject(opt.eip155))
    throw Object.assign(new Error('Malformed optional eip155 namespace'), { code: 5000 });
  const reqChains = strList(req.eip155?.chains, 'required chains');
  const optChains = strList(opt.eip155?.chains, 'optional chains');
  const reqMethods = strList(req.eip155?.methods, 'required methods');
  const optMethods = strList(opt.eip155?.methods, 'optional methods');
  const wantChains = [...reqChains, ...optChains];
  const wantMethods = [...reqMethods, ...optMethods];
  const ours = chainIds.map((c) => `eip155:${c}`);
  const chains = ours.filter((c) => wantChains.includes(c));
  const missing = reqChains.filter((c) => !ours.includes(c));
  if (missing.length) throw Object.assign(new Error(`Unsupported chains ${missing.join(', ')}`), { code: 5100 });
  const badMethods = reqMethods.filter((m) => !SUPPORTED_METHODS.includes(m));
  if (badMethods.length) throw Object.assign(new Error(`Unsupported methods ${badMethods.join(', ')}`), { code: 5101 });
  if (!chains.length) throw Object.assign(new Error('No chain in common'), { code: 5100 });
  const methods = [...new Set([...SUPPORTED_METHODS.filter((m) => wantMethods.includes(m)), ...reqMethods])];
  return { eip155: { chains, methods, events: EVENTS, accounts: chains.map((c) => `${c}:${address}`) } };
}

export class WalletConnectWallet {
  // store: async get(key) / set(key, value) (chrome.storage.local in the extension).
  // onProposal({ id, peer, chains, methods }) - show it; call approve()/reject().
  // onRequest({ topic, peer, method, params, chainId }) -> { result } | { error }.
  constructor({ projectId, relayUrl = 'wss://relay.walletconnect.org', metadata, store, onProposal, onRequest, onChange, onRevoke, log, WebSocketImpl }) {
    Object.assign(this, { projectId, relayUrl, metadata, store, onProposal, onRequest });
    this.onChange = onChange ?? (() => {});
    this.onRevoke = onRevoke ?? (() => {});
    this.log = log ?? (() => {});
    this.WS = WebSocketImpl ?? globalThis.WebSocket;
    this.keys = new Map();       // topic -> symKey
    this.sessions = new Map();   // topic -> { symKey, peer, namespaces, expiry, address }
    this.pairings = new Map();   // topic -> { symKey, expiry }
    this.proposals = new Map();  // id -> { params, pairingTopic }
    this.pending = new Map();    // relay request id -> { resolve, reject }
    this.seen = new Set();       // topic:id of handled non-request messages (relays may redeliver)
    this.inFlight = new Set();   // topic:id of wc_sessionRequest currently executing
    this.replyCache = new Map(); // topic:id -> { result, error, replyTag } for safe redelivery without re-signing
    this.subs = new Map();       // topic -> relay subscription id
    this.backoff = 1000;
    this.stopped = false;
    this.connGen = 0;
    this.reconnectTimer = null;
  }

  async start() {
    const saved = (await this.store.get('wc')) ?? {};
    const now = Date.now() / 1000;
    for (const [t, s] of Object.entries(saved.sessions ?? {}))
      if (s.expiry > now) this.sessions.set(t, { ...s, symKey: unhex(s.symKey) });
    for (const [t, p] of Object.entries(saved.pairings ?? {}))
      if (p.expiry > now) this.pairings.set(t, { ...p, symKey: unhex(p.symKey) });
    for (const [t, s] of [...this.sessions, ...this.pairings]) this.keys.set(t, s.symKey);
    if (saved.edPkcs8) {
      this.ed = { privateKey: await crypto.subtle.importKey('pkcs8', unhex(saved.edPkcs8), 'Ed25519', true, ['sign']), publicRaw: unhex(saved.edPub) };
    } else {
      const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
      this.ed = { privateKey: kp.privateKey, publicRaw: new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey)) };
      this.edSaved = { edPkcs8: hex(new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey))), edPub: hex(this.ed.publicRaw) };
    }
    await this.save();
    await this.connect();
  }

  async save() {
    const prev = (await this.store.get('wc')) ?? {};
    const ser = (m) => Object.fromEntries([...m].map(([t, v]) => [t, { ...v, symKey: hex(v.symKey) }]));
    await this.store.set('wc', { ...prev, ...this.edSaved, sessions: ser(this.sessions), pairings: ser(this.pairings) });
    this.onChange();
  }

  listSessions() {
    return [...this.sessions].map(([topic, s]) => ({ topic, peer: s.peer, expiry: s.expiry, chains: s.namespaces?.eip155?.chains ?? [] }));
  }

  // ---- relay connection ----

  async connect() {
    if (this.stopped) return;
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    const gen = ++this.connGen;
    const jwt = await relayJwt(this.ed.privateKey, this.ed.publicRaw, this.relayUrl);
    if (this.stopped || gen !== this.connGen) return;
    const url = `${this.relayUrl}/?auth=${jwt}&projectId=${encodeURIComponent(this.projectId)}&ua=${encodeURIComponent('wc-2/js-ironbond/browser')}`;
    await new Promise((resolve, reject) => {
      const ws = new this.WS(url);
      this.ws = ws;
      ws.onopen = () => {
        if (this.stopped || gen !== this.connGen) {
          ws.close();
          reject(new Error('WalletConnect stopped'));
          return;
        }
        this.backoff = 1000;
        resolve();
      };
      ws.onerror = () => reject(new Error('Could not reach the WalletConnect relay.'));
      ws.onmessage = (e) => {
        if (this.stopped || gen !== this.connGen) return;
        this.onRelay(typeof e.data === 'string' ? e.data : td.decode(e.data))
          .catch((err) => this.log(`WalletConnect: relay handler error (${err?.message || err})`));
      };
      ws.onclose = () => {
        if (this.ws === ws) this.ws = null;
        for (const p of this.pending.values()) p.reject(new Error('relay connection closed'));
        this.pending.clear();
        if (this.stopped || gen !== this.connGen) return;
        this.log('WalletConnect relay disconnected; reconnecting...');
        this.reconnectTimer = setTimeout(() => {
          this.reconnectTimer = null;
          if (!this.stopped && gen === this.connGen) this.connect().catch(() => {});
        }, this.backoff);
        this.backoff = Math.min(this.backoff * 2, 30000);
      };
    });
    if (this.stopped || gen !== this.connGen) return;
    for (const topic of this.keys.keys()) {
      if (this.stopped || gen !== this.connGen) return;
      await this.subscribe(topic);
    }
  }

  stop() {
    this.stopped = true;
    this.connGen++;
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    for (const p of this.pending.values()) p.reject(new Error('WalletConnect stopped'));
    this.pending.clear();
    const ws = this.ws;
    this.ws = null;
    ws?.close();
  }

  relay(method, params) {
    if (!this.ws || this.ws.readyState !== 1)
      return Promise.reject(new Error('relay not connected'));
    const id = payloadId();
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      try {
        this.ws.send(JSON.stringify({ id, jsonrpc: '2.0', method, params }));
      } catch (e) {
        this.pending.delete(id);
        reject(e instanceof Error ? e : new Error(String(e)));
        return;
      }
      setTimeout(() => { if (this.pending.delete(id)) reject(new Error(`relay: no answer to ${method}`)); }, 20000);
    });
  }

  async subscribe(topic) {
    this.subs.set(topic, await this.relay('irn_subscribe', { topic }));
    // Messages sent before we subscribed (e.g. the proposal) wait at the relay.
    try {
      const r = await this.relay('irn_batchFetchMessages', { topics: [topic] });
      for (const m of r?.messages ?? []) await this.onMessage(m.topic, m.message);
    } catch { /* older relays deliver them on subscribe */ }
  }

  async publish(topic, payload, tag, ttl) {
    const key = this.keys.get(topic);
    if (!key) throw new Error('unknown topic');
    await this.relay('irn_publish', { topic, message: encodeEnvelope(key, payload), ttl, tag, prompt: false });
  }

  async onRelay(text) {
    let msg;
    try { msg = JSON.parse(text); } catch { return; }
    if (msg.method === 'irn_subscription') {
      this.ws.send(JSON.stringify({ id: msg.id, jsonrpc: '2.0', result: true }));
      const d = msg.params?.data ?? {};
      await this.onMessage(d.topic, d.message);
    } else if (msg.id !== undefined && this.pending.has(msg.id)) {
      const p = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      msg.error ? p.reject(new Error(msg.error.message)) : p.resolve(msg.result);
    }
  }

  // ---- WalletConnect messages ----

  async onMessage(topic, message) {
    const key = this.keys.get(topic);
    const p = key && decodeEnvelope(key, message);
    if (!p) return;
    if (typeof p.method !== 'string') return;  // response (no method) or malformed non-string method
    if (typeof p.id !== 'number' && typeof p.id !== 'string') return;
    const seenKey = `${topic}:${p.id}`;
    const replyTag = Object.hasOwn(TAGS, p.method) ? TAGS[p.method][1] : 1109;
    const reply = (result, error) => this.publish(topic, error ? { id: p.id, jsonrpc: '2.0', error } : { id: p.id, jsonrpc: '2.0', result },
      replyTag, TTL.short).catch((e) => this.log(`WalletConnect: reply failed (${e.message})`));
    if (p.method === 'wc_sessionRequest') {
      const s0 = this.sessions.get(topic);
      if (!s0) return reply(undefined, { code: 6100, message: 'Unknown session' });
      const now0 = Date.now() / 1000;
      if (!(s0.expiry > now0)) {
        await reply(undefined, { code: 6100, message: 'Session expired' });
        return this.forget(topic);
      }
      const rawDl0 = p.params?.request?.expiryTimestamp ?? p.params?.expiryTimestamp;
      if (typeof rawDl0 === 'number' && Number.isFinite(rawDl0) && rawDl0 > 0 && rawDl0 < now0)
        return reply(undefined, { code: 8000, message: 'Request expired' });
      const cached = this.replyCache.get(seenKey);
      if (cached) return reply(cached.result, cached.error);
      if (this.inFlight.has(seenKey)) return;
    } else {
      if (this.seen.has(seenKey)) return;
      if (this.seen.size >= 1024) this.seen.delete(this.seen.values().next().value);
      this.seen.add(seenKey);
    }
    switch (p.method) {
      case 'wc_sessionPropose': {
        const pair = this.pairings.get(topic);
        if (!pair) return;
        if (!(pair.expiry > Date.now() / 1000)) {
          this.pairings.delete(topic);
          this.keys.delete(topic);
          await this.save();
          return;
        }
        if (!isPlainObject(p.params)) return reply(undefined, { code: 5000, message: 'Malformed session proposal' });
        // Scope proposal map key by pairing topic + rpcId so one pairing cannot overwrite another's proposal.
        const propKey = `${topic}:${String(p.id)}`;
        if (this.proposals.has(propKey)) return;
        const peerMeta = isPlainObject(p.params.proposer?.metadata) ? p.params.proposer.metadata : {};
        const cleanPeer = {
          name: typeof peerMeta.name === 'string' ? peerMeta.name.slice(0, 96) : undefined,
          url: typeof peerMeta.url === 'string' ? peerMeta.url.slice(0, 160) : undefined,
        };
        this.proposals.set(propKey, { rpcId: p.id, params: p.params, pairingTopic: topic, peer: cleanPeer });
        const e = isPlainObject(p.params.optionalNamespaces?.eip155) ? p.params.optionalNamespaces.eip155 : {};
        const r = isPlainObject(p.params.requiredNamespaces?.eip155) ? p.params.requiredNamespaces.eip155 : {};
        const rChains = Array.isArray(r.chains) ? r.chains.filter((c) => typeof c === 'string') : [];
        const eChains = Array.isArray(e.chains) ? e.chains.filter((c) => typeof c === 'string') : [];
        Promise.resolve(this.onProposal?.({ id: propKey, peer: cleanPeer, chains: [...rChains, ...eChains] })).catch(() => {});
        return;
      }
      case 'wc_sessionRequest': {
        const s = this.sessions.get(topic);
        if (!s) return reply(undefined, { code: 6100, message: 'Unknown session' });
        // Bounded per-session deduplication by exact request ID (handles out-of-order
        // delivery within the same millisecond without replaying persisted IDs).
        const seenIds = Array.isArray(s.seenIds) ? s.seenIds : [];
        const normId = String(p.id);
        if (seenIds.includes(normId)) return;
        this.inFlight.add(seenKey);
        const cacheAndReply = (result, error) => {
          this.replyCache.set(seenKey, { result, error, replyTag });
          while (this.replyCache.size > 256)
            this.replyCache.delete(this.replyCache.keys().next().value);
          return reply(result, error);
        };
        try {
          seenIds.push(normId);
          if (seenIds.length > 4096) seenIds.splice(0, seenIds.length - 4096);
          s.seenIds = seenIds;
          await this.save();
          if (!isPlainObject(p.params) || !isPlainObject(p.params.request))
            return cacheAndReply(undefined, { code: -32602, message: 'Malformed session request' });
          const { request, chainId } = p.params;
          const now = Date.now() / 1000;
          if (!(s.expiry > now)) {  // sessions are only pruned on load: a long-open tab must check here
            await cacheAndReply(undefined, { code: 6100, message: 'Session expired' });
            return this.forget(topic);
          }
          // sign-client 2.x puts the request's deadline in request.expiryTimestamp (seconds).
          const rawDeadline = request.expiryTimestamp !== undefined ? request.expiryTimestamp : p.params.expiryTimestamp;
          if (rawDeadline !== undefined && rawDeadline !== null) {
            if (typeof rawDeadline !== 'number' || !Number.isFinite(rawDeadline) || rawDeadline <= 0)
              return cacheAndReply(undefined, { code: 8000, message: 'Invalid request expiryTimestamp' });
            if (rawDeadline < now) return cacheAndReply(undefined, { code: 8000, message: 'Request expired' });
          }
          if (typeof chainId !== 'string' || !s.namespaces.eip155.chains.includes(chainId))
            return cacheAndReply(undefined, { code: 5100, message: `Chain ${chainId} is not in this session` });
          if (typeof request.method !== 'string' || !(s.namespaces.eip155.methods ?? []).includes(request.method))  // only what the session granted
            return cacheAndReply(undefined, { code: 5101, message: `${request.method} is not in this session` });
          let out;
          const deadline = (typeof rawDeadline === 'number' && Number.isFinite(rawDeadline) && rawDeadline > 0)
            ? Math.min(s.expiry, rawDeadline) : s.expiry;
          try {
            out = await this.onRequest({ topic, peer: s.peer, address: s.address, deadline, method: request.method, params: request.params, chainId: Number(chainId.split(':')[1]) });
          } catch (err) {
            if (!this.sessions.has(topic)) return;
            return cacheAndReply(undefined, { code: -32603, message: err?.message || 'Internal request handler error' });
          }
          if (!this.sessions.has(topic)) return;
          return cacheAndReply(out?.result, out?.error);
        } finally {
          this.inFlight.delete(seenKey);
        }
      }
      case 'wc_sessionPing':
      case 'wc_pairingPing':
        return reply(true);
      case 'wc_sessionDelete':
        if (!this.sessions.has(topic)) return reply(undefined, { code: 6100, message: 'Unknown session' });
        await reply(true);
        return this.forget(topic);
      case 'wc_pairingDelete':
        if (!this.pairings.has(topic)) return reply(undefined, { code: 6100, message: 'Unknown pairing' });
        await reply(true);
        this.pairings.delete(topic);
        this.keys.delete(topic);
        return this.save();
      default:
        return reply(undefined, { code: -32601, message: `${p.method} is not supported` });
    }
  }

  async pair(uri) {
    const { topic, symKey, expiry } = parsePairingUri(uri);
    if ((await topicOf(symKey)) !== topic) throw new Error('WalletConnect link topic does not match symKey.');
    if (this.sessions.has(topic)) throw new Error('WalletConnect link collides with an active session.');
    this.pairings.set(topic, { symKey, expiry: expiry || Date.now() / 1000 + TTL.short });
    this.keys.set(topic, symKey);
    await this.save();
    await this.subscribe(topic);
  }

  async approve(id, address, chainIds) {
    const prop = this.proposals.get(id);
    if (!prop) throw new Error('No such proposal');
    this.proposals.delete(id);
    const wireId = prop.rpcId;
    let namespaces;
    try {
      namespaces = sessionNamespaces(prop.params, address, chainIds);
    } catch (e) {
      await this.publish(prop.pairingTopic, { id: wireId, jsonrpc: '2.0', error: { code: e.code ?? 5000, message: e.message } }, REJECT_TAG, TTL.short);
      throw e;
    }
    const peerKey = prop.params?.proposer?.publicKey;
    if (typeof peerKey !== 'string' || !/^[0-9a-f]{64}$/i.test(peerKey))
      throw new Error('Proposal missing valid X25519 proposer publicKey');
    const me = await x25519KeyPair();
    const symKey = await deriveSymKey(me.privateKey, peerKey);
    const topic = await topicOf(symKey);
    const expiry = Math.floor(Date.now() / 1000) + SESSION_DAYS * 86400;
    this.keys.set(topic, symKey);
    this.sessions.set(topic, { symKey, peer: prop.peer ?? {}, namespaces, expiry, address });
    await this.save();
    await this.subscribe(topic);
    await this.publish(topic, { id: payloadId(), jsonrpc: '2.0', method: 'wc_sessionSettle',
      params: { relay: { protocol: 'irn' }, namespaces, controller: { publicKey: me.publicKey, metadata: this.metadata }, expiry } },
    TAGS.wc_sessionSettle[0], TTL.short);
    await this.publish(prop.pairingTopic, { id: wireId, jsonrpc: '2.0', result: { relay: { protocol: 'irn' }, responderPublicKey: me.publicKey } },
      TAGS.wc_sessionPropose[1], TTL.short);
    return { topic, namespaces };
  }

  async reject(id, message = 'Rejected in Ironbond') {
    const prop = this.proposals.get(id);
    if (!prop) return;
    this.proposals.delete(id);
    await this.publish(prop.pairingTopic, { id: prop.rpcId, jsonrpc: '2.0', error: { code: 5000, message } }, REJECT_TAG, TTL.short);
  }

  async disconnect(topic) {
    const s = this.sessions.get(topic);
    if (!s) return;
    // Revoke local authorization immediately BEFORE awaiting any network relay call.
    const symKey = s.symKey;
    await this.forget(topic);
    if (symKey) {
      const env = encodeEnvelope(symKey, {
        id: payloadId(), jsonrpc: '2.0', method: 'wc_sessionDelete',
        params: { code: 6000, message: 'Disconnected in Ironbond' },
      });
      await this.relay('irn_publish', { topic, message: env, ttl: TTL.day, tag: TAGS.wc_sessionDelete[0] }).catch(() => {});
    }
  }

  async forget(topic) {
    this.sessions.delete(topic);
    this.keys.delete(topic);
    try { this.onRevoke(topic); } catch { /* ignore */ }
    const prefix = `${topic}:`;
    for (const k of [...this.replyCache.keys()]) if (k.startsWith(prefix)) this.replyCache.delete(k);
    const subId = this.subs.get(topic);
    this.subs.delete(topic);
    await this.save();  // persist revocation immediately before awaiting network unsubscribe
    if (subId !== undefined) await this.relay('irn_unsubscribe', { topic, id: subId }).catch(() => {});
  }
}
