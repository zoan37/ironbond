// WalletConnect building blocks, against independent references:
// ChaCha20-Poly1305 vs Node's OpenSSL, the session key exchange both ways, the
// envelope format, pairing links, did:key encoding.
//   node extension/test/walletconnect.test.mjs
import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import { open, seal } from '../src/chacha20poly1305.js';
import { WalletConnectWallet, base58, decodeEnvelope, deriveSymKey, encodeEnvelope, hex, parsePairingUri, sessionNamespaces, topicOf, unhex, x25519KeyPair } from '../src/walletconnect.js';

let n = 0;
const ok = (m) => { n++; console.log('ok    ' + m); };

// ChaCha20-Poly1305 vs OpenSSL, lengths around block and Poly1305 boundaries, with and without AAD.
for (const len of [0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 1000, 4097]) {
  for (const aadLen of [0, 12]) {
    const key = nodeCrypto.randomBytes(32), iv = nodeCrypto.randomBytes(12), pt = nodeCrypto.randomBytes(len), aad = nodeCrypto.randomBytes(aadLen);
    const c = nodeCrypto.createCipheriv('chacha20-poly1305', key, iv, { authTagLength: 16 });
    if (aadLen) c.setAAD(aad, { plaintextLength: len });
    const want = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
    const got = seal(new Uint8Array(key), new Uint8Array(iv), new Uint8Array(pt), new Uint8Array(aad));
    assert.equal(hex(got), want.toString('hex'), `seal len ${len} aad ${aadLen}`);
    assert.equal(hex(open(new Uint8Array(key), new Uint8Array(iv), got, new Uint8Array(aad))), pt.toString('hex'));
    const bad = Uint8Array.from(got);
    bad[bad.length - 1] ^= 1;
    assert.equal(open(new Uint8Array(key), new Uint8Array(iv), bad, new Uint8Array(aad)), null);
  }
}
ok('ChaCha20-Poly1305 matches OpenSSL (12 lengths x AAD on/off); tampered tags rejected');

// Both sides of the X25519 + HKDF exchange get the same key and topic.
const a = await x25519KeyPair(), b = await x25519KeyPair();
const ka = await deriveSymKey(a.privateKey, b.publicKey), kb = await deriveSymKey(b.privateKey, a.publicKey);
assert.equal(hex(ka), hex(kb));
assert.equal(await topicOf(ka), nodeCrypto.createHash('sha256').update(ka).digest('hex'));
ok('session key: X25519 + HKDF-SHA256 agrees both ways; topic = SHA-256(key)');

// HKDF with no salt/info = RFC 5869 extract-then-expand with a zero salt (as WalletConnect's stablelib).
const shared = nodeCrypto.randomBytes(32);
const viaNode = Buffer.from(nodeCrypto.hkdfSync('sha256', shared, Buffer.alloc(32), Buffer.alloc(0), 32));
const ikm = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
const viaWeb = Buffer.from(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new Uint8Array(0) }, ikm, 256));
assert.equal(viaWeb.toString('hex'), viaNode.toString('hex'));
ok('HKDF with an empty salt equals a 32-byte zero salt');

// Envelope: type 0, nonce, ciphertext; round trip and rejection of a wrong key.
const key = crypto.getRandomValues(new Uint8Array(32));
const env = encodeEnvelope(key, { id: 1, jsonrpc: '2.0', method: 'wc_sessionPing', params: {} });
const raw = Buffer.from(env, 'base64');
assert.equal(raw[0], 0);
assert.deepEqual(decodeEnvelope(key, env), { id: 1, jsonrpc: '2.0', method: 'wc_sessionPing', params: {} });
assert.equal(decodeEnvelope(crypto.getRandomValues(new Uint8Array(32)), env), null);
assert.equal(decodeEnvelope(key, 'not base64!'), null);
ok('envelope round trip; wrong key or garbage gives null');

// Pairing links.
const t = 'ab'.repeat(32), k = 'cd'.repeat(32);
const p = parsePairingUri(`wc:${t}@2?expiryTimestamp=${Math.floor(Date.now() / 1000) + 300}&relay-protocol=irn&symKey=${k}`);
assert.equal(p.topic, t);
assert.equal(hex(p.symKey), k);
assert.throws(() => parsePairingUri(`wc:${t}@1?bridge=x&key=${k}`));
assert.throws(() => parsePairingUri(`wc:${t}@2?relay-protocol=irn&symKey=12`));
assert.throws(() => parsePairingUri(`wc:${t}@2?expiryTimestamp=1000&relay-protocol=irn&symKey=${k}`));
ok('pairing links parsed; v1, short keys and expired links refused');

// did:key: multicodec ed25519 (0xed 0x01) + base58btc -> "z6Mk..." for every key.
assert.equal(base58(unhex('0000ff')), '115Q');  // 255 = 4*58 + 23 -> '5' 'Q', two leading zero bytes -> '11'
assert.ok(base58(Uint8Array.of(0xed, 0x01, ...nodeCrypto.randomBytes(32))).startsWith('6Mk'));
ok('base58btc (leading zeros) and did:key prefix');

// Namespaces: offer our chains/methods; refuse what we can't do.
const prop = { requiredNamespaces: { eip155: { chains: ['eip155:1'], methods: ['eth_sendTransaction', 'personal_sign'], events: ['chainChanged'] } },
  optionalNamespaces: { eip155: { chains: ['eip155:1', 'eip155:8453', 'eip155:56'], methods: ['eth_signTypedData', 'eth_sign', 'wallet_watchAsset'], events: [] } } };
const ns = sessionNamespaces(prop, '0xabc', [1, 10, 8453]);
assert.deepEqual(ns.eip155.chains, ['eip155:1', 'eip155:8453']);
assert.deepEqual(ns.eip155.accounts, ['eip155:1:0xabc', 'eip155:8453:0xabc']);
assert.ok(ns.eip155.methods.includes('eth_signTypedData') && !ns.eip155.methods.includes('eth_sign'));
assert.throws(() => sessionNamespaces({ requiredNamespaces: { eip155: { chains: ['eip155:56'], methods: [] } } }, '0xabc', [1]), /Unsupported chains/);
assert.throws(() => sessionNamespaces({ requiredNamespaces: { eip155: { chains: ['eip155:1'], methods: ['eth_sign'] } } }, '0xabc', [1]), /Unsupported methods/);
assert.throws(() => sessionNamespaces({ requiredNamespaces: { solana: { chains: ['solana:x'] } } }, '0xabc', [1]), /namespace/);
ok('session namespaces: shared chains/methods offered; eth_sign never; unsupported required parts refused');
// Incoming requests: only the session's own methods, only while it and the request are live.
{
  const mem = new Map();
  const asked = [], replies = [];
  const w = new WalletConnectWallet({ projectId: 'x', metadata: {}, store: { get: async (k) => mem.get(k), set: async (k, v) => mem.set(k, v) },
    onRequest: async (r) => { asked.push(r.method); return { result: '0xok' }; } });
  w.publish = async (topic, payload) => replies.push({ topic, ...payload });
  const key = crypto.getRandomValues(new Uint8Array(32)), topic = await topicOf(key);
  const now = Math.floor(Date.now() / 1000);
  const addSession = (methods, expiry) => {
    w.keys.set(topic, key);
    w.sessions.set(topic, { symKey: key, peer: { name: 'Peer' }, expiry, address: '0xabc',
      namespaces: { eip155: { chains: ['eip155:1'], methods, events: [], accounts: ['eip155:1:0xabc'] } } });
  };
  let id = Date.now() * 1000;
  const send = (method, extra = {}) => w.onMessage(topic, encodeEnvelope(key, { id: ++id, jsonrpc: '2.0', method: 'wc_sessionRequest',
    params: { chainId: 'eip155:1', request: { method, params: [], ...extra } } }));
  const last = () => replies[replies.length - 1];

  addSession(['eth_accounts', 'personal_sign'], now + 3600);
  await send('personal_sign');
  assert.deepEqual(asked, ['personal_sign']);
  assert.equal(last().result, '0xok');
  await send('eth_signTypedData_v4');
  assert.equal(last().error?.code, 5101);
  assert.deepEqual(asked, ['personal_sign'], 'a method the session did not grant never reaches the device');
  ok('requests for methods outside the session are refused (5101) before the device sees them');

  await send('personal_sign', { expiryTimestamp: now - 10 });
  assert.equal(last().error?.code, 8000);
  await send('personal_sign', { expiryTimestamp: now + 300 });
  assert.equal(last().result, '0xok');
  assert.equal(asked.length, 2);
  ok('expired requests are refused (8000); live ones go through');

  w.sessions.get(topic).expiry = now - 1;  // the tab stayed open past the session's end
  await send('personal_sign');
  assert.equal(last().error?.code, 6100);
  assert.equal(asked.length, 2);
  assert.ok(!w.sessions.has(topic) && !w.keys.has(topic), 'expired session and its key are dropped');
  ok('an expired session is refused (6100) and forgotten, even with the tab still open');

  // Round 11: transient reply publish failure is safely retried on redelivery without re-executing onRequest.
  addSession(['personal_sign'], now + 3600);
  const dupId = ++id;
  let failOnce = true;
  const origPub = w.publish;
  w.publish = async (t2, payload) => {
    if (failOnce) { failOnce = false; throw new Error('transient relay error'); }
    return origPub(t2, payload);
  };
  const env = encodeEnvelope(key, { id: dupId, jsonrpc: '2.0', method: 'wc_sessionRequest',
    params: { chainId: 'eip155:1', request: { method: 'personal_sign', params: [] } } });
  const beforeAsked = asked.length;
  const beforeReplies = replies.length;
  await w.onMessage(topic, env);
  assert.equal(asked.length, beforeAsked + 1);
  assert.equal(replies.length, beforeReplies);
  await w.onMessage(topic, env);  // relay redelivery
  assert.equal(asked.length, beforeAsked + 1, 'redelivered request MUST NOT re-execute or re-sign');
  assert.equal(replies.length, beforeReplies + 1, 'cached terminal reply is resent on redelivery');
  assert.equal(last().result, '0xok');
  ok('transient relay publish failure replays cached terminal result without re-signing');

  // Round 11: stop() cancels pending reconnect timers so no ghost socket opens later.
  let wsCreated = 0;
  class FakeWS {
    constructor() {
      wsCreated++;
      this.closed = false;
      setTimeout(() => { if (!this.closed) this.onopen?.(); }, 5);
    }
    close() { this.closed = true; this.onclose?.(); }
    send() {}
  }
  const w2 = new WalletConnectWallet({
    projectId: 'x', metadata: {}, WebSocketImpl: FakeWS,
    store: { get: async () => ({}), set: async () => {} },
  });
  w2.backoff = 20;
  await w2.start();
  assert.equal(wsCreated, 1);
  w2.ws.onclose();  // schedules reconnect timer in 20ms
  w2.stop();        // must cancel timer and prevent any further socket creation
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(wsCreated, 1, 'stopped WalletConnect instance must never open a reconnect socket');
  ok('stop() cancels reconnect timers and prevents zombie sockets');
}
console.log(`PASS (${n})`);
