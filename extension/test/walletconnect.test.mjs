// WalletConnect building blocks, against independent references:
// ChaCha20-Poly1305 vs Node's OpenSSL, the session key exchange both ways, the
// envelope format, pairing links, did:key encoding.
//   node extension/test/walletconnect.test.mjs
import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import { open, seal } from '../src/chacha20poly1305.js';
import { base58, decodeEnvelope, deriveSymKey, encodeEnvelope, hex, parsePairingUri, sessionNamespaces, topicOf, unhex, x25519KeyPair } from '../src/walletconnect.js';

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
console.log(`PASS (${n})`);
