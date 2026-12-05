#!/usr/bin/env node
// Adversarial WalletConnect v2 + Protocol Boundary Fuzzer for Ironbond Chrome Extension
//
// Hammers the actual shipping extension/src/walletconnect.js with:
//   - Targeted attacks: prototype pollution (method="toString"/"__proto__"), non-array
//     namespace chains/methods, missing proposer/publicKey, NaN/negative expiryTimestamp
//     bypass, non-object JSON envelopes, cross-topic wc_sessionDelete/wc_pairingDelete,
//     oversized/expired/bad-protocol pairing URIs, malformed base64/tampered AEAD envelopes,
//     unauthorized chains/methods on wc_sessionRequest, and duplicate request replay.
//   - 15,000 randomized hostile pairing URIs, envelopes, proposals, and session requests.
//
// Invariants asserted:
//   1. decodeEnvelope() NEVER throws and ONLY returns plain JSON objects on valid AEAD tags.
//   2. parsePairingUri() NEVER accepts expired, >7d, bad-protocol, or non-64-hex keys/topics.
//   3. sessionNamespaces() NEVER throws uncaught TypeError on malformed/non-array inputs and
//      NEVER grants unsupported namespaces, chains, or methods (e.g. eth_sign).
//   4. WalletConnectWallet.onMessage() NEVER crashes on arbitrary hostile relay payloads,
//      NEVER invokes onRequest() for unauthorized chains/methods, expired sessions,
//      replayed request IDs, or non-numeric/expired expiryTimestamp values, and NEVER lets
//      a pairing-topic message delete a session (or vice versa).
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import {
  SUPPORTED_METHODS,
  WalletConnectWallet,
  decodeEnvelope,
  encodeEnvelope,
  parsePairingUri,
  sessionNamespaces,
} from '../../extension/src/walletconnect.js';

if (!globalThis.crypto) globalThis.crypto = webcrypto;

// Deterministic PRNG (xoshiro128**)
let s0 = 0x9e3779b9, s1 = 0x243f6a88, s2 = 0xb7e15162, s3 = 0xdeadbeef;
function rnd32() {
  const res = Math.imul(s1 * 5, 1) << 7 | (Math.imul(s1 * 5, 1) >>> 25);
  const out = Math.imul(res, 9) >>> 0;
  const t = s1 << 9;
  s2 ^= s0; s3 ^= s1; s1 ^= s2; s0 ^= s3; s2 ^= t;
  s3 = (s3 << 11) | (s3 >>> 21);
  return out >>> 0;
}
const rndInt = (n) => rnd32() % n;
const pick = (arr) => arr[rndInt(arr.length)];

const ADDR = '0x7a16fF8270133F063aAb6C9977183D9e72835428';
const CHAINS = [1, 10, 999, 8453, 42161, 11155111];
const KEY = new Uint8Array(32).map((_, i) => (i * 17 + 5) & 0xff);
const KEY_HEX = Array.from(KEY, (b) => b.toString(16).padStart(2, '0')).join('');
const TOPIC_PAIR = 'aa'.repeat(32);
const TOPIC_SESS = 'bb'.repeat(32);

function makeMemStore() {
  const m = new Map();
  return {
    async get(k) { return m.get(k); },
    async set(k, v) { m.set(k, v); },
  };
}

function makeWallet(onRequest) {
  const sent = [];
  const proposals = [];
  const w = new WalletConnectWallet({
    projectId: 'test',
    metadata: { name: 'Ironbond' },
    store: makeMemStore(),
    onProposal: (p) => proposals.push(p),
    onRequest,
    WebSocketImpl: class FakeWS { send() {} close() {} },
  });
  w.relay = async (method, params) => { sent.push({ method, params }); return 'sub1'; };
  const future = Math.floor(Date.now() / 1000) + 3600;
  w.pairings.set(TOPIC_PAIR, { symKey: KEY, expiry: future });
  w.keys.set(TOPIC_PAIR, KEY);
  w.sessions.set(TOPIC_SESS, {
    symKey: KEY,
    peer: { name: 'HostileDapp' },
    namespaces: { eip155: { chains: ['eip155:1'], methods: ['personal_sign'], events: [], accounts: [`eip155:1:${ADDR}`] } },
    expiry: future,
    address: ADDR,
    seenIds: [],
  });
  w.keys.set(TOPIC_SESS, KEY);
  return { w, sent, proposals };
}

function expectHandledError(fn, label) {
  let threw = false;
  try {
    fn();
  } catch (e) {
    threw = true;
    // Must be an explicit validation Error, NEVER a JS TypeError/RangeError/ReferenceError crash!
    if (e instanceof TypeError || e instanceof RangeError || e instanceof ReferenceError) {
      throw new Error(`CRASH (${e.constructor.name}) on ${label}: ${e.message}`);
    }
  }
  assert.equal(threw, true, `Expected rejection on ${label}`);
}

let targeted = 0;

// ---- 1. Targeted adversarial WalletConnect attacks ----
async function runTargeted() {
  // 1a. Pairing URI attacks
  const now = Math.floor(Date.now() / 1000);
  const badUris = [
    '', null, undefined, 123, {},
    `wc:${'a'.repeat(63)}@2?symKey=${KEY_HEX}`,
    `wc:${'a'.repeat(64)}@1?symKey=${KEY_HEX}`,
    `wc:${'a'.repeat(64)}@2?symKey=${'z'.repeat(64)}`,
    `wc:${'a'.repeat(64)}@2?symKey=${KEY_HEX}&relay-protocol=evil`,
    `wc:${'a'.repeat(64)}@2?symKey=${KEY_HEX}&expiryTimestamp=${now - 10}`,
    `wc:${'a'.repeat(64)}@2?symKey=${KEY_HEX}&expiryTimestamp=${now + 8 * 86400}`,
    `wc:${'a'.repeat(64)}@2?symKey=${KEY_HEX}&expiryTimestamp=NaN`,
    `wc:${'a'.repeat(64)}@2?symKey=${KEY_HEX}&expiryTimestamp=-1`,
    `wc:${'a'.repeat(64)}@2?symKey=${KEY_HEX}&expiryTimestamp=Infinity`,
  ];
  for (const u of badUris) {
    expectHandledError(() => parsePairingUri(u), `bad URI ${String(u)}`);
    targeted++;
  }

  // 1b. Non-object JSON envelopes & tampered AEAD tags
  for (const payload of [null, 42, true, 'hello', [1, 2, 3]]) {
    const env = encodeEnvelope(KEY, payload);
    const dec = decodeEnvelope(KEY, env);
    assert.equal(dec, null, `Non-object JSON envelope ${JSON.stringify(payload)} must return null`);
    targeted++;
  }
  {
    const env = encodeEnvelope(KEY, { id: 1, method: 'wc_sessionPing' });
    const raw = Buffer.from(env, 'base64');
    raw[raw.length - 1] ^= 1;  // flip 1 bit in Poly1305 tag
    assert.equal(decodeEnvelope(KEY, raw.toString('base64')), null, 'Tampered Poly1305 tag must return null');
    assert.equal(decodeEnvelope(KEY, null), null, 'Non-string envelope must return null');
    assert.equal(decodeEnvelope(KEY, { toString: () => 'x' }), null, 'Object envelope must return null');
    targeted += 3;
  }

  // 1c. sessionNamespaces() malformed & non-array inputs (must NEVER throw TypeError!)
  const badProposals = [
    null, undefined, 123, 'str', [],
    { requiredNamespaces: null, optionalNamespaces: null },
    { requiredNamespaces: 'evil' },
    { requiredNamespaces: { solana: { chains: ['solana:1'] } } },
    { requiredNamespaces: { eip155: { chains: 'eip155:1', methods: ['personal_sign'] } } },
    { requiredNamespaces: { eip155: { chains: ['eip155:1'], methods: 'personal_sign' } } },
    { requiredNamespaces: { eip155: { chains: ['eip155:1'], methods: ['eth_sign'] } } },
    { requiredNamespaces: { eip155: { chains: ['eip155:999999'], methods: ['personal_sign'] } } },
    { optionalNamespaces: { eip155: { chains: 12345, methods: { 0: 'personal_sign' } } } },
    { requiredNamespaces: { __proto__: { chains: ['eip155:1'] } } },
  ];
  for (const bp of badProposals) {
    expectHandledError(() => sessionNamespaces(bp, ADDR, CHAINS), `bad proposal ${JSON.stringify(bp)}`);
    targeted++;
  }

  // 1d. Hostile wc_sessionPropose with non-iterable chains / missing proposer
  {
    let reqCalled = 0;
    const { w } = makeWallet(async () => { reqCalled++; return { result: '0x' }; });
    const hostilePropose = encodeEnvelope(KEY, {
      id: 1001,
      jsonrpc: '2.0',
      method: 'wc_sessionPropose',
      params: {
        requiredNamespaces: { eip155: { chains: 12345 } },
        optionalNamespaces: { eip155: { chains: 'not-array' } },
      },
    });
    await w.onMessage(TOPIC_PAIR, hostilePropose);
    assert.equal(reqCalled, 0);
    targeted++;
  }

  // 1e. Prototype-pollution method name ("toString", "constructor", "__proto__")
  {
    let reqCalled = 0;
    const { w } = makeWallet(async () => { reqCalled++; return { result: '0x' }; });
    for (const m of ['toString', 'constructor', '__proto__', 'valueOf']) {
      await w.onMessage(TOPIC_SESS, encodeEnvelope(KEY, { id: 2000 + targeted, jsonrpc: '2.0', method: m, params: {} }));
      targeted++;
    }
    assert.equal(reqCalled, 0);
  }

  // 1f. Malformed expiryTimestamp ("not-a-number", -5, NaN, Infinity) must NEVER bypass expiry check!
  {
    let reqCalled = 0;
    const { w } = makeWallet(async () => { reqCalled++; return { result: '0x' }; });
    for (const badExp of ['not-a-number', -100, 'Infinity', {}, []]) {
      await w.onMessage(TOPIC_SESS, encodeEnvelope(KEY, {
        id: 3000 + targeted,
        jsonrpc: '2.0',
        method: 'wc_sessionRequest',
        params: {
          chainId: 'eip155:1',
          request: { method: 'personal_sign', params: ['0x6869', ADDR], expiryTimestamp: badExp },
        },
      }));
      targeted++;
    }
    assert.equal(reqCalled, 0, 'Malformed expiryTimestamp must never reach onRequest()');
  }

  // 1g. Cross-topic deletion isolation: wc_sessionDelete on pairing topic must NOT delete pairing,
  //     and wc_pairingDelete on session topic must NOT delete session!
  {
    const { w } = makeWallet(async () => ({ result: '0x' }));
    await w.onMessage(TOPIC_PAIR, encodeEnvelope(KEY, { id: 4001, jsonrpc: '2.0', method: 'wc_sessionDelete', params: {} }));
    assert.equal(w.pairings.has(TOPIC_PAIR), true, 'wc_sessionDelete must not delete a pairing topic');
    assert.equal(w.keys.has(TOPIC_PAIR), true, 'wc_sessionDelete must not drop pairing key');
    await w.onMessage(TOPIC_SESS, encodeEnvelope(KEY, { id: 4002, jsonrpc: '2.0', method: 'wc_pairingDelete', params: {} }));
    assert.equal(w.sessions.has(TOPIC_SESS), true, 'wc_pairingDelete must not delete a session topic');
    assert.equal(w.keys.has(TOPIC_SESS), true, 'wc_pairingDelete must not drop session key');
    targeted += 2;
  }

  // 1h. Unauthorized method (eth_sendTransaction when session only granted personal_sign) & chain (eip155:42161)
  {
    let reqCalled = 0;
    const { w } = makeWallet(async () => { reqCalled++; return { result: '0x' }; });
    await w.onMessage(TOPIC_SESS, encodeEnvelope(KEY, {
      id: 5001, jsonrpc: '2.0', method: 'wc_sessionRequest',
      params: { chainId: 'eip155:1', request: { method: 'eth_sendTransaction', params: [{}] } },
    }));
    await w.onMessage(TOPIC_SESS, encodeEnvelope(KEY, {
      id: 5002, jsonrpc: '2.0', method: 'wc_sessionRequest',
      params: { chainId: 'eip155:42161', request: { method: 'personal_sign', params: ['0x6869', ADDR] } },
    }));
    // Replay of valid ID must only execute ONCE
    await w.onMessage(TOPIC_SESS, encodeEnvelope(KEY, {
      id: 5003, jsonrpc: '2.0', method: 'wc_sessionRequest',
      params: { chainId: 'eip155:1', request: { method: 'personal_sign', params: ['0x6869', ADDR] } },
    }));
    await w.onMessage(TOPIC_SESS, encodeEnvelope(KEY, {
      id: 5003, jsonrpc: '2.0', method: 'wc_sessionRequest',
      params: { chainId: 'eip155:1', request: { method: 'personal_sign', params: ['0x6869', ADDR] } },
    }));
    assert.equal(reqCalled, 1, 'Unauthorized method/chain blocked and duplicate ID executed at most once');
    targeted += 3;
  }
}

// ---- 2. Randomized fuzzing (15,000 hostile WC inputs) ----
function randJunk(depth = 0) {
  if (depth > 2) return pick([null, undefined, 0, -1, '0x', 'eip155:1', true, false, 'toString']);
  const k = rndInt(12);
  if (k === 0) return null;
  if (k === 1) return undefined;
  if (k === 2) return rnd32() - 0x7fffffff;
  if (k === 3) return pick(['', 'eip155:1', 'eip155:9999', 'eth_sign', 'personal_sign', '__proto__', 'constructor', 'NaN', '-1']);
  if (k === 4) return pick([true, false]);
  if (k === 5) return [randJunk(depth + 1), randJunk(depth + 1)];
  if (k === 6) return { chains: randJunk(depth + 1), methods: randJunk(depth + 1) };
  if (k === 7) return { eip155: { chains: randJunk(depth + 1), methods: randJunk(depth + 1) } };
  if (k === 8) return { chainId: randJunk(depth + 1), request: { method: randJunk(depth + 1), params: randJunk(depth + 1), expiryTimestamp: randJunk(depth + 1) } };
  if (k === 9) return { requiredNamespaces: randJunk(depth + 1), optionalNamespaces: randJunk(depth + 1), proposer: randJunk(depth + 1) };
  if (k === 10) return {};
  return { [pick(['a', '__proto__', 'toString', 'eip155'])]: randJunk(depth + 1) };
}

async function runRandomized() {
  const N = 15000;
  let accepted = 0, rejected = 0;
  const { w } = makeWallet(async ({ method, chainId }) => {
    // Invariant: onRequest MUST ONLY ever see the session's granted chain & method!
    assert.equal(chainId, 1, `Unauthorized chainId ${chainId} reached onRequest!`);
    assert.equal(method, 'personal_sign', `Unauthorized method ${method} reached onRequest!`);
    accepted++;
    return { result: '0xdead' };
  });

  for (let i = 0; i < N; i++) {
    const mode = i % 4;
    if (mode === 0) {
      // Fuzz parsePairingUri
      const uri = rndInt(3) === 0
        ? `wc:${TOPIC_PAIR}@2?symKey=${KEY_HEX}&relay-protocol=${pick(['irn', 'evil'])}&expiryTimestamp=${pick([Math.floor(Date.now() / 1000) + 60, -1, 'abc', 99999999999])}`
        : randJunk();
      try {
        const parsed = parsePairingUri(uri);
        assert.equal(parsed.topic.length, 64);
        assert.equal(parsed.symKey.length, 32);
        accepted++;
      } catch (e) {
        if (e instanceof TypeError || e instanceof RangeError || e instanceof ReferenceError) throw e;
        rejected++;
      }
    } else if (mode === 1) {
      // Fuzz sessionNamespaces
      const p = randJunk();
      try {
        const ns = sessionNamespaces(p, ADDR, CHAINS);
        assert.ok(ns.eip155.chains.length >= 1);
        for (const m of ns.eip155.methods)
          assert.ok(SUPPORTED_METHODS.includes(m), `Unsupported method ${m} granted!`);
        accepted++;
      } catch (e) {
        if (e instanceof TypeError || e instanceof RangeError || e instanceof ReferenceError) throw e;
        rejected++;
      }
    } else if (mode === 2) {
      // Fuzz decodeEnvelope with random / corrupted base64
      const raw = new Uint8Array(rndInt(80)).map(() => rndInt(256));
      const b64 = Buffer.from(raw).toString('base64');
      const dec = decodeEnvelope(KEY, rndInt(4) === 0 ? randJunk() : b64);
      assert.equal(dec, null);
      rejected++;
    } else {
      // Fuzz WalletConnectWallet.onMessage with hostile encrypted payloads
      const topic = rndInt(2) === 0 ? TOPIC_SESS : TOPIC_PAIR;
      const obj = {
        id: 100000 + i,
        jsonrpc: '2.0',
        method: pick(['wc_sessionRequest', 'wc_sessionPropose', 'wc_sessionPing', 'wc_pairingPing', 'toString', '__proto__', 'unknown']),
        params: randJunk(),
      };
      await w.onMessage(topic, encodeEnvelope(KEY, obj));
    }
  }
  return { N, accepted, rejected };
}

await runTargeted();
const stats = await runRandomized();
console.log(`PASS: ${targeted} targeted WalletConnect attacks + ${stats.N} randomized hostile payloads (${stats.accepted} valid accepted, ${stats.rejected} cleanly rejected, 0 unhandled crashes).`);
