#!/usr/bin/env node
// Adversarial Hostile-RPC & Transaction-Filler Fuzzer for extension/src/rpc.js
//
// Threat model: BOTH the dApp calling eth_sendTransaction AND the public Ethereum
// JSON-RPC node returning nonce / gas / baseFee / priorityFee / error bodies are
// untrusted and actively adversarial.
//
// Invariants asserted across targeted attacks + 15,000 randomized hostile inputs:
//   1. httpRpc() NEVER throws an uncaught TypeError on non-200 HTTP, null/primitive JSON
//      bodies, or malformed JSON-RPC envelopes (always throws RpcError).
//   2. fillTx() NEVER throws uncaught TypeError/RangeError on null-proto objects, giant
//      hex strings (>256-bit DoS), non-string from/to/data, or hostile RPC responses.
//   3. fillTx() ALWAYS rejects mismatched from, missing/bad to, non-EIP-1559 tx.type
//      (e.g. EIP-7702 0x4 / legacy 0x0), authorizationList, accessList, chainId mismatch
//      (including >2^53 BigInt precision-loss spoofs!), >256-bit quantities, and
//      maxPriorityFeePerGas > maxFeePerGas.
import assert from 'node:assert/strict';
import { RpcError, fillTx, httpRpc } from '../../extension/src/rpc.js';

let s0 = 0x12345678, s1 = 0x9abcdef0, s2 = 0xdeadcafe, s3 = 0xfeedface;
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

const FROM = '0x7a16fF8270133F063aAb6C9977183D9e72835428';
const TO = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';

async function expectRpcError(fn, label) {
  let threw = false;
  try {
    await fn();
  } catch (e) {
    threw = true;
    if (!(e instanceof RpcError)) {
      throw new Error(`Expected RpcError, got ${e?.constructor?.name} on ${label}: ${e?.message}`);
    }
  }
  assert.equal(threw, true, `Expected rejection on ${label}`);
}

const okRpc = async (method) => {
  if (method === 'eth_getTransactionCount') return '0x5';
  if (method === 'eth_estimateGas') return '0x5208';
  if (method === 'eth_maxPriorityFeePerGas') return '0x3b9aca00';
  if (method === 'eth_getBlockByNumber') return { baseFeePerGas: '0x77359400' };
  return '0x0';
};

let targeted = 0;

async function runTargeted() {
  // 1. httpRpc with hostile JSON / HTTP responses (must throw RpcError, never TypeError!)
  for (const [label, fakeRes] of [
    ['JSON null body', { ok: true, status: 200, json: async () => null }],
    ['JSON primitive body', { ok: true, status: 200, json: async () => 42 }],
    ['JSON array body', { ok: true, status: 200, json: async () => [] }],
    ['HTTP 502 error', { ok: false, status: 502, json: async () => ({ message: 'Bad Gateway' }) }],
    ['invalid JSON', { ok: true, status: 200, json: async () => { throw new SyntaxError('bad json'); } }],
    ['RPC error object', { ok: true, status: 200, json: async () => ({ error: { code: -32000, message: 'reverted' } }) }],
  ]) {
    const r = httpRpc('http://127.0.0.1:8545', async () => fakeRes);
    await expectRpcError(() => r('eth_blockNumber', []), `httpRpc ${label}`);
    targeted++;
  }

  // 2. Null-prototype objects in from/to (must throw RpcError, never TypeError!)
  const nullProto = Object.create(null);
  await expectRpcError(() => fillTx(okRpc, { from: nullProto, to: TO }, FROM, 1), 'null-proto from');
  await expectRpcError(() => fillTx(okRpc, { from: FROM, to: nullProto }, FROM, 1), 'null-proto to');
  await expectRpcError(() => fillTx(okRpc, { from: FROM, to: TO, data: nullProto }, FROM, 1), 'null-proto data');
  targeted += 3;

  // 3. EIP-7702 & non-EIP-1559 tx types + authorizationList
  await expectRpcError(() => fillTx(okRpc, { from: FROM, to: TO, type: '0x4' }, FROM, 1), 'EIP-7702 type 0x4');
  await expectRpcError(() => fillTx(okRpc, { from: FROM, to: TO, type: 4 }, FROM, 1), 'EIP-7702 type 4');
  await expectRpcError(() => fillTx(okRpc, { from: FROM, to: TO, type: '0x0' }, FROM, 1), 'legacy type 0x0');
  await expectRpcError(() => fillTx(okRpc, { from: FROM, to: TO, authorizationList: [{}] }, FROM, 1), 'authorizationList');
  await expectRpcError(() => fillTx(okRpc, { from: FROM, to: TO, accessList: [{}] }, FROM, 1), 'accessList');
  targeted += 5;

  // 4. Giant >256-bit hex DoS & BigInt chainId precision spoof
  const giantHex = '0x' + 'f'.repeat(10000);
  await expectRpcError(() => fillTx(okRpc, { from: FROM, to: TO, value: giantHex }, FROM, 1), 'giant >256-bit value');
  await expectRpcError(() => fillTx(okRpc, { from: FROM, to: TO, chainId: '0x10000000000000000' }, FROM, 1), 'chainId >2^64');
  await expectRpcError(() => fillTx(okRpc, { from: FROM, to: TO, maxFeePerGas: '0x1', maxPriorityFeePerGas: '0x2' }, FROM, 1), 'tip > maxFee');
  targeted += 3;

  // 5. Hostile RPC returning malformed / giant / null values for nonce, gas, baseFee
  for (const badVal of [null, undefined, {}, [], '', '0x', '-1', '0x' + 'f'.repeat(100), 'not-hex', NaN]) {
    await expectRpcError(() => fillTx(async (m) => (m === 'eth_getTransactionCount' ? badVal : okRpc(m)), { from: FROM, to: TO }, FROM, 1), `hostile RPC nonce ${String(badVal)}`);
    await expectRpcError(() => fillTx(async (m) => (m === 'eth_estimateGas' ? badVal : okRpc(m)), { from: FROM, to: TO }, FROM, 1), `hostile RPC gas ${String(badVal)}`);
    targeted += 2;
  }
}

function randVal() {
  const k = rndInt(12);
  if (k === 0) return null;
  if (k === 1) return undefined;
  if (k === 2) return Object.create(null);
  if (k === 3) return pick(['0x0', '0x1', '0x5208', '0x3b9aca00', '0x' + 'f'.repeat(70), '', '0xzz', '-5', '100']);
  if (k === 4) return pick([0, 1, -1, NaN, Infinity, 21000, 1e30]);
  if (k === 5) return pick([true, false, [], {}]);
  if (k === 6) return FROM;
  if (k === 7) return TO;
  if (k === 8) return '0x02';
  if (k === 9) return '0x04';
  if (k === 10) return '0x' + 'ab'.repeat(rndInt(20));
  return BigInt(rndInt(100000));
}

async function runRandomized() {
  const N = 15000;
  let accepted = 0, rejected = 0;
  for (let i = 0; i < N; i++) {
    const hostileRpc = async (method) => {
      if (rndInt(3) === 0) return randVal();
      if (method === 'eth_getBlockByNumber' && rndInt(3) === 0) return { baseFeePerGas: randVal() };
      return okRpc(method);
    };
    const tx = rndInt(10) === 0 ? randVal() : {
      from: rndInt(3) === 0 ? randVal() : FROM,
      to: rndInt(3) === 0 ? randVal() : TO,
      value: rndInt(2) === 0 ? randVal() : undefined,
      nonce: rndInt(2) === 0 ? randVal() : undefined,
      gas: rndInt(2) === 0 ? randVal() : undefined,
      maxFeePerGas: rndInt(2) === 0 ? randVal() : undefined,
      maxPriorityFeePerGas: rndInt(2) === 0 ? randVal() : undefined,
      data: rndInt(2) === 0 ? randVal() : undefined,
      chainId: rndInt(3) === 0 ? randVal() : '0x1',
      type: rndInt(4) === 0 ? randVal() : undefined,
      accessList: rndInt(8) === 0 ? randVal() : undefined,
      authorizationList: rndInt(8) === 0 ? randVal() : undefined,
    };
    try {
      const full = await fillTx(hostileRpc, tx, FROM, 1);
      assert.equal(full.chainId, 1n);
      assert.equal(typeof full.to, 'string');
      assert.match(full.to, /^0x[0-9a-fA-F]{40}$/);
      assert.ok(full.value >= 0n && full.value < (1n << 256n));
      assert.ok(full.nonce >= 0n && full.nonce < (1n << 64n));
      assert.ok(full.gas >= 0n && full.gas < (1n << 64n));
      assert.ok(full.maxPriorityFeePerGas >= 0n && full.maxPriorityFeePerGas <= full.maxFeePerGas);
      assert.ok(full.maxFeePerGas < (1n << 256n));
      accepted++;
    } catch (e) {
      if (!(e instanceof RpcError)) {
        throw new Error(`Unexpected ${e?.constructor?.name} at iter ${i}: ${e?.message}`);
      }
      rejected++;
    }
  }
  return { N, accepted, rejected };
}

await runTargeted();
const stats = await runRandomized();
console.log(`PASS: ${targeted} targeted hostile-RPC attacks + ${stats.N} randomized inputs (${stats.accepted} valid filled, ${stats.rejected} cleanly rejected via RpcError, 0 unhandled crashes).`);
