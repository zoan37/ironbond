// Node test: filling eth_sendTransaction params from a (fake) chain RPC.
//   node extension/test/rpc.test.mjs
import assert from 'node:assert/strict';
import { RpcError, fillTx, httpRpc } from '../src/rpc.js';
import { unsignedTx } from '../src/requests.js';

const ME = '0x9858EfFD232B4033E47d90003D41EC34EcaEda94';
const TO = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const calls = [];
const fake = async (method, params) => {
  calls.push(method);
  return { eth_getTransactionCount: '0x7', eth_estimateGas: '0x5208', eth_maxPriorityFeePerGas: '0x59682f00',
    eth_getBlockByNumber: { baseFeePerGas: '0x3b9aca00' } }[method];
};

let n = 0;
const ok = (msg) => { n++; console.log('ok    ' + msg); };

const tx = await fillTx(fake, { from: ME.toLowerCase(), to: TO, value: '0xb1a2bc2ec50000' }, ME, 1);
assert.deepEqual(tx, { chainId: 1n, to: TO, value: 50000000000000000n, data: '0x', nonce: 7n, gas: 25200n,
  maxPriorityFeePerGas: 1500000000n, maxFeePerGas: 3500000000n });
ok('missing nonce, gas (+20%) and fees come from the RPC');

calls.length = 0;
const given = await fillTx(fake, { from: ME, to: TO, nonce: '0x1', gas: '0x5208', maxFeePerGas: '0x10', maxPriorityFeePerGas: '0x1', data: '0xab' }, ME, 8453);
assert.equal(calls.length, 0);
assert.equal(given.gas, 21000n);
assert.equal(Buffer.from(unsignedTx(given)).toString('hex').slice(0, 2), '02');
ok('fields the dapp gave are kept, with no RPC calls');

for (const [bad, why] of [
  [{ from: TO, to: TO }, 'other account'],
  [{ from: ME, data: '0x6000' }, 'contract deployment'],
  [{ from: ME, to: TO, accessList: [{ address: TO, storageKeys: [] }] }, 'access list'],
  [{ from: ME, to: TO, chainId: '0x2105' }, 'chain mismatch'],
  [{ from: ME, to: TO, maxFeePerGas: '0x1', maxPriorityFeePerGas: '0x2' }, 'tip above max fee'],
]) {
  await assert.rejects(fillTx(fake, bad, ME, 1), RpcError);
  ok(`refused: ${why}`);
}

const http = httpRpc('https://rpc.invalid', async (_url, init) => ({ json: async () => (JSON.parse(init.body).method === 'boom'
  ? { error: { code: -32000, message: 'nope' } } : { result: '0x1' }) }));
assert.equal(await http('eth_blockNumber'), '0x1');
await assert.rejects(http('boom'), (e) => e instanceof RpcError && e.code === -32000);
ok('JSON-RPC errors become RpcError with the node\'s code');
console.log(`PASS (${n})`);
