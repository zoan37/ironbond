// Node test: filling eth_sendTransaction params from a (fake) chain RPC.
//   node extension/test/rpc.test.mjs
import assert from 'node:assert/strict';
import { RpcError, fillTx, httpRpc } from '../src/rpc.js';
import { codeWarning, unsignedTx } from '../src/requests.js';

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
// Account code warning (EIP-7702 delegation, as on the public test account on mainnet).
const A = '0x9858EfFD232B4033E47d90003D41EC34EcaEda94';
const w = codeWarning('0xef01008a67b5020ee254ef48e3b6a04927f39baf7e408a', A, 'Ethereum');
assert.ok(w.includes('EIP-7702') && w.includes('0x8a67b5020ee254ef48e3b6a04927f39baf7e408a') && w.includes(A));
ok('EIP-7702 delegation: warning names the delegate contract');
assert.equal(codeWarning('0x', A, 'Ethereum'), null);
assert.equal(codeWarning(undefined, A, 'Ethereum'), null);
ok('plain account: no warning');
assert.ok(codeWarning('0x6080604052', A, 'Base').includes('contract code'));
assert.ok(codeWarning('0xEF01008A67B5020EE254EF48E3B6A04927F39BAF7E408A', A, 'Ethereum').includes('EIP-7702'));
ok('other contract code warned too; hex case does not matter');
console.log(`PASS (${n})`);
