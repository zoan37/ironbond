// Node test: filling eth_sendTransaction params from a (fake) chain RPC.
//   node extension/test/rpc.test.mjs
import assert from 'node:assert/strict';
import { RpcError, fillTx, httpRpc } from '../src/rpc.js';
import { Refused, codeWarning, genericTypedDataToRequest, permitTypedDataToRequest, personalSignToRequest, seaportTypedDataToRequest, unsignedTx } from '../src/requests.js';
import { hashTypedData } from '../src/eip712.js';
import {
  btcSegwitOf, btcTaprootOf, dogeAddressOf, ethChecksumAddressOf,
  isValidSolAddress, isValidXmrAddress, pqAddressOf,
} from '../src/addresses.js';
import { mulG, serialize33 } from '../src/secp256k1.js';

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
  [{ from: ME, to: TO, data: '0xaa', input: '0xbb' }, 'conflicting data and input'],
  [{ from: ME, to: TO, gas: '0x5208', gasLimit: '0x6000' }, 'conflicting gas and gasLimit'],
  [{ from: ME, to: TO, gasPrice: '0x3b9aca00' }, 'legacy gasPrice'],
  [{ from: ME, to: TO, maxFeePerGas: '0x10', maxPriorityFeePerGas: '0x1', maxFeePerBlobGas: '0x1' }, 'EIP-4844 maxFeePerBlobGas'],
  [{ from: ME, to: TO, maxFeePerGas: '0x10', maxPriorityFeePerGas: '0x1', blobVersionedHashes: ['0x' + '01'.repeat(32)] }, 'EIP-4844 blobVersionedHashes'],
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

// Round 11: strict EIP-712 type & domain schema checks for Permit, Permit2, and Seaport.
const goodPermit = {
  domain: { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' },
  types: {
    EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }],
    Permit: [{ name: 'owner', type: 'address' }, { name: 'spender', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }],
  },
  primaryType: 'Permit',
  message: { owner: ME, spender: TO, value: '100', nonce: '0', deadline: '1760540400' },
};
assert.ok(permitTypedDataToRequest(goodPermit, ME));
assert.throws(() => permitTypedDataToRequest({
  ...goodPermit,
  types: { ...goodPermit.types, Permit: goodPermit.types.Permit.map((f) => f.name === 'value' ? { name: 'value', type: 'uint128' } : f) },
}, ME), Refused);
assert.throws(() => permitTypedDataToRequest({
  ...goodPermit,
  domain: { ...goodPermit.domain, salt: '0x' + '11'.repeat(32) },
}, ME), Refused);
const goodSeaport = {
  domain: { name: 'Seaport', version: '1.6', chainId: 1, verifyingContract: '0x0000000000000068F116a894984e2DB1123eB395' },
  types: {
    EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }],
    OrderComponents: [
      { name: 'offerer', type: 'address' }, { name: 'zone', type: 'address' }, { name: 'offer', type: 'OfferItem[]' },
      { name: 'consideration', type: 'ConsiderationItem[]' }, { name: 'orderType', type: 'uint8' },
      { name: 'startTime', type: 'uint256' }, { name: 'endTime', type: 'uint256' }, { name: 'zoneHash', type: 'bytes32' },
      { name: 'salt', type: 'uint256' }, { name: 'conduitKey', type: 'bytes32' }, { name: 'counter', type: 'uint256' },
    ],
    OfferItem: [
      { name: 'itemType', type: 'uint8' }, { name: 'token', type: 'address' }, { name: 'identifierOrCriteria', type: 'uint256' },
      { name: 'startAmount', type: 'uint256' }, { name: 'endAmount', type: 'uint256' },
    ],
    ConsiderationItem: [
      { name: 'itemType', type: 'uint8' }, { name: 'token', type: 'address' }, { name: 'identifierOrCriteria', type: 'uint256' },
      { name: 'startAmount', type: 'uint256' }, { name: 'endAmount', type: 'uint256' }, { name: 'recipient', type: 'address' },
    ],
  },
  primaryType: 'OrderComponents',
  message: {
    offerer: ME, zone: '0x' + '00'.repeat(20),
    offer: [{ itemType: 2, token: TO, identifierOrCriteria: '1', startAmount: '1', endAmount: '1' }],
    consideration: [{ itemType: 0, token: '0x' + '00'.repeat(20), identifierOrCriteria: '0', startAmount: '100', endAmount: '100', recipient: ME }],
    orderType: 0, startTime: '1700000000', endTime: '1700086400', zoneHash: '0x' + '00'.repeat(32),
    salt: '1', conduitKey: '0x' + '00'.repeat(32), counter: '0',
  },
};
assert.ok(seaportTypedDataToRequest(goodSeaport, ME));
assert.throws(() => seaportTypedDataToRequest({
  ...goodSeaport,
  types: { ...goodSeaport.types, OrderComponents: goodSeaport.types.OrderComponents.map((f) => f.name === 'startTime' ? { name: 'startTime', type: 'uint64' } : f) },
}, ME), Refused);
ok('Permit & Seaport reject altered EIP-712 field types and unexpected domain fields');

// Safe Generic EIP-712 Clear-Signer (Scalar-Only Fallback)
const goodGeneric = {
  types: {
    EIP712Domain: [
      { name: 'name', type: 'string' },
      { name: 'version', type: 'string' },
      { name: 'chainId', type: 'uint256' },
      { name: 'verifyingContract', type: 'address' },
    ],
    SnapshotVote: [
      { name: 'voter', type: 'address' },
      { name: 'proposal', type: 'string' },
      { name: 'choice', type: 'uint8' },
      { name: 'delta', type: 'int8' },
      { name: 'active', type: 'bool' },
    ],
  },
  primaryType: 'SnapshotVote',
  domain: { name: 'Snapshot', version: '1', chainId: 1, verifyingContract: TO },
  message: { voter: ME, proposal: 'Approve #42', choice: 3, delta: -128, active: true },
};
assert.ok(genericTypedDataToRequest(goodGeneric, ME));
// Hard refusal of opaque bytes, bytes32, arrays, nested structs, domain salt, third-party addresses,
// leading-zero uint08, >64-bit uint256, decorated hex hashes, and denylisted types
assert.throws(() => genericTypedDataToRequest({
  ...goodGeneric,
  types: { ...goodGeneric.types, SnapshotVote: [{ name: 'data', type: 'bytes' }] },
  message: { data: '0x1234' },
}, ME), Refused);
assert.throws(() => genericTypedDataToRequest({
  ...goodGeneric,
  types: { ...goodGeneric.types, SnapshotVote: [{ name: 'digest', type: 'bytes32' }] },
  message: { digest: '0x' + '11'.repeat(32) },
}, ME), Refused);
assert.throws(() => genericTypedDataToRequest({
  ...goodGeneric,
  domain: { ...goodGeneric.domain, salt: '0x' + '22'.repeat(32) },
}, ME), Refused);
assert.throws(() => genericTypedDataToRequest({
  ...goodGeneric,
  message: { ...goodGeneric.message, voter: TO },
}, ME), Refused);
assert.throws(() => genericTypedDataToRequest({
  ...goodGeneric,
  types: { ...goodGeneric.types, SnapshotVote: [{ name: 'n', type: 'uint08' }] },
  message: { n: 1 },
}, ME), Refused);
assert.throws(() => genericTypedDataToRequest({
  ...goodGeneric,
  types: { ...goodGeneric.types, SnapshotVote: [{ name: 'big', type: 'uint256' }] },
  message: { big: (1n << 64n).toString() },
}, ME), Refused);
assert.throws(() => genericTypedDataToRequest({
  ...goodGeneric,
  message: { ...goodGeneric.message, proposal: 'hash: 0x' + 'ab'.repeat(16) },
}, ME), Refused);
for (const badType of ['Permit', 'PermitSingle', 'OrderComponents', 'SafeTx', 'Agent', 'HyperliquidOrder',
                       'ForwardRequest', 'DelegationWithSig', 'Authorization', 'OtcOrder', 'OrderRFQ', 'uint256']) {
  assert.throws(() => genericTypedDataToRequest({
    ...goodGeneric,
    primaryType: badType,
    types: { EIP712Domain: goodGeneric.types.EIP712Domain, [badType]: [{ name: 'ok', type: 'bool' }] },
    message: { ok: true },
  }, ME), Refused);
}
ok('Generic EIP-712 accepts flat scalar schemas and refuses bytes/salt/3p-addr/uint08/>64b/hex/denylist');

// Multi-chain receive address verification (Round 4: strict curve point + checksum checks)
{
  const g1 = serialize33(mulG(1n));
  assert.equal(ethChecksumAddressOf(g1), '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf');
  assert.equal(await btcSegwitOf(g1), 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
  assert.ok((await dogeAddressOf(g1))?.startsWith('D'));
  assert.ok(btcTaprootOf(g1.slice(1))?.startsWith('bc1p'));
  // Off-curve / bad-prefix / out-of-field pubkeys MUST return null (never silently hashed!)
  const offCurve = new Uint8Array(33);
  offCurve[0] = 2;
  offCurve[32] = 5;  // x = 5 has no square root for x^3 + 7 mod P
  assert.equal(ethChecksumAddressOf(offCurve), null);
  assert.equal(await btcSegwitOf(offCurve), null);
  assert.equal(await dogeAddressOf(offCurve), null);
  assert.equal(btcTaprootOf(offCurve.slice(1)), null);
  const badPrefix = new Uint8Array(g1);
  badPrefix[0] = 4;
  assert.equal(await btcSegwitOf(badPrefix), null);
  assert.equal(await dogeAddressOf(badPrefix), null);
  // Solana & Monero & PQ checks
  assert.equal(isValidSolAddress('11111111111111111111111111111111'), true);
  assert.equal(isValidSolAddress('not-a-valid-sol-addr-0OIl'), false);
  assert.equal(isValidXmrAddress('44jKQv6ZKMd5' + '1'.repeat(83)), false);  // bad checksum
  assert.ok(pqAddressOf(1, new Uint8Array(32).fill(0x42))?.startsWith('ibpq1p'));
  assert.ok(pqAddressOf(2, new Uint8Array(32).fill(0x42))?.startsWith('ibpq1z'));
  assert.equal(pqAddressOf(3, new Uint8Array(32)), null);
}
ok('Multi-chain receive address verifiers accept valid keys/checksums and reject off-curve/malformed inputs');

// Round 5 regressions: EIP712Domain: [] preserved (not overwritten), SIWE scheme+port checked
{
  const tdEmptyDomain = {
    types: { EIP712Domain: [], Ping: [{ name: 'n', type: 'uint256' }] },
    primaryType: 'Ping',
    domain: { name: 'IgnoredWhenDomainTypeEmpty' },
    message: { n: '1' },
  };
  const h1 = hashTypedData(tdEmptyDomain);
  const h2 = hashTypedData({ ...tdEmptyDomain, domain: { name: 'DifferentName' } });
  assert.deepEqual(h1, h2, 'explicit empty EIP712Domain must not synthesize domain fields');

  const siweMsg = [
    'app.example.com wants you to sign in with your Ethereum account:',
    ME,
    '',
    'Sign in to Example',
    '',
    'URI: https://app.example.com/login',
    'Version: 1',
    'Chain ID: 1',
    'Nonce: 12345678',
    'Issued At: 2026-12-11T00:00:00Z',
  ].join('\n');
  const siweHex = '0x' + Buffer.from(siweMsg, 'utf8').toString('hex');
  assert.throws(() => personalSignToRequest(siweHex, 'http://app.example.com'), Refused, 'http vs https scheme mismatch must refuse');
  assert.throws(() => personalSignToRequest(siweHex, 'https://app.example.com:8443'), Refused, 'port mismatch must refuse');
  const reqOk = personalSignToRequest(siweHex, 'https://app.example.com');
  assert.ok(reqOk && reqOk.payload.length > 0);
}
ok('Round 5 regressions: empty EIP712Domain preserved and SIWE enforces scheme/host/port');
console.log(`PASS (${n})`);
