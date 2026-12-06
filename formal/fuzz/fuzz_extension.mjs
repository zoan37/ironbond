#!/usr/bin/env node
// Adversarial Chrome Extension JS dApp fuzzer.
//
// Hammers the ACTUAL shipping Chrome Extension modules (extension/src/requests.js,
// eip712.js, proto.js) with 25,000+ hostile / mutated dApp JSON-RPC payloads:
//   - SIWE phishing URL tricks (userinfo @, subdomain tricks, ports, paths, RTL)
//   - Prototype-pollution keys (__proto__, constructor, toString)
//   - JS Number precision bombs (2^53+1, Infinity, NaN, negative, 2^256)
//   - Hyperliquid L1 Exchange bypasses, extra/reordered EIP-712 fields
//   - Permit / Permit2 wrong-owner, wrong-verifyingContract, overflow values
//   - Seaport 1.6 wrong-offerer, wrong-contract, >2 offer / >4 consid items
//   - EIP-1559 malformed hex, wrong `to` length, negative values
//
// Asserts strict fail-closed Refused invariants and zero unexpected crashes.
import assert from 'node:assert/strict';
import { hashTypedData, personalDigest } from '../../extension/src/eip712.js';
import {
  Refused,
  hlTypedDataToRequest,
  permitTypedDataToRequest,
  seaportTypedDataToRequest,
  unsignedTx,
  personalSignToRequest,
} from '../../extension/src/requests.js';

const ACCOUNT = '0x9858EfFD232B4033E47d90003D41EC34EcaEda94';
const OTHER = '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045';
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const SEAPORT = '0x0000000000000068f116a894984e2db1123eb395';
const USDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';

// Deterministic xorshift64* PRNG so every failure is 100% reproducible.
let rngState = 0x20261205CAFEBABEn;
function nextU32() {
  rngState ^= rngState >> 12n;
  rngState ^= (rngState << 25n) & 0xFFFFFFFFFFFFFFFFn;
  rngState ^= rngState >> 27n;
  return Number(((rngState * 0x2545F4914F6CDD1Dn) >> 32n) & 0xFFFFFFFFn);
}
const pick = (arr) => arr[nextU32() % arr.length];

const HOSTILE_VALS = [
  0, -1, -999999, 1.5, NaN, Infinity, -Infinity,
  Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER + 2, 1e25,
  '', '0x', '0x0', '0x123', '0xzz', '-1', '1e18', '9999999999999999999999999999999999999999999999999999999999999999999999999999999',
  '18446744073709551616', // 2^64
  '115792089237316195423570985008687907853269984665640564039457584007913129639936', // 2^256
  null, undefined, true, false, [], {}, { toString: () => '1' },
  '__proto__', 'constructor', 'prototype',
  'hello\x00world', 'app.uniswap.org\u202emock.evil', '0x' + 'aa'.repeat(19), '0x' + 'aa'.repeat(21),
];

function expectRefused(fn, label) {
  let threw = false;
  try {
    fn();
  } catch (e) {
    threw = true;
    assert.ok(e instanceof Refused, `${label}: expected Refused, got ${e?.constructor?.name}: ${e?.message}`);
  }
  assert.ok(threw, `${label}: MUST refuse hostile payload!`);
}

// 1. Targeted SIWE phishing & URL parser edge-case suite
let checks = 0;
const siweAttacks = [
  ['app.uniswap.org', 'https://evil.com'],
  ['app.uniswap.org', 'https://app.uniswap.org.evil.com'],
  ['app.uniswap.org', 'https://evil.com/app.uniswap.org'],
  ['app.uniswap.org', 'https://app.uniswap.org@evil.com'],
  ['evil.com@app.uniswap.org', 'https://evil.com'],
  ['app.uniswap.org:443', 'https://app.uniswap.org:8443'],
  ['app.uniswap.org', ''],
  ['app.uniswap.org', null],
  ['app.uniswap.org', undefined],
  ['app.uniswap.org\u202eevil.com', 'https://app.uniswap.org'],
];
for (const [dom, origin] of siweAttacks) {
  const msg = `${dom} wants you to sign in with your Ethereum account:\n${ACCOUNT}\n\nURI: https://${dom}\nVersion: 1\nChain ID: 1\nNonce: 12345678\nIssued At: 2026-12-05T00:00:00Z`;
  expectRefused(() => personalSignToRequest(msg, origin), `SIWE phish dom=${dom} origin=${origin}`);
  checks++;
}

// 2. Targeted Hyperliquid L1 Exchange & schema-tampering refusals
expectRefused(() => hlTypedDataToRequest({
  domain: { name: 'Exchange', version: '1', chainId: 1337, verifyingContract: '0x0000000000000000000000000000000000000000' },
  types: { Agent: [{ name: 'source', type: 'string' }, { name: 'connectionId', type: 'bytes32' }] },
  primaryType: 'Agent',
  message: { source: 'a', connectionId: '0x' + '11'.repeat(32) },
}), 'HL Exchange L1');
checks++;

// 3. Targeted prototype pollution, unsafe numbers & Hyperliquid strict domain/type/bool checks
for (const bad of [Number.MAX_SAFE_INTEGER + 2, -1, 1.5, NaN, '18446744073709551616', '-5', 'notanumber']) {
  expectRefused(() => hlTypedDataToRequest({
    domain: {
      name: 'HyperliquidSignTransaction', version: '1', chainId: bad,
      verifyingContract: '0x0000000000000000000000000000000000000000',
    },
    types: { 'HyperliquidTransaction:Withdraw': [
      { name: 'hyperliquidChain', type: 'string' }, { name: 'destination', type: 'string' },
      { name: 'amount', type: 'string' }, { name: 'time', type: 'uint64' },
    ] },
    primaryType: 'HyperliquidTransaction:Withdraw',
    message: { hyperliquidChain: 'Mainnet', destination: OTHER, amount: '10', time: 1700000000000 },
  }), `HL bad chainId=${String(bad)}`);
  checks++;
}
expectRefused(() => hlTypedDataToRequest({
  domain: { name: 'HyperliquidSignTransaction', version: '1', chainId: 42161, verifyingContract: OTHER },
  types: { 'HyperliquidTransaction:Withdraw': [
    { name: 'hyperliquidChain', type: 'string' }, { name: 'destination', type: 'string' },
    { name: 'amount', type: 'string' }, { name: 'time', type: 'uint64' },
  ] },
  primaryType: 'HyperliquidTransaction:Withdraw',
  message: { hyperliquidChain: 'Mainnet', destination: OTHER, amount: '10', time: 1700000000000 },
}), 'HL non-zero verifyingContract');
checks++;
expectRefused(() => hlTypedDataToRequest({
  domain: {
    name: 'HyperliquidSignTransaction', version: '1', chainId: 42161,
    verifyingContract: '0x0000000000000000000000000000000000000000',
  },
  types: { 'HyperliquidTransaction:UsdClassTransfer': [
    { name: 'hyperliquidChain', type: 'string' }, { name: 'amount', type: 'string' },
    { name: 'toPerp', type: 'bool' }, { name: 'nonce', type: 'uint64' },
  ] },
  primaryType: 'HyperliquidTransaction:UsdClassTransfer',
  message: { hyperliquidChain: 'Mainnet', amount: '10', toPerp: 'false', nonce: 1 },
}), 'HL string boolean toPerp="false"');
checks++;
expectRefused(() => hlTypedDataToRequest({
  domain: {
    name: 'HyperliquidSignTransaction', version: '1', chainId: 42161,
    verifyingContract: '0x0000000000000000000000000000000000000000',
  },
  types: { 'HyperliquidTransaction:Withdraw': [
    { name: 'hyperliquidChain', type: 'string' }, { name: 'destination', type: 'address' },
    { name: 'amount', type: 'string' }, { name: 'time', type: 'uint64' },
  ] },
  primaryType: 'HyperliquidTransaction:Withdraw',
  message: { hyperliquidChain: 'Mainnet', destination: OTHER, amount: '10', time: 1700000000000 },
}), 'HL mismatched EIP-712 field type');
checks++;

// 4. Targeted Permit wrong owner / wrong Permit2 contract / overflow value
expectRefused(() => permitTypedDataToRequest({
  domain: { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC },
  types: { Permit: [
    { name: 'owner', type: 'address' }, { name: 'spender', type: 'address' },
    { name: 'value', type: 'uint256' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' },
  ] },
  primaryType: 'Permit',
  message: { owner: OTHER, spender: OTHER, value: '1', nonce: '0', deadline: '1800000000' },
}, ACCOUNT), 'Permit wrong owner');
checks++;

expectRefused(() => permitTypedDataToRequest({
  domain: { name: 'Permit2', chainId: 1, verifyingContract: OTHER },
  types: {
    PermitSingle: [{ name: 'details', type: 'PermitDetails' }, { name: 'spender', type: 'address' }, { name: 'sigDeadline', type: 'uint256' }],
    PermitDetails: [{ name: 'token', type: 'address' }, { name: 'amount', type: 'uint160' }, { name: 'expiration', type: 'uint48' }, { name: 'nonce', type: 'uint48' }],
  },
  primaryType: 'PermitSingle',
  message: { details: { token: USDC, amount: '1', expiration: '1800000000', nonce: '0' }, spender: OTHER, sigDeadline: '1800000000' },
}, ACCOUNT), 'Permit2 spoofed verifyingContract');
checks++;

// 5. Targeted Seaport wrong offerer / wrong contract / too many items
const seaportTypes = {
  OrderComponents: [
    { name: 'offerer', type: 'address' }, { name: 'zone', type: 'address' },
    { name: 'offer', type: 'OfferItem[]' }, { name: 'consideration', type: 'ConsiderationItem[]' },
    { name: 'orderType', type: 'uint8' }, { name: 'startTime', type: 'uint256' },
    { name: 'endTime', type: 'uint256' }, { name: 'zoneHash', type: 'bytes32' },
    { name: 'salt', type: 'uint256' }, { name: 'conduitKey', type: 'bytes32' },
    { name: 'counter', type: 'uint256' },
  ],
  OfferItem: [
    { name: 'itemType', type: 'uint8' }, { name: 'token', type: 'address' },
    { name: 'identifierOrCriteria', type: 'uint256' }, { name: 'startAmount', type: 'uint256' },
    { name: 'endAmount', type: 'uint256' },
  ],
  ConsiderationItem: [
    { name: 'itemType', type: 'uint8' }, { name: 'token', type: 'address' },
    { name: 'identifierOrCriteria', type: 'uint256' }, { name: 'startAmount', type: 'uint256' },
    { name: 'endAmount', type: 'uint256' }, { name: 'recipient', type: 'address' },
  ],
};
const goodOffer = { itemType: 2, token: OTHER, identifierOrCriteria: '1', startAmount: '1', endAmount: '1' };
expectRefused(() => seaportTypedDataToRequest({
  domain: { name: 'Seaport', version: '1.6', chainId: 1, verifyingContract: SEAPORT },
  types: seaportTypes,
  primaryType: 'OrderComponents',
  message: {
    offerer: OTHER, zone: '0x' + '00'.repeat(20), offer: [goodOffer], consideration: [],
    orderType: 0, startTime: '1', endTime: '2', zoneHash: '0x' + '00'.repeat(32),
    salt: '1', conduitKey: '0x' + '00'.repeat(32), counter: '0',
  },
}, ACCOUNT), 'Seaport wrong offerer');
expectRefused(() => seaportTypedDataToRequest({
  domain: { name: 'Seaport', version: '1.6', chainId: 1, verifyingContract: SEAPORT },
  types: seaportTypes,
  primaryType: 'OrderComponents',
  message: {
    offerer: ACCOUNT, zone: '0x' + '00'.repeat(20), offer: [goodOffer, goodOffer, goodOffer], consideration: [],
    orderType: 0, startTime: '1', endTime: '2', zoneHash: '0x' + '00'.repeat(32),
    salt: '1', conduitKey: '0x' + '00'.repeat(32), counter: '0',
  },
}, ACCOUNT), 'Seaport >2 offers');
checks += 2;

// 6. Randomized adversarial property fuzzing (25,000 mutated RPC payloads)
let fuzzRuns = 0;
let accepted = 0;
let cleanRefusals = 0;
for (let i = 0; i < 25000; i++) {
  fuzzRuns++;
  const mode = i % 5;
  try {
    if (mode === 0) {
      // Mutated EVM EIP-1559 tx
      const tx = {
        chainId: pick([1, 42161, 8453, pick(HOSTILE_VALS)]),
        nonce: pick([0, 1, '0x10', pick(HOSTILE_VALS)]),
        maxPriorityFeePerGas: pick([0, '1000000000', pick(HOSTILE_VALS)]),
        maxFeePerGas: pick(['2000000000', pick(HOSTILE_VALS)]),
        gas: pick([21000, '0x5208', pick(HOSTILE_VALS)]),
        to: pick([OTHER, USDC, pick(HOSTILE_VALS)]),
        value: pick([0, '1000', pick(HOSTILE_VALS)]),
        data: pick(['0x', '0xa9059cbb', pick(HOSTILE_VALS)]),
      };
      const raw = unsignedTx(tx);
      assert.equal(raw[0], 2);
      assert.ok(typeof tx.to === 'string' && /^0x[0-9a-fA-F]{40}$/.test(tx.to), 'accepted non-20-byte `to`!');
      accepted++;
    } else if (mode === 1) {
      // Mutated Hyperliquid typed data
      const td = {
        domain: {
          name: pick(['HyperliquidSignTransaction', 'Exchange', '__proto__', pick(HOSTILE_VALS)]),
          version: pick(['1', '2', 1, pick(HOSTILE_VALS)]),
          chainId: pick([42161, 1, pick(HOSTILE_VALS)]),
          verifyingContract: '0x0000000000000000000000000000000000000000',
        },
        types: {
          'HyperliquidTransaction:Withdraw': [
            { name: 'hyperliquidChain', type: 'string' },
            { name: 'destination', type: 'string' },
            { name: 'amount', type: 'string' },
            { name: 'time', type: 'uint64' },
          ],
        },
        primaryType: pick(['HyperliquidTransaction:Withdraw', 'Agent', '__proto__', pick(HOSTILE_VALS)]),
        message: {
          hyperliquidChain: pick(['Mainnet', 'Testnet', 'Devnet', pick(HOSTILE_VALS)]),
          destination: pick([OTHER, pick(HOSTILE_VALS)]),
          amount: pick(['10.5', pick(HOSTILE_VALS)]),
          time: pick([1700000000000, pick(HOSTILE_VALS)]),
        },
      };
      const req = hlTypedDataToRequest(td);
      assert.equal(td.domain.name, 'HyperliquidSignTransaction', 'accepted non-HL domain!');
      assert.ok(req.payload instanceof Uint8Array && req.payload.length > 0);
      accepted++;
    } else if (mode === 2) {
      // Mutated Permit / Permit2
      const isP2 = (nextU32() & 1) === 1;
      const td = isP2 ? {
        domain: { name: pick(['Permit2', 'Fake', pick(HOSTILE_VALS)]), chainId: pick([1, pick(HOSTILE_VALS)]), verifyingContract: pick([PERMIT2, OTHER, pick(HOSTILE_VALS)]) },
        types: {
          PermitSingle: [{ name: 'details', type: 'PermitDetails' }, { name: 'spender', type: 'address' }, { name: 'sigDeadline', type: 'uint256' }],
          PermitDetails: [{ name: 'token', type: 'address' }, { name: 'amount', type: 'uint160' }, { name: 'expiration', type: 'uint48' }, { name: 'nonce', type: 'uint48' }],
        },
        primaryType: pick(['PermitSingle', '__proto__']),
        message: {
          details: { token: pick([USDC, pick(HOSTILE_VALS)]), amount: pick(['100', pick(HOSTILE_VALS)]), expiration: pick(['1800000000', pick(HOSTILE_VALS)]), nonce: pick(['0', pick(HOSTILE_VALS)]) },
          spender: pick([OTHER, pick(HOSTILE_VALS)]),
          sigDeadline: pick(['1800000000', pick(HOSTILE_VALS)]),
        },
      } : {
        domain: { name: pick(['USD Coin', pick(HOSTILE_VALS)]), version: pick(['2', undefined]), chainId: pick([1, pick(HOSTILE_VALS)]), verifyingContract: pick([USDC, pick(HOSTILE_VALS)]) },
        types: { Permit: [{ name: 'owner', type: 'address' }, { name: 'spender', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }] },
        primaryType: 'Permit',
        message: { owner: pick([ACCOUNT, OTHER, pick(HOSTILE_VALS)]), spender: pick([OTHER, pick(HOSTILE_VALS)]), value: pick(['100', pick(HOSTILE_VALS)]), nonce: pick(['0', pick(HOSTILE_VALS)]), deadline: pick(['1800000000', pick(HOSTILE_VALS)]) },
      };
      const req = permitTypedDataToRequest(td, ACCOUNT);
      if (!isP2) assert.equal(String(td.message.owner).toLowerCase(), ACCOUNT.toLowerCase());
      else assert.equal(String(td.domain.verifyingContract).toLowerCase(), PERMIT2);
      assert.ok(req.payload instanceof Uint8Array);
      accepted++;
    } else if (mode === 3) {
      // Mutated Seaport 1.6
      const td = {
        domain: { name: pick(['Seaport', 'Fake']), version: pick(['1.6', '1.5', pick(HOSTILE_VALS)]), chainId: pick([1, pick(HOSTILE_VALS)]), verifyingContract: pick([SEAPORT, OTHER, pick(HOSTILE_VALS)]) },
        types: seaportTypes,
        primaryType: 'OrderComponents',
        message: {
          offerer: pick([ACCOUNT, OTHER, pick(HOSTILE_VALS)]),
          zone: pick(['0x' + '00'.repeat(20), pick(HOSTILE_VALS)]),
          offer: pick([[goodOffer], [], [goodOffer, goodOffer, goodOffer], pick(HOSTILE_VALS)]),
          consideration: pick([[], [{ ...goodOffer, recipient: pick([ACCOUNT, pick(HOSTILE_VALS)]) }]]),
          orderType: pick([0, 1, 2, 3, pick(HOSTILE_VALS)]),
          startTime: pick(['1700000000', pick(HOSTILE_VALS)]),
          endTime: pick(['1800000000', pick(HOSTILE_VALS)]),
          zoneHash: pick(['0x' + '00'.repeat(32), pick(HOSTILE_VALS)]),
          salt: pick(['42', pick(HOSTILE_VALS)]),
          conduitKey: pick(['0x' + '00'.repeat(32), pick(HOSTILE_VALS)]),
          counter: pick(['0', pick(HOSTILE_VALS)]),
        },
      };
      const req = seaportTypedDataToRequest(td, ACCOUNT);
      assert.equal(String(td.message.offerer).toLowerCase(), ACCOUNT.toLowerCase());
      assert.ok(req.payload instanceof Uint8Array);
      accepted++;
    } else {
      // Mutated personal_sign / SIWE
      const dom = pick(['app.uniswap.org', 'evil.com', 'app.uniswap.org@evil.com', 'app.uniswap.org\u202eevil.com']);
      const orig = pick(['https://app.uniswap.org', 'https://evil.com', 'https://app.uniswap.org:443', '', null]);
      const msg = (nextU32() & 1)
        ? `${dom} wants you to sign in with your Ethereum account:\n${ACCOUNT}\n\nNonce: 1`
        : String(pick(HOSTILE_VALS));
      const req = personalSignToRequest(msg, orig);
      const d = personalDigest(req.bytes);
      assert.equal(d.length, 32);
      accepted++;
    }
  } catch (e) {
    // Only Refused or BigInt/RangeError on malformed hostile values should occur; never an assertion error!
    if (e instanceof assert.AssertionError) throw e;
    if (!(e instanceof Refused)) {
      // Flag unexpected non-Refused crashes so we harden extension error handling!
      throw new Error(`Unexpected ${e?.constructor?.name} in mode=${mode} run=${i}: ${e?.message}`);
    }
    cleanRefusals++;
  }
}

console.log(`PASS: ${checks} targeted adversarial checks + ${fuzzRuns} randomized hostile dApp RPC payloads (${accepted} valid accepted, ${cleanRefusals} cleanly Refused, 0 unhandled crashes).`);
