// Node test: the host-side verifier (Keccak, EIP-712, secp256k1, anti-exfil
// checks) against secp256k1-zkp and eth-account vectors. No simulator needed.
//   node extension/test/antiexfil.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { AntiExfilError, canonicalSignature, hostCommit, signWithAntiExfil, verify } from '../src/antiexfil.js';
import { hashTypedData } from '../src/eip712.js';
import { keccak256 } from '../src/keccak.js';
import { N } from '../src/secp256k1.js';

const hex = (b) => Buffer.from(b).toString('hex');
const bytes = (h) => new Uint8Array(Buffer.from(h, 'hex'));
let n = 0;
const ok = (msg) => { n++; console.log('ok    ' + msg); };

const ae = [...readFileSync('firmware/tests/antiexfil_vectors.h', 'utf8').matchAll(/\{ \.priv = "\w+", \.pub = "(\w+)", \.msg = "(\w+)", \.host_data = "(\w+)", \.commit = "(\w+)", \.r0 = "(\w+)", \.sig = "(\w+)",\}/g)];
assert.equal(ae.length, 8);
for (const [, pub, msg, data, commit, r0, sig] of ae) {
  assert.equal(hex(await hostCommit(bytes(data))), commit);
  const base = { r0: bytes(r0), hostData: bytes(data), digest: bytes(msg), pubkey: bytes(pub), r: BigInt('0x' + sig.slice(0, 64)), s: BigInt('0x' + sig.slice(64)) };
  // zkp signatures carry no recovery id: exactly one of 0/1 must verify.
  const passes = [];
  for (const recid of [0, 1]) passes.push(await verify({ ...base, recid }).then(() => true, () => false));
  assert.equal(passes.filter(Boolean).length, 1);
  const recid = passes[0] ? 0 : 1;
  const bad = async (change, why) => assert.rejects(verify({ ...base, recid, ...change }), AntiExfilError, why);
  const other = bytes(data); other[0] ^= 1;
  await bad({ hostData: other }, 'other host data');
  await bad({ s: base.s ^ 1n }, 'tampered s');
  await bad({ s: N - base.s, recid: recid ^ 1 }, 'high-s twin');
  await bad({ recid: recid ^ 1 }, 'flipped v');
  await bad({ digest: keccak256(bytes(msg)) }, 'other digest');
  await bad({ r0: bytes(pub) }, 'other nonce point');
}
ok('8 zkp vectors: commitments match, signatures verify, tampering is caught (6 kinds each)');

const vec = readFileSync('firmware/tests/signing_vectors.h', 'utf8');
const evm = [...vec.matchAll(/\{"(\w+)", "([0-9a-f]+)", "([0-9a-f]{64})", "[0-9a-f]{64}", "[0-9a-f]{64}", \d, "\w+"\}/g)];
for (const [, , raw, digest] of evm) assert.equal(hex(keccak256(bytes(raw))), digest);
ok(`keccak256 matches eth-account on ${evm.length} transactions`);

const hl = [...vec.matchAll(/\{"(\w+)", "(\w+)", "([^"]*)", "([^"]*)", "([^"]*)", "([^"]*)", "([^"]*)", (\d+)ULL, "([0-9a-f]{64})", "[0-9a-f]{64}", "[0-9a-f]{64}", \d+\}/g)];
const HL = {
  withdraw3: ['Withdraw', [['hyperliquidChain', 'string'], ['destination', 'string'], ['amount', 'string'], ['time', 'uint64']]],
  usdSend: ['UsdSend', [['hyperliquidChain', 'string'], ['destination', 'string'], ['amount', 'string'], ['time', 'uint64']]],
  spotSend: ['SpotSend', [['hyperliquidChain', 'string'], ['destination', 'string'], ['token', 'string'], ['amount', 'string'], ['time', 'uint64']]],
  approveAgent: ['ApproveAgent', [['hyperliquidChain', 'string'], ['agentAddress', 'address'], ['agentName', 'string'], ['nonce', 'uint64']]],
};
for (const [, , kind, destination, amount, token, agentAddress, agentName, t, digest] of hl) {
  const [name, fields] = HL[kind];
  const message = kind === 'approveAgent' ? { hyperliquidChain: 'Mainnet', agentAddress, agentName, nonce: t }
    : { hyperliquidChain: 'Mainnet', destination, ...(kind === 'spotSend' ? { token } : {}), amount, time: t };
  const td = { domain: { name: 'HyperliquidSignTransaction', version: '1', chainId: 0x66eee, verifyingContract: '0x0000000000000000000000000000000000000000' },
    types: { [`HyperliquidTransaction:${name}`]: fields.map(([n, ty]) => ({ name: n, type: ty })) }, primaryType: `HyperliquidTransaction:${name}`, message };
  assert.equal(hex(hashTypedData(td)), digest);
}
ok(`EIP-712 hash matches the Hyperliquid SDK on ${hl.length} actions (domain types inferred)`);

// The EIP-712 spec's own example (Mail), with nested structs.
const mail = {
  types: { EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }],
    Person: [{ name: 'name', type: 'string' }, { name: 'wallet', type: 'address' }],
    Mail: [{ name: 'from', type: 'Person' }, { name: 'to', type: 'Person' }, { name: 'contents', type: 'string' }] },
  primaryType: 'Mail',
  domain: { name: 'Ether Mail', version: '1', chainId: 1, verifyingContract: '0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC' },
  message: { from: { name: 'Cow', wallet: '0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826' }, to: { name: 'Bob', wallet: '0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB' }, contents: 'Hello, Bob!' },
};
assert.equal(hex(hashTypedData(mail)), 'be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2');
ok('EIP-712 hash matches the spec example (nested structs)');
// Encoding: r, s exactly 32 bytes, v one of two values. Zero-padding verifies as the same
// number, so it must be refused before verify, or the padding length reaches the dapp.
{
  const r = '0x' + 'ab'.repeat(32), s = '0x' + '22'.repeat(32);
  assert.deepEqual(canonicalSignature({ r, s, v: 28 }, 27), { r: BigInt(r), s: BigInt(s), recid: 1 });
  for (const [bad, why] of [[{ r: '0x00' + r.slice(2), s, v: 27 }, 'zero-padded r'], [{ r, s: '0x' + '00'.repeat(173) + s.slice(2), v: 27 }, 'zero-padded s'],
    [{ r: r.slice(0, 64), s, v: 27 }, 'short r'], [{ r, s, v: 29 }, 'v out of range'], [{ r, s, v: 0 }, 'v for the other offset'],
    [{ r: r.toUpperCase().replace('0X', '0x'), s, v: 27 }, 'uppercase hex']])
    assert.throws(() => canonicalSignature(bad, 27), AntiExfilError, why);
  // Through the whole flow, with a device that pads r: refused before anything is returned.
  const [, pub, msg, , , r0, sig] = ae[0];
  let calls = 0;  // first answer: the nonce commitment; second: the signature, r zero-padded
  const client = { request: async () => (++calls === 1 ? { status: 'ok', r0: bytes(r0) } : { status: 'ok', r: '0x00' + sig.slice(0, 64), s: '0x' + sig.slice(64), v: 27 }) };
  await assert.rejects(signWithAntiExfil(client, { type: 1, payload: new Uint8Array(0) }, { digest: bytes(msg), pubkey: bytes(pub), vOffset: 27 }), AntiExfilError);
  // A refusal comes back with status and the device's text only (for the local log), nothing else.
  const refusing = { request: async () => ({ status: 'refused', message: 'why', r: '0x01', extra: 1 }) };
  assert.deepEqual(await signWithAntiExfil(refusing, { type: 1, payload: new Uint8Array(0) }, { digest: bytes(msg), pubkey: bytes(pub), vOffset: 27 }),
    { status: 'refused', message: 'why' });
}
ok('signature encoding: only 32-byte r/s and v in {off, off+1}; a zero-padded r is refused in the full flow');
console.log(`PASS (${n})`);
