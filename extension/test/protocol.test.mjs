// Node test: the extension's protocol codec + Hyperliquid mapping, against the
// simulator, checked with the reference vectors. Run from the repo root:
//   node extension/test/protocol.test.mjs
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import net from 'node:net';
import { Client, MSG, T, concat, tlv, u64le } from '../src/proto.js';
import { addressOf, hostCommit, signWithAntiExfil } from '../src/antiexfil.js';
import { hashTypedData, personalDigest } from '../src/eip712.js';
import { keccak256 } from '../src/keccak.js';
import {
  bytesToHex, bytesToLeBigInt, edAdd, edDecode, edEncode, edMul, edMul8, edMulG,
  hashToScalar, scalarToBytes, scanTransaction, varint,
  xmrBuildSubaddressTable, xmrCommitment, xmrDecodeAddress, xmrVerifyViewKey, xmrViewTag,
} from '../src/monero.js';
import { DEFAULT_PATH, Refused, genericTypedDataToRequest, hlTypedDataToRequest, joinSignature, permitTypedDataToRequest, personalSignToRequest, signedTx, unsignedTx } from '../src/requests.js';

const vec = readFileSync('firmware/tests/signing_vectors.h', 'utf8');
const hl = [...vec.matchAll(/\{"(\w+)", "(\w+)", "([^"]*)", "([^"]*)", "([^"]*)", "([^"]*)", "([^"]*)", (\d+)ULL, "[0-9a-f]{64}", "([0-9a-f]{64})", "([0-9a-f]{64})", (\d+)\}/g)];
const evm = [...vec.matchAll(/\{"(\w+)", "([0-9a-f]+)", "[0-9a-f]{64}", "([0-9a-f]{64})", "([0-9a-f]{64})", (\d), "(\w+)"\}/g)];
const signedRaw = [...vec.split('evm_signed_raw[]')[1].split('};')[0].matchAll(/"([0-9a-f]+)"/g)].map((m) => m[1]);
const permits = [...vec.matchAll(/\{"(\w+)", (\d), (\d+)ULL, "(0x[0-9a-fA-F]{40})", "([^"]*)", "([^"]*)", "(0x[0-9a-fA-F]{40})", "([0-9a-f]{64})", "([0-9a-f]{64})", (\d+)ULL, (\d+)ULL, "(\w+)", "([0-9a-f]{64})", "([0-9a-f]{64})", (\d+)\}/g)];
const msgs = [...vec.split('msg_vectors[]')[1].split('};')[0].matchAll(/\{"(\w+)", "((?:[^"\\]|\\.)*)", "([0-9a-f]{64})", "([0-9a-f]{64})", "([0-9a-f]{64})", (\d+), "(\w+)"\}/g)]
  .map(([, name, t, digest, r, s, v, expect]) => ({ name, text: t.replace(/\\n/g, '\n').replace(/\\"/g, '"').replace(/\\\\/g, '\\'), digest, r, s, v: Number(v), expect }));
const ACCOUNT = '0x9858EfFD232B4033E47d90003D41EC34EcaEda94';

// Minimal RLP decoder, only to turn the reference raw transactions back into tx objects.
function rlpDecode(b, i = 0) {
  const p = b[i];
  if (p < 0x80) return [b.slice(i, i + 1), i + 1];
  const long = (base) => { const n = p - base; let len = 0; for (let k = 1; k <= n; k++) len = len * 256 + b[i + k]; return [i + 1 + n, len]; };
  if (p < 0xc0) {
    const [start, len] = p <= 0xb7 ? [i + 1, p - 0x80] : long(0xb7);
    return [b.slice(start, start + len), start + len];
  }
  const [start, len] = p <= 0xf7 ? [i + 1, p - 0xc0] : long(0xf7);
  const items = [];
  for (let j = start; j < start + len;) { const [it, nj] = rlpDecode(b, j); items.push(it); j = nj; }
  return [items, start + len];
}
const big = (u) => u.reduce((a, x) => a * 256n + BigInt(x), 0n);
const hexOf = (u) => '0x' + Buffer.from(u).toString('hex');
function txFromRaw(raw) {
  const [f] = rlpDecode(Buffer.from(raw, 'hex'), 1);
  return { chainId: big(f[0]), nonce: big(f[1]), maxPriorityFeePerGas: big(f[2]), maxFeePerGas: big(f[3]), gas: big(f[4]),
    to: hexOf(f[5]), value: big(f[6]), data: hexOf(f[7]) };
}

// What a dapp sends for EIP-2612 Permit and Permit2 PermitSingle.
function permitTypedData(kind, chain, token, name, version, spender, value, nonce, deadline, expiration) {
  const dom = (fields) => fields.map(([n, t]) => ({ name: n, type: t }));
  if (kind === 0) {
    return {
      domain: { name, version, chainId: chain, verifyingContract: token },
      types: { EIP712Domain: dom([['name', 'string'], ['version', 'string'], ['chainId', 'uint256'], ['verifyingContract', 'address']]),
        Permit: dom([['owner', 'address'], ['spender', 'address'], ['value', 'uint256'], ['nonce', 'uint256'], ['deadline', 'uint256']]) },
      primaryType: 'Permit',
      message: { owner: ACCOUNT, spender, value: value.toString(), nonce: nonce.toString(), deadline: Number(deadline) },
    };
  }
  return {
    domain: { name: 'Permit2', chainId: chain, verifyingContract: '0x000000000022D473030F116dDEE9F6B43aC78BA3' },
    types: { EIP712Domain: dom([['name', 'string'], ['chainId', 'uint256'], ['verifyingContract', 'address']]),
      PermitSingle: dom([['details', 'PermitDetails'], ['spender', 'address'], ['sigDeadline', 'uint256']]),
      PermitDetails: dom([['token', 'address'], ['amount', 'uint160'], ['expiration', 'uint48'], ['nonce', 'uint48']]) },
    primaryType: 'PermitSingle',
    message: { details: { token, amount: value.toString(), expiration: Number(expiration), nonce: Number(nonce) }, spender, sigDeadline: deadline.toString() },
  };
}

const port = 17000 + Math.floor(Math.random() * 1000);
const sim = spawn('build/host/sim', ['--serve', 'approve'], { env: { ...process.env, IRONBOND_SIM_PORT: String(port) }, stdio: 'ignore' });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function connect() {
  for (let i = 0; i < 100; i++) {
    try {
      return await new Promise((resolve, reject) => {
        const s = net.connect(port, '127.0.0.1', () => resolve(s));
        s.on('error', reject);
      });
    } catch { await sleep(50); }
  }
  throw new Error('simulator did not start');
}

// What a dapp sends, built like the Hyperliquid SDK does (user_signed_payload).
function hlTypedData(kind, m) {
  const types = {
    withdraw3: ['HyperliquidTransaction:Withdraw', [['hyperliquidChain', 'string'], ['destination', 'string'], ['amount', 'string'], ['time', 'uint64']]],
    usdSend: ['HyperliquidTransaction:UsdSend', [['hyperliquidChain', 'string'], ['destination', 'string'], ['amount', 'string'], ['time', 'uint64']]],
    spotSend: ['HyperliquidTransaction:SpotSend', [['hyperliquidChain', 'string'], ['destination', 'string'], ['token', 'string'], ['amount', 'string'], ['time', 'uint64']]],
    approveAgent: ['HyperliquidTransaction:ApproveAgent', [['hyperliquidChain', 'string'], ['agentAddress', 'address'], ['agentName', 'string'], ['nonce', 'uint64']]],
  }[kind];
  return JSON.stringify({
    domain: { name: 'HyperliquidSignTransaction', version: '1', chainId: 0x66eee, verifyingContract: '0x0000000000000000000000000000000000000000' },
    types: { [types[0]]: types[1].map(([name, type]) => ({ name, type })) },
    primaryType: types[0],
    message: { hyperliquidChain: 'Mainnet', ...m },
  });
}

let failures = 0;
const check = (cond, msg) => { console.log((cond ? 'ok    ' : 'FAIL  ') + msg); if (!cond) failures++; };

let out0;
try {
  const sock = await connect();
  const client = new Client((b) => sock.write(b));
  sock.on('data', (d) => client.onData(new Uint8Array(d)));

  const addr = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, DEFAULT_PATH));
  check(addr.address === '0x9858EfFD232B4033E47d90003D41EC34EcaEda94', `address ${addr.address}`);
  check(addressOf(addr.pubkey) === addr.address.toLowerCase(), 'device public key matches its address');
  const pubkey = addr.pubkey;

  for (const [, name, kind, dest, amount, token, agent, agentName, t, r, s, v] of hl) {
    const m = kind === 'approveAgent' ? { agentAddress: agent, agentName, nonce: Number(t) }
      : { destination: dest, ...(kind === 'spotSend' ? { token } : {}), amount, time: Number(t) };
    const req = hlTypedDataToRequest(hlTypedData(kind, m));
    const out = await client.request(req.type, req.payload);
    check(out.status === 'ok' && out.r === '0x' + r && out.s === '0x' + s && out.v === Number(v), `HL ${name} via eth_signTypedData_v4 matches the SDK`);
    check(joinSignature(out).length === 132, `HL ${name} joined signature is 65 bytes`);
  }

  for (const [, name, raw, r, s, yp, expect] of evm) {
    const out = await client.request(MSG.SIGN_EVM_TX, concat(tlv(T.PATH, DEFAULT_PATH), tlv(T.RAW, Buffer.from(raw, 'hex'))));
    if (expect === 'REFUSE') check(out.status === 'refused', `${name} refused: ${out.message}`);
    else check(out.status === 'ok' && out.r === '0x' + r && out.s === '0x' + s && out.v === Number(yp), `${name} matches eth-account`);
  }

  check(evm.length === signedRaw.length && evm.length > 0, `${evm.length} EVM vectors with signed raw transactions`);
  evm.forEach(([, name, raw, r, s, yp], i) => {
    const tx = txFromRaw(raw);
    check(Buffer.from(unsignedTx(tx)).toString('hex') === raw, `${name}: RLP builder reproduces the unsigned payload`);
    check(Buffer.from(signedTx(tx, { r: '0x' + r, s: '0x' + s, v: Number(yp) })).toString('hex') === signedRaw[i],
      `${name}: signed transaction matches eth-account byte for byte`);
  });

  check(permits.length === 2, `${permits.length} permit vectors`);
  for (const [, name, kind, chain, token, dname, dver, spender, value, nonce, deadline, expiration, expect, r, s, v] of permits) {
    const td = permitTypedData(Number(kind), Number(chain), token, dname, dver, spender, BigInt('0x' + value), BigInt('0x' + nonce), BigInt(deadline), BigInt(expiration));
    const req = permitTypedDataToRequest(JSON.stringify(td), ACCOUNT);
    const out = await client.request(req.type, req.payload);
    check(out.status === 'ok' && out.r === '0x' + r && out.s === '0x' + s && out.v === Number(v), `permit ${name} (${expect}) matches eth-account`);
    if (kind === '0') assert.throws(() => permitTypedDataToRequest(td, '0x7a16fF8270133F063aAb6C9977183D9e72835428'), Refused);
  }
  check(true, 'EIP-2612 permit for another account refused before reaching the device');
  assert.throws(() => permitTypedDataToRequest({ ...permitTypedData(1, 1, ACCOUNT, '', '', ACCOUNT, 1n, 0n, 1n, 1n), primaryType: 'PermitBatch' }, ACCOUNT), Refused);
  check(true, 'Permit2 PermitBatch refused (not decoded yet)');

  // Anti-exfil: every signing path, with the host's randomness in the nonce and
  // the signature checked against a digest the host computed itself.
  for (const [, name, raw, , , , expect] of evm) {
    if (expect === 'REFUSE') continue;
    const req = { type: MSG.SIGN_EVM_TX, payload: concat(tlv(T.PATH, DEFAULT_PATH), tlv(T.RAW, Buffer.from(raw, 'hex'))) };
    const out = await signWithAntiExfil(client, req, { digest: keccak256(Buffer.from(raw, 'hex')), pubkey, vOffset: 0 });
    check(out.status === 'ok', `anti-exfil ${name}: signed and verified`);
  }
  for (const [, name, kind, dest, amount, token, agent, agentName, t] of hl) {
    const m = kind === 'approveAgent' ? { agentAddress: agent, agentName, nonce: Number(t) }
      : { destination: dest, ...(kind === 'spotSend' ? { token } : {}), amount, time: Number(t) };
    const td = hlTypedData(kind, m);
    const out = await signWithAntiExfil(client, hlTypedDataToRequest(td), { digest: hashTypedData(td), pubkey, vOffset: 27 });
    if (kind === 'approveAgent')  // already approved above: the on-device policy refuses a replay
      check(out.status === 'refused' && /approved before/.test(out.message), `re-approving HL agent refused: ${out.message}`);
    else check(out.status === 'ok', `anti-exfil HL ${name}: signed and verified`);
  }
  for (const [, name, kind, chain, token, dname, dver, spender, value, nonce, deadline, expiration] of permits) {
    const td = permitTypedData(Number(kind), Number(chain), token, dname, dver, spender, BigInt('0x' + value), BigInt('0x' + nonce), BigInt(deadline), BigInt(expiration));
    const out = await signWithAntiExfil(client, permitTypedDataToRequest(td, ACCOUNT), { digest: hashTypedData(td), pubkey, vOffset: 27 });
    check(out.status === 'ok', `anti-exfil permit ${name}: signed and verified`);
  }

  // Safe Generic EIP-712 clear-signing fallback end-to-end against simulator (with anti-exfil + digest check)
  {
    const genTd = {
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
      domain: { name: 'Snapshot', version: '1', chainId: 1, verifyingContract: '0x112233445566778899aabbccddeeff0102030405' },
      message: { voter: ACCOUNT, proposal: 'Approve #42', choice: 3, delta: -128, active: true },
    };
    const genOut = await signWithAntiExfil(client, genericTypedDataToRequest(genTd, ACCOUNT), { digest: hashTypedData(genTd), pubkey, vOffset: 27 });
    check(genOut.status === 'ok', 'anti-exfil generic scalar EIP-712: signed and verified against hashTypedData()');
  }

  check(msgs.length === 4, `${msgs.length} personal_sign vectors`);
  const hexMsg = (t) => '0x' + Buffer.from(t).toString('hex');
  for (const m of msgs) {
    check(Buffer.from(personalDigest(new TextEncoder().encode(m.text))).toString('hex') === m.digest, `${m.name}: EIP-191 digest`);
    const req = personalSignToRequest(hexMsg(m.text), 'https://app.example.com');
    const out = await client.request(req.type, req.payload);
    check(out.status === 'ok' && out.r === '0x' + m.r && out.s === '0x' + m.s && out.v === m.v, `${m.name} (${m.expect}) matches eth-account`);
    const ae = await signWithAntiExfil(client, req, { digest: personalDigest(req.bytes), pubkey, vOffset: 27 });
    check(ae.status === 'ok', `${m.name}: anti-exfil signed and verified`);
  }
  assert.throws(() => personalSignToRequest(msgs[0].text, 'https://app-example.com'), Refused);
  assert.throws(() => personalSignToRequest(msgs[0].text, undefined), Refused);
  check(true, 'SIWE for another site than the asking page refused (phishing)');
  const hashReq = personalSignToRequest('0x' + 'ab'.repeat(32), 'https://app.example.com');
  out0 = await client.request(hashReq.type, hashReq.payload);
  check(out0.status === 'refused', `personal_sign of a raw 32-byte value refused on the device: ${out0.message}`);

  const hostData = new Uint8Array(32).fill(7), commit = await hostCommit(hostData);
  const ethReq = concat(tlv(T.PATH, DEFAULT_PATH), tlv(T.RAW, Buffer.from(evm[0][2], 'hex')));
  let out = await client.request(MSG.AE_REVEAL, tlv(T.AE_DATA, hostData));
  check(out.status === 'bad request', `reveal with nothing pending: ${out.message}`);
  out = await client.request(MSG.SIGN_EVM_TX, concat(ethReq, tlv(T.AE_COMMIT, commit)));
  check(out.status === 'ok' && out.r0?.length === 33 && !out.r, 'with a commitment, approval returns R0 and no signature');
  out = await client.request(MSG.AE_REVEAL, tlv(T.AE_DATA, new Uint8Array(32).fill(8)));
  check(out.status === 'refused' && !out.r, `reveal that doesn't match the commitment: ${out.message}`);
  out = await client.request(MSG.SIGN_EVM_TX, concat(ethReq, tlv(T.AE_COMMIT, commit)));
  await client.request(MSG.GET_ADDRESS, tlv(T.PATH, DEFAULT_PATH));
  out = await client.request(MSG.AE_REVEAL, tlv(T.AE_DATA, hostData));
  check(out.status === 'bad request' && !out.r, 'another request in between cancels the pending signature');
  out = await client.request(MSG.SIGN_EVM_TX, concat(ethReq, tlv(T.AE_COMMIT, commit.slice(1))));
  check(out.status === 'refused', 'malformed commitment refused');

  assert.throws(() => hlTypedDataToRequest(JSON.stringify({ domain: { name: 'Exchange' }, primaryType: 'Agent', types: {}, message: {} })), Refused);
  check(true, 'HL L1 (phantom agent) typed data refused before reaching the device');

  // Monero view-only balance + key-image sync protocol end-to-end against real firmware simulator.
  const xmrPath = "m/44'/128'/0'";
  const xmrAddrRes = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, xmrPath));
  check(xmrAddrRes.status === 'ok' && xmrAddrRes.address?.startsWith('4'), `XMR address: ${xmrAddrRes.address}`);
  const xmrWatch = await client.request(MSG.XMR_WATCH_KEY, tlv(T.PATH, xmrPath));
  check(
    xmrWatch.status === 'ok' && xmrWatch.address === xmrAddrRes.address
      && xmrWatch.xmrViewKey?.length === 32 && xmrVerifyViewKey(xmrAddrRes.address, xmrWatch.xmrViewKey),
    'XMR_WATCH_KEY view key matches address cryptographically',
  );
  const xmrDec = xmrDecodeAddress(xmrAddrRes.address);
  const vkScalar = bytesToLeBigInt(xmrWatch.xmrViewKey);
  const subTable = xmrBuildSubaddressTable(xmrDec.spendPub, xmrWatch.xmrViewKey, 10);
  const encUtf8 = new TextEncoder();
  const u32le = (v) => Uint8Array.of(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
  const makeTxFor = (spendPubBytes, viewPubBytes, isSub, rScalar, idx, amount) => {
    const Dpt = edDecode(spendPubBytes), Cpt = edDecode(viewPubBytes);
    const R = edEncode(isSub ? edMul(Dpt, rScalar) : edMulG(rScalar));
    const deriv = edEncode(edMul8(edMul(Cpt, rScalar)));
    const s = hashToScalar(concat(deriv, varint(idx)));
    const P = edEncode(edAdd(edMulG(s), Dpt));
    const vt = xmrViewTag(deriv, idx).toString(16).padStart(2, '0');
    const sBytes = scalarToBytes(s);
    const amtKey = keccak256(concat(encUtf8.encode('amount'), sBytes));
    const encAmt = new Uint8Array(8);
    let av = amount;
    for (let b = 0; b < 8; b++) { encAmt[b] = Number(av & 0xffn) ^ amtKey[b]; av >>= 8n; }
    const mask = hashToScalar(concat(encUtf8.encode('commitment_mask'), sBytes));
    const outPk = bytesToHex(xmrCommitment(mask, amount));
    const vouts = [];
    const ecdhs = [];
    const outPks = [];
    for (let k = 0; k < idx; k++) {
      vouts.push({ amount: 0, target: { tagged_key: { key: '00'.repeat(32), view_tag: '00' } } });
      ecdhs.push({ amount: '00'.repeat(8) });
      outPks.push('00'.repeat(32));
    }
    vouts.push({ amount: 0, target: { tagged_key: { key: bytesToHex(P), view_tag: vt } } });
    ecdhs.push({ amount: bytesToHex(encAmt) });
    outPks.push(outPk);
    return {
      vin: [{ key: { amount: 0 } }],
      vout: vouts,
      extra: Array.from(concat(Uint8Array.of(0x01), R)),
      rct_signatures: { type: 6, ecdhInfo: ecdhs, outPk: outPks },
    };
  };
  // Primary (0/0) output at index 0 + subaddress (0/7) output at index 1.
  const m07 = hashToScalar(concat(encUtf8.encode('SubAddr\0'), xmrWatch.xmrViewKey, u32le(0), u32le(7)));
  const D07 = edAdd(edDecode(xmrDec.spendPub), edMulG(m07));
  const C07 = edMul(D07, vkScalar);
  const foundPrimary = scanTransaction(
    makeTxFor(xmrDec.spendPub, xmrDec.viewPub, false, 777n, 0, 1_500_000_000_000n),
    { txHash: '11'.repeat(32), height: 10 }, vkScalar, subTable,
  );
  const foundSub = scanTransaction(
    makeTxFor(edEncode(D07), edEncode(C07), true, 888n, 1, 250_000_000_000n),
    { txHash: '22'.repeat(32), height: 11 }, vkScalar, subTable,
  );
  check(foundPrimary.length === 1 && foundPrimary[0].amount === 1_500_000_000_000n && foundPrimary[0].minor === 0,
    'scanner detected primary XMR output for simulator wallet');
  check(foundSub.length === 1 && foundSub[0].amount === 250_000_000_000n && foundSub[0].minor === 7,
    'scanner detected subaddress 0/7 XMR output for simulator wallet');

  // Sync key images for both detected outputs through real C firmware (incl. Bellcore ring-1 verification).
  const kiOutputs = [foundPrimary[0], foundSub[0]];
  const syncRes = await client.request(MSG.XMR_KI_SYNC, concat(tlv(T.PATH, xmrPath), tlv(T.LEN, u64le(kiOutputs.length))));
  check(syncRes.status === 'ok', 'XMR_KI_SYNC approved on simulator');
  for (const o of kiOutputs) {
    const kiRes = await client.request(
      MSG.XMR_KEY_IMAGE,
      concat(
        tlv(T.XMR_TXPUB, o.txPub),
        tlv(T.XMR_INDEX, u32le(o.outIndex)),
        tlv(T.XMR_OUTKEY, o.outKey),
        tlv(T.XMR_SUB, concat(u32le(o.major), u32le(o.minor))),
      ),
    );
    check(kiRes.status === 'ok' && kiRes.xmrKeyImage?.length === 32 && kiRes.sig?.length === 64,
      `XMR_KEY_IMAGE returned verified key image + proof for sub ${o.major}/${o.minor}`);
  }
  sock.destroy();
} finally {
  sim.kill();
}
console.log(failures ? `FAIL (${failures})` : 'PASS');
process.exit(failures ? 1 : 0);
