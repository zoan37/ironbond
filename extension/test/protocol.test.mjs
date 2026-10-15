// Node test: the extension's protocol codec + Hyperliquid mapping, against the
// simulator, checked with the reference vectors. Run from the repo root:
//   node extension/test/protocol.test.mjs
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import net from 'node:net';
import { Client, MSG, T, concat, tlv } from '../src/proto.js';
import { DEFAULT_PATH, Refused, hlTypedDataToRequest, joinSignature } from '../src/requests.js';

const vec = readFileSync('firmware/tests/signing_vectors.h', 'utf8');
const hl = [...vec.matchAll(/\{"(\w+)", "(\w+)", "([^"]*)", "([^"]*)", "([^"]*)", "([^"]*)", "([^"]*)", (\d+)ULL, "[0-9a-f]{64}", "([0-9a-f]{64})", "([0-9a-f]{64})", (\d+)\}/g)];
const evm = [...vec.matchAll(/\{"(\w+)", "([0-9a-f]+)", "[0-9a-f]{64}", "([0-9a-f]{64})", "([0-9a-f]{64})", (\d), "(\w+)"\}/g)];

const port = 17000 + Math.floor(Math.random() * 1000);
const sim = spawn('build/host/sim', ['--serve', 'approve'], { env: { ...process.env, CLEARSIGN_SIM_PORT: String(port) }, stdio: 'ignore' });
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
    types: { [types[0]]: types[1].map(([name, type]) => ({ name, type })), EIP712Domain: [] },
    primaryType: types[0],
    message: { hyperliquidChain: 'Mainnet', ...m },
  });
}

let failures = 0;
const check = (cond, msg) => { console.log((cond ? 'ok    ' : 'FAIL  ') + msg); if (!cond) failures++; };

try {
  const sock = await connect();
  const client = new Client((b) => sock.write(b));
  sock.on('data', (d) => client.onData(new Uint8Array(d)));

  const addr = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, DEFAULT_PATH));
  check(addr.address === '0x9858EfFD232B4033E47d90003D41EC34EcaEda94', `address ${addr.address}`);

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

  assert.throws(() => hlTypedDataToRequest(JSON.stringify({ domain: { name: 'Exchange' }, primaryType: 'Agent', types: {}, message: {} })), Refused);
  check(true, 'HL L1 (phantom agent) typed data refused before reaching the device');
  sock.destroy();
} finally {
  sim.kill();
}
console.log(failures ? `FAIL (${failures})` : 'PASS');
process.exit(failures ? 1 : 0);
