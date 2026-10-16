// Browser test: the real extension in a throwaway Chromium profile (headless),
// connected to the simulator through tools/sim_ws_bridge.mjs, driven by a
// synthetic dapp page. Chain RPC is a local fake, so nothing touches a network.
// Dependency-free: Chrome DevTools Protocol over Node's built-in WebSocket.
//   node extension/test/browser.test.mjs        (from the repo root; needs build/host/sim and chromium)
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { startBridge } from '../../tools/sim_ws_bridge.mjs';
import { hashTypedData, personalDigest } from '../src/eip712.js';
import { keccak256 } from '../src/keccak.js';
import { recover, serialize33, toBig } from '../src/secp256k1.js';
import { addressOf } from '../src/antiexfil.js';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../..');
const ACCOUNT = '0x9858effd232b4033e47d90003d41ec34ecaeda94';
const base = 18000 + Math.floor(Math.random() * 1000);
const [SIM, BRIDGE, WEB, RPC, CDP] = [base, base + 1, base + 2, base + 3, base + 4];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failures = 0;
const check = (cond, msg) => { console.log((cond ? 'ok    ' : 'FAIL  ') + msg); if (!cond) failures++; };
const hexb = (h) => new Uint8Array(Buffer.from(h.replace(/^0x/, ''), 'hex'));
const signer = (digest, sigHex, vOffset) => {
  const b = hexb(sigHex);
  const pt = recover(toBig(digest), toBig(b.slice(0, 32)), toBig(b.slice(32, 64)), b[64] - vOffset);
  return pt && addressOf(serialize33(pt));
};

// Fake chain RPC: answers what eth_sendTransaction needs and records broadcasts.
const broadcasts = [];
const rpcServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => { body += d; });
  req.on('end', () => {
    const { id, method, params } = JSON.parse(body);
    const result = { eth_getTransactionCount: '0x7', eth_estimateGas: '0x5208', eth_maxPriorityFeePerGas: '0x59682f00',
      eth_getBlockByNumber: { baseFeePerGas: '0x3b9aca00' }, eth_getBalance: '0xde0b6b3a7640000' }[method];
    if (method === 'eth_sendRawTransaction') broadcasts.push(params[0]);
    const out = method === 'eth_sendRawTransaction' ? '0x' + Buffer.from(keccak256(hexb(params[0]))).toString('hex') : result;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(out === undefined ? { jsonrpc: '2.0', id, error: { code: -32601, message: 'no' } } : { jsonrpc: '2.0', id, result: out }));
  });
});
const web = http.createServer((_req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<!doctype html><title>dapp</title><h1>Synthetic dapp</h1>'); });

// Minimal CDP client (flattened sessions).
class Cdp {
  constructor(url) { this.ws = new WebSocket(url); this.id = 0; this.pending = new Map(); this.events = []; }
  open() {
    this.ws.onmessage = (e) => {
      const m = JSON.parse(e.data);
      if (m.id && this.pending.has(m.id)) { const p = this.pending.get(m.id); this.pending.delete(m.id); m.error ? p.reject(new Error(m.error.message)) : p.resolve(m.result); }
      else this.events.push(m);
    };
    return new Promise((r, j) => { this.ws.onopen = r; this.ws.onerror = j; });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params, sessionId }));
    return new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
  }
  async evaluate(sessionId, expression) {
    const r = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  }
  async page(url) {
    const { targetId } = await this.send('Target.createTarget', { url });
    const { sessionId } = await this.send('Target.attachToTarget', { targetId, flatten: true });
    await this.send('Runtime.enable', {}, sessionId);
    return sessionId;
  }
}

const procs = [];
const profile = mkdtempSync(path.join(os.tmpdir(), 'clearsign-browser-test-'));
try {
  procs.push(spawn(path.join(ROOT, 'build/host/sim'), ['--serve', 'approve'], { env: { ...process.env, CLEARSIGN_SIM_PORT: String(SIM) }, stdio: 'ignore' }));
  for (let i = 0; i < 100; i++) {  // wait until the simulator is listening
    const up = await new Promise((res) => { const c = net.connect(SIM, '127.0.0.1', () => { c.destroy(); res(true); }); c.on('error', () => res(false)); });
    if (up) break;
    await sleep(50);
  }
  const bridge = await startBridge(BRIDGE, SIM);
  await new Promise((r) => web.listen(WEB, '127.0.0.1', r));
  await new Promise((r) => rpcServer.listen(RPC, '127.0.0.1', r));
  procs.push(spawn(process.env.CHROMIUM || 'chromium', ['--headless=new', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`,
    `--load-extension=${path.join(ROOT, 'extension')}`, `--disable-extensions-except=${path.join(ROOT, 'extension')}`,
    '--no-first-run', '--no-default-browser-check', '--disable-gpu', 'about:blank'], { stdio: 'ignore' }));

  let wsUrl;
  for (let i = 0; i < 100 && !wsUrl; i++) {
    try { wsUrl = (await (await fetch(`http://127.0.0.1:${CDP}/json/version`)).json()).webSocketDebuggerUrl; } catch { await sleep(100); }
  }
  const cdp = new Cdp(wsUrl);
  await cdp.open();
  let extId;
  for (let i = 0; i < 50 && !extId; i++) {
    const { targetInfos } = await cdp.send('Target.getTargets');
    extId = targetInfos.map((t) => t.url.match(/^chrome-extension:\/\/([a-p]{32})\//)?.[1]).find(Boolean);
    if (!extId) await sleep(100);
  }
  check(!!extId, `extension loaded (${extId})`);

  const dev = await cdp.page(`chrome-extension://${extId}/device.html?sim=ws://127.0.0.1:${BRIDGE}`);
  await cdp.evaluate(dev, `chrome.storage.local.set({ rpcOverride: 'http://127.0.0.1:${RPC}/' })`);
  for (let i = 0; i < 50; i++) {
    if ((await cdp.evaluate(dev, `document.getElementById('status').textContent`)).startsWith('Connected')) break;
    await sleep(100);
  }
  check((await cdp.evaluate(dev, `document.getElementById('status').textContent`)).startsWith('Connected to simulator'), 'device tab connected to the simulator through the bridge');

  const dapp = await cdp.page(`http://127.0.0.1:${WEB}/`);
  for (let i = 0; i < 100 && !(await cdp.evaluate(dapp, '!!window.ethereum')); i++) await sleep(50);  // no fixed sleeps: CI machines are slow
  const call = (method, params = []) => cdp.evaluate(dapp, `window.ethereum.request(${JSON.stringify({ method, params })}).then((r) => ({ r }), (e) => ({ code: e.code, message: e.message }))`);

  check((await cdp.evaluate(dapp, `!!window.ethereum?.isClearsign`)), 'provider injected into the page (EIP-1193)');
  check((await cdp.evaluate(dapp, `new Promise((res) => { window.addEventListener('eip6963:announceProvider', (e) => res(e.detail.info.name)); window.dispatchEvent(new Event('eip6963:requestProvider')); })`)) === 'Clearsign', 'announced via EIP-6963');
  const acct = await call('eth_requestAccounts');
  check(acct.r?.[0]?.toLowerCase() === ACCOUNT, `eth_requestAccounts -> ${acct.r?.[0] ?? acct.message}`);
  check((await call('eth_chainId')).r === '0x1', 'eth_chainId');
  check((await call('eth_getBalance', [ACCOUNT, 'latest'])).r === '0xde0b6b3a7640000', 'read-only call forwarded to the RPC');
  check((await call('eth_sign', [ACCOUNT, '0x' + '11'.repeat(32)])).code === 4200, 'eth_sign refused');

  const siwe = (domain) => `${domain} wants you to sign in with your Ethereum account:\n${acct.r[0]}\n\nSign in to the test dapp.\n\n` +
    `URI: http://${domain}/\nVersion: 1\nChain ID: 1\nNonce: 8f3k2j1h\nIssued At: 2026-10-15T14:00:00Z`;
  const msg = siwe(`127.0.0.1:${WEB}`);
  const ps = await call('personal_sign', ['0x' + Buffer.from(msg).toString('hex'), acct.r[0]]);
  check(ps.r && signer(personalDigest(new TextEncoder().encode(msg)), ps.r, 27) === ACCOUNT, `personal_sign (SIWE for this page) signed by the account${ps.message ? ': ' + ps.message : ''}`);
  const phish = await call('personal_sign', ['0x' + Buffer.from(siwe('app.uniswap.org')).toString('hex'), acct.r[0]]);
  check(phish.code === 4200 && /phishing/i.test(phish.message), `SIWE for another site refused: ${phish.message}`);

  const hl = { domain: { name: 'HyperliquidSignTransaction', version: '1', chainId: 421614, verifyingContract: '0x0000000000000000000000000000000000000000' },
    types: { EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }],
      'HyperliquidTransaction:UsdSend': [{ name: 'hyperliquidChain', type: 'string' }, { name: 'destination', type: 'string' }, { name: 'amount', type: 'string' }, { name: 'time', type: 'uint64' }] },
    primaryType: 'HyperliquidTransaction:UsdSend',
    message: { hyperliquidChain: 'Mainnet', destination: '0x7a16ff8270133f063aab6c9977183d9e72835428', amount: '12.5', time: 1760536800000 } };
  const td = await call('eth_signTypedData_v4', [acct.r[0], JSON.stringify(hl)]);
  check(td.r && signer(hashTypedData(hl), td.r, 27) === ACCOUNT, `eth_signTypedData_v4 (Hyperliquid usdSend) signed${td.message ? ': ' + td.message : ''}`);

  const permit = { domain: { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' },
    types: { EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }],
      Permit: [{ name: 'owner', type: 'address' }, { name: 'spender', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }] },
    primaryType: 'Permit', message: { owner: acct.r[0], spender: '0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD', value: '100000000', nonce: '0', deadline: '1760540400' } };
  const pm = await call('eth_signTypedData_v4', [acct.r[0], JSON.stringify(permit)]);
  check(pm.r && signer(hashTypedData(permit), pm.r, 27) === ACCOUNT, `eth_signTypedData_v4 (USDC permit) signed${pm.message ? ': ' + pm.message : ''}`);
  const seaport = await call('eth_signTypedData_v4', [acct.r[0], JSON.stringify({ ...permit, primaryType: 'OrderComponents' })]);
  check(seaport.code === 4200, 'unknown typed data refused');

  const sent = await call('eth_sendTransaction', [{ from: acct.r[0], to: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045', value: '0x2386f26fc10000' }]);
  const raw = broadcasts[0];
  check(!!sent.r && raw && sent.r === '0x' + Buffer.from(keccak256(hexb(raw))).toString('hex'), `eth_sendTransaction broadcast -> ${sent.r ?? sent.message}`);
  if (raw) {
    // Re-derive the unsigned payload from the broadcast tx and check who signed it.
    const { rlpEncode, intBytes } = await import('../src/requests.js');
    const dec = (b, i = 0) => { const p = b[i]; if (p < 0x80) return [b.slice(i, i + 1), i + 1];
      const ln = (bs) => { const n = p - bs; let l = 0; for (let k = 1; k <= n; k++) l = l * 256 + b[i + k]; return [i + 1 + n, l]; };
      if (p < 0xc0) { const [st, l] = p <= 0xb7 ? [i + 1, p - 0x80] : ln(0xb7); return [b.slice(st, st + l), st + l]; }
      const [st, l] = p <= 0xf7 ? [i + 1, p - 0xc0] : ln(0xf7); const items = []; for (let j = st; j < st + l;) { const [it, nj] = dec(b, j); items.push(it); j = nj; } return [items, st + l]; };
    const [f] = dec(hexb(raw), 1);
    const unsigned = Uint8Array.of(2, ...rlpEncode(f.slice(0, 9)));
    const sig = '0x' + Buffer.from(f[10]).toString('hex').padStart(64, '0') + Buffer.from(f[11]).toString('hex').padStart(64, '0') + (f[9].length ? f[9][0] : 0).toString(16).padStart(2, '0');
    check(signer(keccak256(unsigned), sig, 0) === ACCOUNT, 'broadcast transaction is signed by the account (nonce, gas, fees from the RPC)');
    check(toBig(f[1]) === 7n && toBig(f[4]) === 25200n, 'nonce 7 and gas 21000 + 20% filled in');
    void intBytes;
  }
  bridge.close();
} catch (e) {
  console.log('FAIL  ' + (e.stack || e));
  failures++;
} finally {
  for (const p of procs) p.kill();
  web.close();
  rpcServer.close();
  await sleep(300);
  rmSync(profile, { recursive: true, force: true });  // the throwaway profile this test created
}
console.log(failures ? `FAIL (${failures})` : 'PASS');
process.exit(failures ? 1 : 0);
