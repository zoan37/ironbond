// Rabby's path end to end: WalletConnect's official SDK (the dapp side Rabby uses)
// connects to the real extension in headless Chromium through a local relay; the
// link is pasted into the device tab and approved there; Rabby-shaped requests are
// signed by the simulator; every signature is checked against the account.
//   WC_ORACLE=<dir> node extension/test/walletconnect.browser.test.mjs   (exits 77 without it)
import http from 'node:http';
import { createRequire } from 'node:module';
import { hashTypedData, personalDigest } from '../src/eip712.js';
import { keccak256 } from '../src/keccak.js';
import { rlpEncode } from '../src/requests.js';
import { recover, serialize33, toBig } from '../src/secp256k1.js';
import { addressOf } from '../src/antiexfil.js';
import { ACCOUNT, check, failed, freePort, hexb, launch, sleep } from './harness.mjs';
import { startRelay } from './wc_relay.mjs';

const dir = process.env.WC_ORACLE;
if (!dir) { console.log('SKIP: set WC_ORACLE to the WalletConnect SDK oracle directory'); process.exit(77); }
const req = createRequire(dir + '/package.json');
const { WebSocketServer } = req('ws');
const { SignClient } = await import(req.resolve('@walletconnect/sign-client'));

const signer = (digest, sigHex, vOffset) => {
  const b = hexb(sigHex);
  const pt = recover(toBig(digest), toBig(b.slice(0, 32)), toBig(b.slice(32, 64)), b[64] - vOffset);
  return pt && addressOf(serialize33(pt));
};
const decodeRlp = (b, i = 0) => {
  const p = b[i];
  if (p < 0x80) return [b.slice(i, i + 1), i + 1];
  const ln = (base) => { const n = p - base; let l = 0; for (let k = 1; k <= n; k++) l = l * 256 + b[i + k]; return [i + 1 + n, l]; };
  if (p < 0xc0) { const [st, l] = p <= 0xb7 ? [i + 1, p - 0x80] : ln(0xb7); return [b.slice(st, st + l), st + l]; }
  const [st, l] = p <= 0xf7 ? [i + 1, p - 0xc0] : ln(0xf7);
  const items = [];
  for (let j = st; j < st + l;) { const [it, nj] = decodeRlp(b, j); items.push(it); j = nj; }
  return [items, st + l];
};

// Fake chain RPC (what fillTx needs) recording broadcasts.
const broadcasts = [];
const rpcServer = http.createServer((r, res) => {
  let body = '';
  r.on('data', (d) => { body += d; });
  r.on('end', () => {
    const { id, method, params } = JSON.parse(body);
    const result = { eth_maxPriorityFeePerGas: '0x3b9aca00', eth_getBlockByNumber: { baseFeePerGas: '0x77359400' }, eth_getCode: '0x' }[method];
    if (method === 'eth_sendRawTransaction') broadcasts.push(params[0]);
    const out = method === 'eth_sendRawTransaction' ? '0x' + Buffer.from(keccak256(hexb(params[0]))).toString('hex') : result;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(out === undefined ? { jsonrpc: '2.0', id, error: { code: -32601, message: 'no' } } : { jsonrpc: '2.0', id, result: out }));
  });
});
const RPC = await freePort();
await new Promise((r) => rpcServer.listen(RPC, '127.0.0.1', r));
const relay = await startRelay(WebSocketServer);
let h, dapp;
try {
  h = await launch(`http://127.0.0.1:${RPC}/`, `&wcRelay=${encodeURIComponent(relay.url)}`);
  const { cdp, dev } = h;
  await cdp.evaluate(dev, `(() => { const i = document.getElementById('wc-project'); i.value = 'clearsign-test'; i.dispatchEvent(new Event('change')); })()`);
  for (let i = 0; i < 100 && !(await cdp.evaluate(dev, `document.getElementById('log').textContent.includes('WalletConnect relay connected')`)); i++) await sleep(50);

  dapp = await SignClient.init({ projectId: 'rabby-test', relayUrl: relay.url, logger: 'silent',
    metadata: { name: 'Rabby (test)', description: 'dapp side', url: 'https://rabby.io', icons: [] } });
  const { uri, approval } = await dapp.connect({
    requiredNamespaces: { eip155: { methods: ['eth_sendTransaction', 'personal_sign'], chains: ['eip155:1'], events: ['chainChanged', 'accountsChanged'] } },
    optionalNamespaces: { eip155: { methods: ['eth_signTypedData', 'eth_signTypedData_v4', 'wallet_switchEthereumChain'], chains: ['eip155:1', 'eip155:8453'], events: [] } },
  });
  await cdp.evaluate(dev, `(() => { document.getElementById('wc-uri').value = ${JSON.stringify(uri)}; document.getElementById('wc-pair').click(); })()`);
  for (let i = 0; i < 200 && !(await cdp.evaluate(dev, `!!document.getElementById('wc-approve')`)); i++) await sleep(50);
  const shown = await cdp.evaluate(dev, `document.getElementById('wc-proposal').textContent`);
  check(/Rabby \(test\).*rabby\.io/.test(shown), `device tab shows the connection request: "${shown.slice(0, 60)}..."`);
  await cdp.evaluate(dev, `document.getElementById('wc-approve').click()`);
  const session = await Promise.race([approval(), sleep(20000).then(() => ({}))]);
  check(session.namespaces?.eip155?.accounts?.map((a) => a.toLowerCase()).includes(`eip155:1:${ACCOUNT}`), `session approved in the tab: the app sees ${session.namespaces?.eip155?.accounts?.[0]}`);
  await sleep(300);
  check((await cdp.evaluate(dev, `document.getElementById('wc-sessions').textContent`)).includes('Rabby (test)'), 'device tab lists the connected app');
  const ask = (chain, method, params) => dapp.request({ topic: session.topic, chainId: `eip155:${chain}`, request: { method, params } }).then((r) => ({ r }), (e) => ({ e: e.message }));

  const text = 'Hello from Rabby over WalletConnect';
  const ps = await ask(1, 'personal_sign', ['0x' + Buffer.from(text).toString('hex'), ACCOUNT]);
  check(ps.r && signer(personalDigest(new TextEncoder().encode(text)), ps.r, 27) === ACCOUNT, `personal_sign signed by the device's account${ps.e ? ': ' + ps.e : ''}`);

  const siwe = `app.uniswap.org wants you to sign in with your Ethereum account:\n${ACCOUNT}\n\nSign in.\n\nURI: https://app.uniswap.org/\nVersion: 1\nChain ID: 1\nNonce: 8f3k2j1h\nIssued At: 2026-10-15T14:00:00Z`;
  const si = await ask(1, 'personal_sign', ['0x' + Buffer.from(siwe).toString('hex'), ACCOUNT]);
  check(si.r && signer(personalDigest(new TextEncoder().encode(siwe)), si.r, 27) === ACCOUNT, 'sign-in relayed by Rabby: signed (the domain check is Rabby\'s; the device shows it)');
  check((await cdp.evaluate(dev, `document.getElementById('log').textContent`)).includes("can't see which website asked"), '  ... with a note in the device tab');

  // Rabby's eth_sendTransaction: legacy gasPrice, its own nonce and gas, on Base.
  const tx = { from: ACCOUNT, to: '0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045', value: '0x2386f26fc10000', data: '0x', gas: '0x5208', gasPrice: '0x77359400', nonce: '0x2a' };
  const st = await ask(8453, 'eth_sendTransaction', [tx]);
  const raw = broadcasts.at(-1);
  check(st.r && raw && st.r === '0x' + Buffer.from(keccak256(hexb(raw))).toString('hex'), `eth_sendTransaction on Base: signed and broadcast -> ${st.r ?? st.e}`);
  if (raw) {
    const [f] = decodeRlp(hexb(raw), 1);
    const unsigned = Uint8Array.of(2, ...rlpEncode(f.slice(0, 9)));
    const sig = '0x' + Buffer.from(f[10]).toString('hex').padStart(64, '0') + Buffer.from(f[11]).toString('hex').padStart(64, '0') + (f[9].length ? f[9][0] : 0).toString(16).padStart(2, '0');
    check(signer(keccak256(unsigned), sig, 0) === ACCOUNT && toBig(f[0]) === 8453n && toBig(f[1]) === 42n && toBig(f[4]) === 21000n,
      '  EIP-1559 on chain 8453 with Rabby\'s nonce (42) and gas (21000), signed by the account');
  }

  const permit = { domain: { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' },
    types: { EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }],
      Permit: [{ name: 'owner', type: 'address' }, { name: 'spender', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }] },
    primaryType: 'Permit', message: { owner: ACCOUNT, spender: '0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD', value: '100000000', nonce: '0', deadline: '1792540400' } };
  const pm = await ask(1, 'eth_signTypedData', [ACCOUNT, JSON.stringify(permit)]);
  check(pm.r && signer(hashTypedData(permit), pm.r, 27) === ACCOUNT, `eth_signTypedData (Rabby's name for v4): USDC permit signed${pm.e ? ': ' + pm.e : ''}`);

  const sign = await ask(1, 'eth_sign', [ACCOUNT, '0x' + '11'.repeat(32)]);
  check(!!sign.e, `eth_sign refused (${sign.e?.slice(0, 50)})`);
} catch (e) {
  check(false, e.stack || String(e));
} finally {
  await h?.close();
  relay.close();
  rpcServer.close();
}
console.log(failed() ? `FAIL (${failed()})` : 'PASS');
process.exit(failed() ? 1 : 0);
