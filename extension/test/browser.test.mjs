// Browser test: the real extension in a throwaway Chromium profile (headless),
// connected to the simulator through tools/sim_ws_bridge.mjs, driven by a
// synthetic dapp page. Chain RPC is a local fake, so nothing touches a network.
//   node extension/test/browser.test.mjs        (from the repo root; needs build/host/sim and chromium)
// extension/test/anvil.test.mjs runs the same setup against real contracts.
import http from 'node:http';
import { hashTypedData, personalDigest } from '../src/eip712.js';
import { keccak256 } from '../src/keccak.js';
import { recover, serialize33, toBig } from '../src/secp256k1.js';
import { addressOf } from '../src/antiexfil.js';
import { ACCOUNT, check, failed, freePort, hexb, launch } from './harness.mjs';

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
const RPC = await freePort();
await new Promise((r) => rpcServer.listen(RPC, '127.0.0.1', r));
let h;
try {
  h = await launch(`http://127.0.0.1:${RPC}/`);
  const { cdp, dapp, call } = h;
  check((await cdp.evaluate(dapp, `!!window.ethereum?.isIronbond`)), 'provider injected into the page (EIP-1193)');
  check((await cdp.evaluate(dapp, `new Promise((res) => { window.addEventListener('eip6963:announceProvider', (e) => res(e.detail.info.name)); window.dispatchEvent(new Event('eip6963:requestProvider')); })`)) === 'Ironbond', 'announced via EIP-6963');
  const acctReq = call('eth_requestAccounts');
  for (let i = 0; i < 40; i++) {
    if (await cdp.evaluate(h.dev, `!!document.getElementById('site-approve')`)) break;
    await new Promise((r) => setTimeout(r, 50));
  }
  await cdp.evaluate(h.dev, `document.getElementById('site-approve')?.click()`);
  const acct = await acctReq;
  check(acct.r?.[0]?.toLowerCase() === ACCOUNT, `eth_requestAccounts -> ${acct.r?.[0] ?? acct.message}`);
  check((await call('eth_chainId')).r === '0x1', 'eth_chainId');
  // Round 11: wallet_switchEthereumChain emits chainChanged to subscribed dapps.
  await cdp.evaluate(dapp, `window.__events = []; window.ethereum.on('chainChanged', (c) => window.__events.push(c));`);
  check((await call('wallet_switchEthereumChain', [{ chainId: '0xa4b1' }])).r === null, 'wallet_switchEthereumChain -> Arbitrum (0xa4b1)');
  for (let i = 0; i < 20; i++) {
    if ((await cdp.evaluate(dapp, `window.__events.length`)) > 0) break;
    await new Promise((r) => setTimeout(r, 25));
  }
  check((await cdp.evaluate(dapp, `window.__events[0]`)) === '0xa4b1', 'chainChanged event delivered to dapp');
  check((await call('wallet_switchEthereumChain', [{ chainId: '0x1' }])).r === null, 'switched back to Ethereum (0x1)');
  // Round 11: opening a second disconnected device.html tab must NOT break request routing.
  const devUrlBase = (await cdp.evaluate(h.dev, `location.origin + '/device.html'`));
  await cdp.page(devUrlBase);
  await new Promise((r) => setTimeout(r, 150));
  check((await call('eth_accounts')).r?.[0]?.toLowerCase() === ACCOUNT, 'second disconnected device tab does not break eth_accounts');
  check((await call('eth_getBalance', [ACCOUNT, 'latest'])).r === '0xde0b6b3a7640000', 'read-only call forwarded to the RPC');
  // Verify the device tab populated and independently verified ALL 8 chain receive addresses.
  let chainVals = null;
  for (let i = 0; i < 60; i++) {
    chainVals = await cdp.evaluate(h.dev, `({
      eth: document.getElementById('addr-val')?.textContent,
      btc: document.getElementById('btc-val')?.textContent,
      btcTr: document.getElementById('btc-tr-val')?.textContent,
      doge: document.getElementById('doge-val')?.textContent,
      sol: document.getElementById('sol-val')?.textContent,
      xmr: document.getElementById('xmr-val')?.textContent,
      pqMldsa: document.getElementById('pq-mldsa-val')?.textContent,
      pqSlh: document.getElementById('pq-slh-val')?.textContent,
    })`);
    if (chainVals?.pqSlh?.startsWith('ibpq1z')) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  check(
    chainVals?.eth?.toLowerCase() === ACCOUNT &&
    chainVals?.btc?.startsWith('bc1q') &&
    chainVals?.btcTr?.startsWith('bc1p') &&
    chainVals?.doge?.startsWith('D') &&
    chainVals?.sol?.length >= 32 &&
    chainVals?.xmr?.startsWith('4') && chainVals?.xmr?.length === 95 &&
    chainVals?.pqMldsa?.startsWith('ibpq1p') &&
    chainVals?.pqSlh?.startsWith('ibpq1z'),
    `device tab shows all 8 verified receive addresses (ETH/BTC/Taproot/DOGE/SOL/XMR/ML-DSA/SLH-DSA)`,
  );
  check((await call('eth_sign', [ACCOUNT, '0x' + '11'.repeat(32)])).code === 4200, 'eth_sign refused');

  const siwe = (domain) => `${domain} wants you to sign in with your Ethereum account:\n${acct.r[0]}\n\nSign in to the test dapp.\n\n` +
    `URI: http://${domain}/\nVersion: 1\nChain ID: 1\nNonce: 8f3k2j1h\nIssued At: 2026-10-15T14:00:00Z`;
  const msg = siwe(h.web);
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
} catch (e) {
  check(false, e.stack || String(e));
} finally {
  await h?.close();
  rpcServer.close();
}
console.log(failed() ? `FAIL (${failed()})` : 'PASS');
process.exit(failed() ? 1 : 0);
