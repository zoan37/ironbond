// Ethereum end to end against real contracts: Anvil forks Ethereum mainnet (state is
// read from a public RPC; nothing is ever broadcast to the real network), the real
// extension drives the simulator, and mainnet's own USDC and Permit2 contracts check
// what the device signed:
//   - an ETH transfer and a USDC transfer, broadcast by the extension;
//   - an EIP-2612 USDC permit: USDC's DOMAIN_SEPARATOR and ecrecover accept it;
//   - Permit2: approve, then a PermitSingle that Permit2 itself verifies, then a pull.
// The signing key is the public test seed (abandon ... about); the fork starts it
// with ETH and USDC through Anvil's cheat RPCs.
//   node extension/test/anvil.test.mjs     (needs anvil, chromium, build/host/sim, network for the fork)
//   ANVIL=/path/to/anvil FORK_URL=https://... to override; exits 77 (skip) without them.
import { spawn, spawnSync } from 'node:child_process';
import { keccak256 } from '../src/keccak.js';
import { ACCOUNT, check, failed, freePort, hexb, launch, sleep } from './harness.mjs';

const ANVIL = process.env.ANVIL || 'anvil';
const FORK = process.env.FORK_URL || 'https://ethereum-rpc.publicnode.com';  // the extension's own mainnet RPC
const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const RELAYER = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266';  // Anvil's unlocked dev accounts 0 and 1
const SPENDER = '0x70997970c51812dc3a010c7d01b50e0d17dc79c8';

const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const enc = (s) => new TextEncoder().encode(s);
const addr = (label) => hex(keccak256(enc(`ironbond test ${label}`)).slice(12));  // fresh, empty accounts
const word = (x) => (typeof x === 'bigint' ? x.toString(16) : x.replace(/^0x/, '').toLowerCase()).padStart(64, '0');
const calldata = (sig, ...args) => hex(keccak256(enc(sig)).slice(0, 4)) + args.map(word).join('');

if (spawnSync(ANVIL, ['--version']).error) {
  console.log(`SKIP: ${ANVIL} not found`);
  process.exit(77);
}
const port = await freePort();
const url = `http://127.0.0.1:${port}/`;
const anvil = spawn(ANVIL, ['--fork-url', FORK, '--port', String(port), '--chain-id', '1', '--silent'], { stdio: 'ignore' });
let id = 0;
const rpc = async (method, params = []) => {
  const r = await (await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })).json();
  if (r.error) throw new Error(`${method}: ${r.error.message}`);
  return r.result;
};
const ethCall = (to, data) => rpc('eth_call', [{ to, data }, 'latest']);
const usdc = async (who) => BigInt(await ethCall(USDC, calldata('balanceOf(address)', who)));
const mined = async (hash) => {
  for (let i = 0; i < 100 && hash; i++) {
    const r = await rpc('eth_getTransactionReceipt', [hash]);
    if (r) return r;
    await sleep(100);
  }
  return null;
};
const relay = async (from, to, data) => mined(await rpc('eth_sendTransaction', [{ from, to, data }]));

let up = false;
for (let i = 0; i < 300 && !up; i++) {
  try { up = (await rpc('eth_chainId')) === '0x1'; } catch { await sleep(100); }
}
if (!up) {
  anvil.kill();
  console.log(`SKIP: Anvil could not fork ${FORK} (no network?)`);
  process.exit(77);
}

let h;
try {
  const block = await rpc('eth_getBlockByNumber', ['latest', false]);
  console.log(`mainnet fork at block ${BigInt(block.number)} via ${FORK}`);
  const now = BigInt(block.timestamp);
  await rpc('anvil_setBalance', [ACCOUNT, '0x8ac7230489e80000']);  // 10 ETH
  const code = await rpc('eth_getCode', [ACCOUNT, 'latest']);
  // USDC (FiatTokenV2_2) keeps balances in the mapping at slot 9.
  await rpc('anvil_setStorageAt', [USDC, hex(keccak256(hexb(word(ACCOUNT) + word(9n)))), '0x' + word(1000_000000n)]);
  check(await usdc(ACCOUNT) === 1000_000000n, 'test account starts with 10 ETH and 1000 USDC on the fork');

  h = await launch(url);
  const wallet = h.call;
  const acctReq = wallet('eth_requestAccounts');
  for (let i = 0; i < 40; i++) {
    if (await h.cdp.evaluate(h.dev, `!!document.getElementById('site-approve')`)) break;
    await new Promise((r) => setTimeout(r, 50));
  }
  await h.cdp.evaluate(h.dev, `document.getElementById('site-approve')?.click()`);
  const acct = await acctReq;
  check(acct.r?.[0]?.toLowerCase() === ACCOUNT, `eth_requestAccounts -> ${acct.r?.[0] ?? acct.message}`);
  check((await wallet('eth_chainId')).r === '0x1', 'chain: Ethereum mainnet (fork)');

  // The test seed's key is public, and on mainnet someone has attached an EIP-7702
  // delegation to this account (code 0xef0100...). The extension must warn about it.
  // Then make it a plain account again on the fork, like a real user's: with code,
  // USDC and Permit2 check signatures through that contract (EIP-1271), not ecrecover.
  const banner = () => h.cdp.evaluate(h.dev, `(w => w.hidden ? '' : w.textContent)(document.getElementById('warning'))`);
  if (code !== '0x') {
    console.log(`note: test account has code on mainnet (${code.slice(0, 10)}..., EIP-7702)`);
    const text = await banner();
    check(/EIP-7702/.test(text) && text.includes('0x' + code.slice(8)), `device tab warns about the delegation: "${text.slice(0, 90)}..."`);
  } else {
    console.log('note: test account has no code on mainnet any more; delegation warning not exercised');
  }
  await rpc('anvil_setCode', [ACCOUNT, '0x']);

  // ETH transfer: the extension fills nonce/gas/fees from the fork and broadcasts.
  const bob = addr('bob');
  let tx = await wallet('eth_sendTransaction', [{ from: ACCOUNT, to: bob, value: '0x2386f26fc10000' }]);
  let r = await mined(tx.r);
  check(r?.status === '0x1' && r.from === ACCOUNT, `ETH transfer mined (gas ${r && BigInt(r.gasUsed)})${tx.message ? ': ' + tx.message : ''}`);
  check(BigInt(await rpc('eth_getBalance', [bob, 'latest'])) === 10n ** 16n, 'recipient has 0.01 ETH');

  // USDC transfer, clear-signed as a token transfer.
  tx = await wallet('eth_sendTransaction', [{ from: ACCOUNT, to: USDC, data: calldata('transfer(address,uint256)', bob, 25_000000n) }]);
  r = await mined(tx.r);
  check(r?.status === '0x1', `USDC transfer mined${tx.message ? ': ' + tx.message : ''}`);
  check(await usdc(bob) === 25_000000n, 'recipient has 25 USDC');

  // EIP-2612: the device signs, a relayer submits, USDC verifies.
  const nonce = BigInt(await ethCall(USDC, calldata('nonces(address)', ACCOUNT)));
  const permit = { domain: { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC },
    types: { EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }],
      Permit: [{ name: 'owner', type: 'address' }, { name: 'spender', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }] },
    primaryType: 'Permit', message: { owner: ACCOUNT, spender: RELAYER, value: '100000000', nonce: String(nonce), deadline: String(now + 3600n) } };
  const pm = await wallet('eth_signTypedData_v4', [ACCOUNT, JSON.stringify(permit)]);
  check(!!pm.r, `USDC permit signed on the device${pm.message ? ': ' + pm.message : ''}`);
  const sig = hexb(pm.r ?? '0x' + '00'.repeat(65));
  const permitCall = calldata('permit(address,address,uint256,uint256,uint8,bytes32,bytes32)', ACCOUNT, RELAYER, 100_000000n,
    now + 3600n, BigInt(sig[64]), hex(sig.slice(0, 32)), hex(sig.slice(32, 64)));
  r = await relay(RELAYER, USDC, permitCall);
  check(r?.status === '0x1', 'USDC.permit() accepted the signature (domain, struct hash and signer all match)');
  check(BigInt(await ethCall(USDC, calldata('allowance(address,address)', ACCOUNT, RELAYER))) === 100_000000n, 'USDC allowance is now 100 USDC');
  let replayed;
  try { replayed = (await relay(RELAYER, USDC, permitCall))?.status === '0x1'; } catch { replayed = false; }  // reverts, or mined as failed
  check(!replayed, 'the same permit cannot be used twice (USDC nonce)');
  const carol = addr('carol');
  r = await relay(RELAYER, USDC, calldata('transferFrom(address,address,uint256)', ACCOUNT, carol, 10_000000n));
  check(r?.status === '0x1' && await usdc(carol) === 10_000000n, 'spender pulled 10 USDC with the permit');

  // Permit2: approve Permit2 once, then a PermitSingle that Permit2 verifies on chain.
  tx = await wallet('eth_sendTransaction', [{ from: ACCOUNT, to: USDC, data: calldata('approve(address,uint256)', PERMIT2, 500_000000n) }]);
  r = await mined(tx.r);
  check(r?.status === '0x1', `USDC approve(Permit2, 500) mined${tx.message ? ': ' + tx.message : ''}`);
  const p2nonce = BigInt('0x' + (await ethCall(PERMIT2, calldata('allowance(address,address,address)', ACCOUNT, USDC, SPENDER))).slice(2 + 128, 2 + 192));
  const single = { domain: { name: 'Permit2', chainId: 1, verifyingContract: PERMIT2 },
    types: { EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }],
      PermitSingle: [{ name: 'details', type: 'PermitDetails' }, { name: 'spender', type: 'address' }, { name: 'sigDeadline', type: 'uint256' }],
      PermitDetails: [{ name: 'token', type: 'address' }, { name: 'amount', type: 'uint160' }, { name: 'expiration', type: 'uint48' }, { name: 'nonce', type: 'uint48' }] },
    primaryType: 'PermitSingle',
    message: { details: { token: USDC, amount: '50000000', expiration: String(now + 86400n), nonce: String(p2nonce) }, spender: SPENDER, sigDeadline: String(now + 3600n) } };
  const ps = await wallet('eth_signTypedData_v4', [ACCOUNT, JSON.stringify(single)]);
  check(!!ps.r, `Permit2 PermitSingle signed on the device${ps.message ? ': ' + ps.message : ''}`);
  const p2sig = (ps.r ?? '0x').slice(2).padEnd(192, '0');  // 65 bytes, ABI-padded to 96
  const permit2Call = calldata('permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)', ACCOUNT, USDC,
    50_000000n, now + 86400n, p2nonce, SPENDER, now + 3600n, 0x100n, 65n) + p2sig;
  r = await relay(SPENDER, PERMIT2, permit2Call);
  check(r?.status === '0x1', 'Permit2.permit() accepted the signature');
  const al = (await ethCall(PERMIT2, calldata('allowance(address,address,address)', ACCOUNT, USDC, SPENDER))).slice(2);
  check(BigInt('0x' + al.slice(0, 64)) === 50_000000n && BigInt('0x' + al.slice(128, 192)) === p2nonce + 1n,
    'Permit2 allowance: 50 USDC for the spender, nonce advanced');
  const dave = addr('dave');
  r = await relay(SPENDER, PERMIT2, calldata('transferFrom(address,address,uint160,address)', ACCOUNT, dave, 20_000000n, USDC));
  check(r?.status === '0x1' && await usdc(dave) === 20_000000n, 'spender pulled 20 USDC through Permit2');
  check(await usdc(ACCOUNT) === 1000_000000n - 25_000000n - 10_000000n - 20_000000n, 'test account: 945 USDC left, every movement accounted for');
} catch (e) {
  check(false, e.stack || String(e));
} finally {
  await h?.close();
  anvil.kill();
}
console.log(failed() ? `FAIL (${failed()})` : 'PASS');
process.exit(failed() ? 1 : 0);
