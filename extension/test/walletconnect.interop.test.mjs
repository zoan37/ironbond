// Our WalletConnect wallet against WalletConnect's official SDK (the dapp side Rabby
// uses), through a local relay. The SDK is a test oracle only, installed out of tree
// at a pinned version (tools/ci/wc-oracle/), never shipped:
//   WC_ORACLE=<dir with node_modules> node extension/test/walletconnect.interop.test.mjs
// Exits 77 (skip) without it.
import { createRequire } from 'node:module';
import { WalletConnectWallet } from '../src/walletconnect.js';
import { startRelay } from './wc_relay.mjs';

const dir = process.env.WC_ORACLE;
if (!dir) { console.log('SKIP: set WC_ORACLE to the WalletConnect SDK oracle directory'); process.exit(77); }
const req = createRequire(dir + '/package.json');
const { WebSocketServer } = req('ws');
const { SignClient } = await import(req.resolve('@walletconnect/sign-client'));
const { verifyJWT } = await import(req.resolve('@walletconnect/relay-auth'));

let failures = 0;
const check = (c, m) => { console.log((c ? 'ok    ' : 'FAIL  ') + m); if (!c) failures++; };
const ADDRESS = '0x9858effd232b4033e47d90003d41ec34ecaeda94';
const auths = [];
const relay = await startRelay(WebSocketServer, { onAuth: (q) => auths.push(q) });

const store = new Map();
const seen = [];
let proposal;
const wallet = new WalletConnectWallet({
  projectId: 'clearsign-test', relayUrl: relay.url,
  metadata: { name: 'Clearsign', description: 'Clearsign hardware wallet', url: 'https://clearsign.invalid', icons: [] },
  store: { get: async (k) => store.get(k), set: async (k, v) => store.set(k, v) },
  onProposal: (p) => { proposal = p; },
  onRequest: async (r) => {
    seen.push(r);
    if (r.method === 'personal_sign') return { result: '0x' + '11'.repeat(65) };
    if (r.method === 'eth_sendTransaction') return { result: '0x' + '22'.repeat(32) };
    return { error: { code: 4200, message: 'refused in test' } };
  },
});
await wallet.start();
const ours = auths.at(-1);
let jwtOk = false;
try { jwtOk = await verifyJWT(ours.get('auth')); } catch (e) { console.log('      ' + e.message); }
check(jwtOk && ours.get('projectId') === 'clearsign-test', 'relay login token verifies with the SDK\'s relay-auth (Ed25519 did:key JWT)');

const dapp = await SignClient.init({ projectId: 'rabby-test', relayUrl: relay.url, logger: 'silent',
  metadata: { name: 'Rabby (test)', description: 'dapp side', url: 'https://rabby.io', icons: [] } });
// Rabby's own namespaces (from @rabby-wallet/eth-walletconnect-keyring 2.1.7).
const { uri, approval } = await dapp.connect({
  requiredNamespaces: { eip155: { methods: ['eth_sendTransaction', 'personal_sign'], chains: ['eip155:1'], events: ['chainChanged', 'accountsChanged'] } },
  optionalNamespaces: { eip155: { methods: ['eth_signTypedData', 'eth_signTypedData_v4', 'eth_sign', 'wallet_switchEthereumChain'],
    chains: ['eip155:1', 'eip155:10', 'eip155:56', 'eip155:8453', 'eip155:42161'], events: ['chainChanged', 'accountsChanged'] } },
});
await wallet.pair(uri);
for (let i = 0; i < 100 && !proposal; i++) await new Promise((r) => setTimeout(r, 50));
check(proposal?.peer?.name === 'Rabby (test)', `proposal arrived from "${proposal?.peer?.name}" (sent with the SDK's wc_proposeSession)`);
await wallet.approve(proposal.id, ADDRESS, [1, 10, 999, 8453, 42161, 11155111]);
const session = await Promise.race([approval(), new Promise((_, j) => setTimeout(() => j(new Error('no session')), 15000))]).catch((e) => ({ error: e.message }));
check(session.topic && session.namespaces.eip155.accounts.includes(`eip155:1:${ADDRESS}`),
  `SDK has the session: ${session.namespaces?.eip155?.chains?.join(', ') ?? session.error}`);
check(!session.namespaces?.eip155?.chains?.includes('eip155:56') && !session.namespaces?.eip155?.methods?.includes('eth_sign'),
  'unsupported chain (BSC) and eth_sign not offered');

const r1 = await dapp.request({ topic: session.topic, chainId: 'eip155:1', request: { method: 'personal_sign', params: ['0x68656c6c6f', ADDRESS] } });
check(r1 === '0x' + '11'.repeat(65) && seen[0]?.method === 'personal_sign' && seen[0]?.peer?.url === 'https://rabby.io', 'personal_sign: request in, result back to the SDK');
const tx = { from: ADDRESS, to: '0x' + 'ab'.repeat(20), value: '0x1', gas: '0x5208', gasPrice: '0x3b9aca00', nonce: '0x7', data: '0x' };
const r2 = await dapp.request({ topic: session.topic, chainId: 'eip155:8453', request: { method: 'eth_sendTransaction', params: [tx] } });
check(r2 === '0x' + '22'.repeat(32) && seen[1]?.chainId === 8453 && seen[1]?.params?.[0]?.gasPrice === '0x3b9aca00',
  'eth_sendTransaction on Base (Rabby\'s legacy-gas form): chain and fields arrive intact');
let refused;
try { await dapp.request({ topic: session.topic, chainId: 'eip155:1', request: { method: 'eth_signTypedData', params: [ADDRESS, '{}'] } }); }
catch (e) { refused = e; }
check(refused?.code === 4200 || /refused in test/.test(refused?.message ?? ''), `errors reach the SDK (${refused?.message})`);
await dapp.ping({ topic: session.topic }).then(() => check(true, 'ping answered'), (e) => check(false, `ping: ${e.message}`));

// The wallet keeps its session across a restart (the device tab reloading).
wallet.stop();
const again = new WalletConnectWallet({ ...wallet, store: { get: async (k) => store.get(k), set: async (k, v) => store.set(k, v) }, relayUrl: relay.url,
  projectId: 'clearsign-test', metadata: wallet.metadata, onRequest: wallet.onRequest });
await again.start();
const r3 = await dapp.request({ topic: session.topic, chainId: 'eip155:1', request: { method: 'personal_sign', params: ['0x6869', ADDRESS] } });
check(r3 === '0x' + '11'.repeat(65), 'after a restart the stored session still answers');

await dapp.disconnect({ topic: session.topic, reason: { code: 6000, message: 'bye' } });
for (let i = 0; i < 100 && again.listSessions().length; i++) await new Promise((r) => setTimeout(r, 50));
check(again.listSessions().length === 0, 'disconnect from the app removes the session here');
again.stop();
relay.close();
console.log(failures ? `FAIL (${failures})` : 'PASS');
process.exit(failures ? 1 : 0);
