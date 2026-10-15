// Routes page requests. Chain and account state live here; anything that needs
// the device goes to the device tab, which owns the Web Serial connection.
import { READ_ONLY, RPC_URLS, RpcError, fillTx, httpRpc } from './rpc.js';

const CHAINS = { 1: 'Ethereum', 10: 'Optimism', 999: 'HyperEVM', 8453: 'Base', 42161: 'Arbitrum', 11155111: 'Sepolia' };
let chainId = 1;

const err = (code, message) => ({ error: { code, message } });
const rpcs = {};
// Development: tests point every chain at a local fake RPC (chrome.storage "rpcOverride").
let rpcOverride = null;
chrome.storage?.local.get('rpcOverride').then((v) => { rpcOverride = v.rpcOverride || null; });
chrome.storage?.onChanged.addListener((c) => { if (c.rpcOverride) { rpcOverride = c.rpcOverride.newValue || null; Object.keys(rpcs).forEach((k) => delete rpcs[k]); } });
const rpc = (id) => (rpcs[id] ??= httpRpc(rpcOverride && /^http:\/\/127\.0\.0\.1:\d+\/?$/.test(rpcOverride) ? rpcOverride : RPC_URLS[id]));

async function sendTransaction(tx) {
  const acct = await toDevice('address', []);
  if (acct.error) return acct;
  const id = chainId;  // fixed for the whole request, even if the dapp switches chains meanwhile
  let full;
  try {
    full = await fillTx(rpc(id), tx, acct.result, id);
  } catch (e) {
    return err(e.code ?? -32603, e.message);
  }
  // bigint doesn't survive extension messaging; send decimal strings.
  const wire = Object.fromEntries(Object.entries(full).map(([k, v]) => [k, typeof v === 'bigint' ? v.toString() : v]));
  const signed = await toDevice('signTransaction', [wire]);
  if (signed.error) return signed;
  try {
    return { result: await rpc(id)('eth_sendRawTransaction', [signed.result]) };
  } catch (e) {
    return err(e instanceof RpcError ? e.code : -32603, `Signed, but broadcasting failed: ${e.message}`);
  }
}

chrome.action.onClicked.addListener(() => chrome.tabs.create({ url: chrome.runtime.getURL('device.html') }));

async function toDevice(method, params) {
  try {
    const reply = await chrome.runtime.sendMessage({ kind: 'device', method, params });
    return reply ?? err(4900, 'Open the Clearsign device tab (click the extension icon) and connect the device.');
  } catch {
    return err(4900, 'Open the Clearsign device tab (click the extension icon) and connect the device.');
  }
}

async function handle({ method, params }, origin) {
  switch (method) {
    case 'eth_chainId':
      return { result: '0x' + chainId.toString(16) };
    case 'net_version':
      return { result: String(chainId) };
    case 'wallet_switchEthereumChain': {
      const id = parseInt(params?.[0]?.chainId, 16);
      if (!CHAINS[id]) return err(4902, 'Clearsign does not support this chain yet.');
      chainId = id;
      return { result: null };
    }
    case 'eth_accounts':
    case 'eth_requestAccounts': {
      const r = await toDevice('address', []);
      return r.error ? r : { result: [r.result] };
    }
    case 'eth_signTypedData_v4':
      return toDevice('signTypedData', params);
    case 'eth_sendTransaction':
      return sendTransaction(params?.[0]);
    case 'personal_sign':
      return toDevice('personalSign', [params?.[0], params?.[1], origin]);
    case 'eth_sign':
      return err(4200, 'Clearsign never supports eth_sign: it signs a raw hash it can\'t show you.');
    case 'eth_signTransaction':
      return err(4200, 'Clearsign does not support eth_signTransaction yet; use eth_sendTransaction.');
    default:
      if (!READ_ONLY.has(method)) return err(4200, `Unsupported method ${method}`);
      try {
        return { result: await rpc(chainId)(method, params ?? []) };
      } catch (e) {
        return err(e.code ?? -32603, e.message);
      }
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.kind !== 'rpc') return false;
  // Chrome's sender.origin, not anything the page or content script claims.
  handle(msg, sender.origin).then(sendResponse);
  return true;
});
