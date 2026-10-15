// Routes page requests. Chain and account state live here; anything that needs
// the device goes to the device tab, which owns the Web Serial connection.
const CHAINS = { 1: 'Ethereum', 10: 'Optimism', 999: 'HyperEVM', 8453: 'Base', 42161: 'Arbitrum', 11155111: 'Sepolia' };
let chainId = 1;

const err = (code, message) => ({ error: { code, message } });

chrome.action.onClicked.addListener(() => chrome.tabs.create({ url: chrome.runtime.getURL('device.html') }));

async function toDevice(method, params) {
  try {
    const reply = await chrome.runtime.sendMessage({ kind: 'device', method, params });
    return reply ?? err(4900, 'Open the Clearsign device tab (click the extension icon) and connect the device.');
  } catch {
    return err(4900, 'Open the Clearsign device tab (click the extension icon) and connect the device.');
  }
}

async function handle({ method, params }) {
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
    case 'personal_sign':
    case 'eth_sign':
    case 'eth_signTransaction':
    case 'eth_sendTransaction':
      return err(4200, `Clearsign (dev) does not support ${method} yet. It never signs what it can't show you.`);
    default:
      return err(4200, `Unsupported method ${method}`);
  }
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.kind !== 'rpc') return false;
  handle(msg).then(sendResponse);
  return true;
});
