// Routes page requests. Chain and account state live here; anything that needs
// the device goes to the device tab, which owns the Web Serial connection.
import { keccak256 } from './keccak.js';
import { READ_ONLY, RPC_URLS, RpcError, fillTx, httpRpc } from './rpc.js';
import { codeWarning } from './requests.js';

const CHAINS = { 1: 'Ethereum', 10: 'Optimism', 999: 'HyperEVM', 8453: 'Base', 42161: 'Arbitrum', 11155111: 'Sepolia' };
const originChains = new Map();       // approved origin -> chainId (isolated per website)
const approvedOrigins = new Map();    // approved origin -> lowercase device address (prevents linking decoy & hidden wallets)
const originAuthGen = new Map();      // approved origin -> monotonic revocation/auth generation
const revokedWcTopics = new Set();    // disconnected/expired WalletConnect topics (blocks in-flight broadcast races)
let nextAuthGen = 1;
// Keep site->address bindings in RAM-only chrome.storage.session (never written
// to disk) so hidden 25th-word wallet addresses never leave a trace in the browser profile.
const sessionStore = chrome.storage?.session;
const stateReady = (async () => {
  try { await chrome.storage?.local?.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' }); } catch { /* ignore */ }
  try { await sessionStore?.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' }); } catch { /* ignore */ }
  // Scrub any legacy on-disk site/WalletConnect records left by older extension builds.
  try { await chrome.storage?.local?.remove?.(['approvedOrigins', 'originChains', 'wc']); } catch { /* ignore */ }
  try {
    const s = await sessionStore?.get(['approvedOrigins', 'originChains']);
    if (s?.approvedOrigins && !Array.isArray(s.approvedOrigins) && typeof s.approvedOrigins === 'object') {
      for (const [o, addr] of Object.entries(s.approvedOrigins)) {
        if (typeof addr === 'string' && /^0x[0-9a-fA-F]{40}$/.test(addr)) {
          approvedOrigins.set(o, addr.toLowerCase());
          originAuthGen.set(o, nextAuthGen++);
        }
      }
    }
    for (const [o, cid] of Object.entries(s?.originChains ?? {})) {
      if (Object.hasOwn(CHAINS, cid) && approvedOrigins.has(o)) originChains.set(o, cid);
    }
    const loc = await chrome.storage?.local?.get?.('rpcOverride');
    rpcOverride = loc?.rpcOverride || null;
  } catch { /* ignore */ }
})();
const persistOriginState = () => sessionStore?.set({
  approvedOrigins: Object.fromEntries(approvedOrigins),
  originChains: Object.fromEntries(originChains),
});

const err = (code, message) => ({ error: { code, message } });
const rpcs = {};
// Development: tests point every chain at a local fake RPC (chrome.storage "rpcOverride").
let rpcOverride = null;
chrome.storage?.onChanged.addListener((c) => { if (c.rpcOverride) { rpcOverride = c.rpcOverride.newValue || null; Object.keys(rpcs).forEach((k) => delete rpcs[k]); } });
const rpc = (id) => (rpcs[id] ??= httpRpc(rpcOverride && /^http:\/\/127\.0\.0\.1:\d+\/?$/.test(rpcOverride) ? rpcOverride : RPC_URLS[id]));

// EIP-7702: a delegation designator (0xef0100 || address) as the code of the user's
// own account means that contract's code now runs for the account, so whoever it
// lets in can move its funds; permits are then checked by that contract (EIP-1271),
// not by ecrecover. Phishing sites ask for such delegations. Checked on connect and
// before every signature; shown in the device tab, not blocking (some people
// delegate on purpose to a smart-account contract).
const codeChecks = new Map();  // `${chain}:${address}` -> { at, warning }
function activeWarningFor(address) {
  const suffix = `:${address.toLowerCase()}`;
  const active = [];
  for (const [k, v] of codeChecks.entries()) {
    if (k.endsWith(suffix) && v.warning) active.push(v.warning);
  }
  return active.length ? active.join(' ') : null;
}

async function checkAccount(id, address) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(address))) return;
  const key = `${id}:${address.toLowerCase()}`;
  const seen = codeChecks.get(key);
  if (seen && Date.now() - seen.at < 15000) {
    toDevice('warn', [activeWarningFor(address)]);
    return;
  }
  let warning = null;
  try {
    warning = codeWarning(await rpc(id)('eth_getCode', [address, 'latest']), address, CHAINS[id]);
  } catch { return; }  // RPC trouble: no verdict either way
  codeChecks.set(key, { at: Date.now(), warning });
  toDevice('warn', [activeWarningFor(address)]);  // preserves active warnings on other chains for this address
}

// Uniform web-origin error returned whenever the device is unplugged, locked, busy,
// or active on a different (e.g. hidden 25th-word) wallet so connected decoy sites
// cannot distinguish "locked/unplugged" from "unlocked on a hidden wallet".
const WEB_WALLET_UNAVAILABLE = 'Ironbond wallet is not available; unlock or connect with eth_requestAccounts.';

async function sendTransaction(tx, id, expectedAccount = null, source = null, isRelayed = false, authCheck = null) {  // id fixed for the whole request, even if the dapp switches chains
  const revokedErr = () => err(4100, isRelayed ? 'WalletConnect session was disconnected or request expired.' : WEB_WALLET_UNAVAILABLE);
  if (authCheck && !authCheck()) return revokedErr();
  const acct = await toDevice('address', []);
  if (authCheck && !authCheck()) return revokedErr();
  if (acct.error) return isRelayed ? acct : err(4100, WEB_WALLET_UNAVAILABLE);
  if (expectedAccount && acct.result.toLowerCase() !== expectedAccount.toLowerCase())
    return err(4100, isRelayed ? 'Connected device account does not match this WalletConnect session.'
      : WEB_WALLET_UNAVAILABLE);
  await checkAccount(id, acct.result);
  if (authCheck && !authCheck()) return revokedErr();
  let full;
  try {
    full = await fillTx(rpc(id), tx, acct.result, id);
  } catch (e) {
    return err(e.code ?? -32603, e.message);
  }
  if (authCheck && !authCheck()) return revokedErr();
  // bigint doesn't survive extension messaging; send decimal strings.
  const wire = Object.fromEntries(Object.entries(full).map(([k, v]) => [k, typeof v === 'bigint' ? v.toString() : v]));
  const signed = await toDevice('signTransaction', [wire, acct.result, source]);
  if (signed.error) return signed;
  if (authCheck && !authCheck()) return revokedErr();
  const rawHex = typeof signed.result === 'string' && /^0x([0-9a-fA-F]{2})+$/.test(signed.result) ? signed.result : null;
  if (!rawHex) return err(-32603, 'Signed transaction payload was malformed.');
  const rawBytes = Uint8Array.from(rawHex.slice(2).match(/../g), (b) => parseInt(b, 16));
  const expectedTxHash = '0x' + Array.from(keccak256(rawBytes), (b) => b.toString(16).padStart(2, '0')).join('');
  try {
    const gotHash = await rpc(id)('eth_sendRawTransaction', [rawHex]);
    if (typeof gotHash !== 'string' || gotHash.toLowerCase() !== expectedTxHash)
      return err(-32603, `Signed, but RPC returned unexpected transaction hash (${String(gotHash)}).`);
    return { result: expectedTxHash };
  } catch (e) {
    return err(e instanceof RpcError ? e.code : -32603, `Signed, but broadcasting failed: ${e.message}`);
  }
}

// Dedicated device-tab port registry (prevents duplicate-tab message races) and
// origin-scoped page ports for EIP-1193 state events (chainChanged, accountsChanged).
const devicePorts = new Map();  // port -> { tabId, windowId, connected, pending: Map<reqId, resolve> }
const pagePorts = new Set();    // { port, origin }
let nextDeviceReqId = 1;

function pickDevicePort() {
  let fallback = null;
  for (const [port, info] of devicePorts) {
    if (info.connected) return [port, info];
    fallback = [port, info];
  }
  return fallback;
}

function emitToOrigin(origin, event, data) {
  if (!origin) return;
  for (const entry of pagePorts) {
    if (entry.origin === origin) {
      try { entry.port.postMessage({ event, data }); } catch { /* ignore */ }
    }
  }
}

function isDevicePageUrl(url) {
  if (typeof url !== 'string') return false;
  try {
    const u = new URL(url);
    const expected = new URL(chrome.runtime.getURL('device.html'));
    return u.protocol === expected.protocol && u.host === expected.host && u.pathname === expected.pathname;
  } catch {
    return false;
  }
}

chrome.runtime.onConnect.addListener((port) => {
  const s = port.sender;
  if (s?.id !== chrome.runtime.id) { port.disconnect(); return; }
  if (port.name === 'ironbond-device') {
    if (!isDevicePageUrl(s.url)) { port.disconnect(); return; }
    const info = { tabId: s.tab?.id ?? null, windowId: s.tab?.windowId ?? null, connected: false, pending: new Map() };
    devicePorts.set(port, info);
    port.onMessage.addListener((msg) => {
      if (msg?.kind === 'status') {
        info.connected = !!msg.connected;
      } else if (msg?.kind === 'device-reply') {
        const resolve = info.pending.get(msg.reqId);
        if (resolve) {
          info.pending.delete(msg.reqId);
          resolve(msg.res);
        }
      }
    });
    port.onDisconnect.addListener(() => {
      devicePorts.delete(port);
      for (const resolve of info.pending.values())
        resolve(err(4900, 'Ironbond device tab was closed or reloaded.'));
      info.pending.clear();
    });
    return;
  }
  if (port.name === 'ironbond-page') {
    if (!s.tab || s.frameId !== 0 || !isAllowedWebOrigin(s.origin)) { port.disconnect(); return; }
    const entry = { port, origin: s.origin };
    pagePorts.add(entry);
    port.onDisconnect.addListener(() => pagePorts.delete(entry));
    return;
  }
  port.disconnect();
});

chrome.action.onClicked.addListener(async () => {
  const existing = pickDevicePort();
  if (existing && existing[1].tabId !== null) {
    try {
      await chrome.tabs.update(existing[1].tabId, { active: true });
      if (existing[1].windowId !== null)
        await chrome.windows.update(existing[1].windowId, { focused: true }).catch(() => {});
      return;
    } catch { /* tab no longer exists; open a fresh one */ }
  }
  await chrome.tabs.create({ url: chrome.runtime.getURL('device.html') });
});

async function toDevice(method, params) {
  let target = pickDevicePort();
  if (!target) {
    // If the MV3 service worker just restarted, wake any already-open device tab so it reconnects its port.
    try { await chrome.runtime.sendMessage({ kind: 'device-wake' }); } catch { /* none open */ }
    for (let i = 0; i < 10 && !target; i++) {
      await new Promise((r) => setTimeout(r, 20));
      target = pickDevicePort();
    }
  }
  if (!target)
    return err(4900, 'Open the Ironbond device tab (click the extension icon) and connect the device.');
  const [port, info] = target;
  const reqId = nextDeviceReqId++;
  return new Promise((resolve) => {
    info.pending.set(reqId, resolve);
    try {
      port.postMessage({ kind: 'device', reqId, method, params });
    } catch {
      info.pending.delete(reqId);
      resolve(err(4900, 'Open the Ironbond device tab (click the extension icon) and connect the device.'));
    }
  });
}

function isAllowedWebOrigin(origin) {
  if (typeof origin !== 'string' || !origin || origin === 'null') return false;
  try {
    const u = new URL(origin);
    if (u.origin !== origin) return false;
    if (u.protocol === 'https:') return true;
    if (u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost')) return true;
  } catch { /* ignore */ }
  return false;
}

// relayed: a request from an app connected over WalletConnect (e.g. Rabby): its
// chain comes with the request, and we can't know which website it is serving.
async function handle({ method, params }, origin, relayed = null) {
  await stateReady;
  if (!relayed && !isAllowedWebOrigin(origin))
    return err(4100, 'Origin not allowed: Ironbond only serves HTTPS or localhost top-level pages.');
  const chainId = relayed ? relayed.chainId : (originChains.get(origin) ?? 1);
  if (relayed && !Object.hasOwn(CHAINS, chainId)) return err(4901, 'Ironbond does not support this chain yet.');
  const ensureAuthorized = () => {
    if (relayed) return null;
    if (!origin || !approvedOrigins.has(origin))
      return err(4100, 'Origin not connected: call eth_requestAccounts first.');
    return null;
  };
  const snapshotWebAuth = () => {
    if (relayed) {
      return {
        expected: relayed.address ?? null,
        stillValid: () => {
          if (relayed.topic && revokedWcTopics.has(relayed.topic)) return false;
          if (relayed.deadline && Date.now() / 1000 >= relayed.deadline) return false;
          return true;
        },
      };
    }
    const bound = origin ? approvedOrigins.get(origin) : null;
    const gen = origin ? originAuthGen.get(origin) : null;
    if (!bound || !gen) return null;
    return {
      expected: bound,
      stillValid: () => approvedOrigins.get(origin) === bound && originAuthGen.get(origin) === gen,
    };
  };
  switch (method) {
    case 'eth_chainId':
      return { result: '0x' + chainId.toString(16) };
    case 'net_version':
      return { result: String(chainId) };
    case 'wallet_switchEthereumChain': {
      const denied = ensureAuthorized();
      if (denied) return denied;
      const rawCid = params?.[0]?.chainId;
      if (typeof rawCid !== 'string' || !/^0x[0-9a-fA-F]{1,16}$/.test(rawCid))
        return err(-32602, 'Invalid chainId parameter.');
      const id = Number.parseInt(rawCid, 16);
      if (!Object.hasOwn(CHAINS, id)) return err(4902, 'Ironbond does not support this chain yet.');
      if (!relayed && origin) {
        const changed = (originChains.get(origin) ?? 1) !== id;
        originChains.set(origin, id);
        persistOriginState();
        if (changed) emitToOrigin(origin, 'chainChanged', '0x' + id.toString(16));
      }
      return { result: null };
    }
    case 'eth_accounts': {
      const snap = snapshotWebAuth();
      if (!snap) return { result: [] };
      const r = await toDevice('address', []);
      // Return uniform [] on disconnected/locked/revoked/mismatched wallet with NO
      // unsolicited accountsChanged event so a decoy-connected site cannot distinguish
      // "device locked/unplugged" from "unlocked on a hidden 25th-word wallet".
      if (r.error || !snap.stillValid()) return { result: [] };
      if (snap.expected && r.result.toLowerCase() !== snap.expected.toLowerCase())
        return { result: [] };
      await checkAccount(chainId, r.result);
      if (!snap.stillValid()) return { result: [] };
      return { result: [r.result] };
    }
    case 'eth_requestAccounts': {
      const existing = !relayed ? approvedOrigins.get(origin) : null;
      const existingGen = !relayed ? originAuthGen.get(origin) : null;
      const r1 = await toDevice('address', []);
      if (r1.error) return relayed ? r1 : err(4100, WEB_WALLET_UNAVAILABLE);
      if (relayed?.address && r1.result.toLowerCase() !== relayed.address.toLowerCase())
        return err(4100, 'Connected device account does not match this WalletConnect session.');
      // If a web origin is already bound to another wallet, fail immediately with the
      // same uniform 4100 as locked/unplugged (never open a prompt that leaks hidden-wallet
      // presence). To switch wallets on an already-connected site, disconnect it in device.html.
      if (!relayed && existing) {
        if (approvedOrigins.get(origin) !== existing || originAuthGen.get(origin) !== existingGen ||
            existing !== r1.result.toLowerCase())
          return err(4100, WEB_WALLET_UNAVAILABLE);
      } else if (!relayed) {
        const decision = await toDevice('approveOrigin', [origin, false, r1.result]);
        if (decision.error) return decision;
        if (!decision.result) return err(4001, 'User rejected the connection request.');
        // Re-verify active device address after approval to eliminate wallet-switch TOCTOU.
        const r2 = await toDevice('address', []);
        if (r2.error || r2.result.toLowerCase() !== r1.result.toLowerCase())
          return err(4100, WEB_WALLET_UNAVAILABLE);
        approvedOrigins.set(origin, r1.result.toLowerCase());
        originAuthGen.set(origin, nextAuthGen++);
        persistOriginState();
      }
      await checkAccount(chainId, r1.result);
      if (!relayed && approvedOrigins.get(origin) !== r1.result.toLowerCase())
        return err(4100, WEB_WALLET_UNAVAILABLE);
      return { result: [r1.result] };
    }
    case 'eth_signTypedData':  // Rabby's name for it over WalletConnect; v3/v4 JSON either way
    case 'eth_signTypedData_v4': {
      const snap = snapshotWebAuth();
      if (!snap) return err(4100, 'Origin not connected: call eth_requestAccounts first.');
      const acct = await toDevice('address', []);
      if (acct.error || !snap.stillValid()) return relayed ? acct : err(4100, WEB_WALLET_UNAVAILABLE);
      if (snap.expected && acct.result.toLowerCase() !== snap.expected.toLowerCase())
        return err(4100, relayed ? 'Connected device account does not match this WalletConnect session.'
          : WEB_WALLET_UNAVAILABLE);
      if (relayed?.address && String(params?.[0] ?? '').toLowerCase() !== relayed.address.toLowerCase())
        return err(4100, 'Requested signer does not match this WalletConnect session.');
      await checkAccount(chainId, acct.result);  // always check the device's own address, never dapp input
      if (!snap.stillValid()) return err(4100, WEB_WALLET_UNAVAILABLE);
      const signed = await toDevice('signTypedData', [params?.[0], params?.[1], chainId, snap.expected, relayed?.peer ?? origin ?? null]);
      if (!snap.stillValid()) return err(4100, WEB_WALLET_UNAVAILABLE);
      return signed;
    }
    case 'eth_sendTransaction': {
      const snap = snapshotWebAuth();
      if (!snap) return err(4100, 'Origin not connected: call eth_requestAccounts first.');
      return sendTransaction(params?.[0], chainId, snap.expected, relayed?.peer ?? origin ?? null, Boolean(relayed), snap.stillValid);
    }
    case 'personal_sign': {
      const snap = snapshotWebAuth();
      if (!snap) return err(4100, 'Origin not connected: call eth_requestAccounts first.');
      const acct = await toDevice('address', []);
      if (acct.error || !snap.stillValid()) return relayed ? acct : err(4100, WEB_WALLET_UNAVAILABLE);
      if (snap.expected && acct.result.toLowerCase() !== snap.expected.toLowerCase())
        return err(4100, relayed ? 'Connected device account does not match this WalletConnect session.'
          : WEB_WALLET_UNAVAILABLE);
      if (relayed?.address && String(params?.[1] ?? '').toLowerCase() !== relayed.address.toLowerCase())
        return err(4100, 'Requested signer does not match this WalletConnect session.');
      await checkAccount(chainId, acct.result);  // always check the device's own address, never dapp input
      if (!snap.stillValid()) return err(4100, WEB_WALLET_UNAVAILABLE);
      const signed = await toDevice('personalSign', [params?.[0], params?.[1], origin, relayed?.peer ?? null, snap.expected]);
      if (!snap.stillValid()) return err(4100, WEB_WALLET_UNAVAILABLE);
      return signed;
    }
    case 'eth_sign':
      return err(4200, 'Ironbond never supports eth_sign: it signs a raw hash it can\'t show you.');
    case 'eth_signTransaction':
      return err(4200, 'Ironbond does not support eth_signTransaction yet; use eth_sendTransaction.');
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
  const fromDeviceTab = sender.id === chrome.runtime.id && isDevicePageUrl(sender.url);
  if (msg?.kind === 'site-origins' || msg?.kind === 'site-revoke') {
    if (!fromDeviceTab) return false;
    (async () => {
      await stateReady;
      if (msg.kind === 'site-revoke' && typeof msg.origin === 'string') {
        approvedOrigins.delete(msg.origin);
        originAuthGen.delete(msg.origin);
        originChains.delete(msg.origin);
        await persistOriginState();
        emitToOrigin(msg.origin, 'accountsChanged', []);
      }
      return { result: [...approvedOrigins.keys()] };
    })().then(sendResponse).catch((e) => sendResponse(err(-32603, e?.message || 'Internal origin manager error')));
    return true;
  }
  if (msg?.kind === 'wc-revoke') {
    if (!fromDeviceTab) return false;
    if (typeof msg.topic === 'string' && msg.topic) {
      revokedWcTopics.add(msg.topic);
      if (revokedWcTopics.size > 512) revokedWcTopics.delete(revokedWcTopics.values().next().value);
    }
    sendResponse({ result: true });
    return false;
  }
  if (msg?.kind === 'wc-rpc') {  // from our own device tab's WalletConnect bridge only
    if (!fromDeviceTab) return false;
    handle(msg, null, {
      chainId: Number(msg.chainId),
      peer: String(msg.peer ?? 'a WalletConnect app'),
      address: typeof msg.address === 'string' ? msg.address : null,
      topic: typeof msg.topic === 'string' ? msg.topic : null,
      deadline: typeof msg.deadline === 'number' && Number.isFinite(msg.deadline) && msg.deadline > 0 ? msg.deadline : null,
    }).then(sendResponse).catch((e) => sendResponse(err(-32603, e?.message || 'Internal WalletConnect handler error')));
    return true;
  }
  if (msg?.kind !== 'rpc') return false;
  // Top-level web tabs only; Chrome's sender.origin, never anything the page or content script claims.
  if (!sender.tab || sender.frameId !== 0) {
    sendResponse(err(4100, 'Ironbond only serves top-level browser tabs.'));
    return false;
  }
  handle(msg, sender.origin).then(sendResponse).catch((e) => sendResponse(err(-32603, e?.message || 'Internal RPC handler error')));
  return true;
});
