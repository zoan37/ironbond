// Owns the USB connection (Web Serial for the ESP32-S3 dev board; WebHID for the
// final device later) and turns background requests into device requests.
import { AntiExfilError, addressOf, signWithAntiExfil } from './antiexfil.js';
import {
  btcSegwitOf, btcTaprootOf, dogeAddressOf, ethChecksumAddressOf,
  isValidSolAddress, isValidXmrAddress, pqAddressOf,
} from './addresses.js';
import { hashTypedData, personalDigest } from './eip712.js';
import { keccak256 } from './keccak.js';
import { Client, MSG, T, concat, tlv } from './proto.js';
import { renderPasskeyQrElement } from './qr.js';
import { DEFAULT_PATH, Refused, genericTypedDataToRequest, hlTypedDataToRequest, joinSignature, permitTypedDataToRequest, personalSignToRequest, seaportTypedDataToRequest, signedTx, unsignedTx } from './requests.js';
import { WalletConnectWallet } from './walletconnect.js';

const statusEl = document.getElementById('status');
const logEl = document.getElementById('log');
const addrRefreshBtn = document.getElementById('addr-refresh');
const qrModal = document.getElementById('qr-modal');
const qrTitleEl = document.getElementById('qr-title');
const qrPathEl = document.getElementById('qr-path');
const qrCardEl = document.getElementById('qr-card');
const qrAddrEl = document.getElementById('qr-addr');
const qrNoteEl = document.getElementById('qr-note');
const qrCopyBtn = document.getElementById('qr-copy');
const qrVerifyBtn = document.getElementById('qr-verify');
const qrCloseBtn = document.getElementById('qr-close');

const CHAIN_ACCOUNTS = [
  {
    id: 'eth', label: 'ETH', title: 'Ethereum / HyperEVM / Hyperliquid', path: DEFAULT_PATH,
    getMsg: MSG.GET_ADDRESS, showMsg: MSG.SHOW_ADDRESS,
    valId: 'addr-val', copyId: 'addr-copy', qrId: 'addr-qr', verifyId: 'addr-verify',
    verify: async (r) => {
      const want = r.pubkey?.length === 33 ? ethChecksumAddressOf(r.pubkey) : null;
      return want && r.address === want ? want : null;
    },
  },
  {
    id: 'btc', label: 'BTC', title: 'Bitcoin Native SegWit', path: "m/84'/0'/0'/0/0",
    getMsg: MSG.GET_ADDRESS, showMsg: MSG.SHOW_ADDRESS,
    valId: 'btc-val', copyId: 'btc-copy', qrId: 'btc-qr', verifyId: 'btc-verify',
    verify: async (r) => {
      const want = r.pubkey?.length === 33 ? await btcSegwitOf(r.pubkey) : null;
      return want && r.address === want ? want : null;
    },
  },
  {
    id: 'btc_tr', label: 'BTC Taproot', title: 'Bitcoin Taproot', path: "m/86'/0'/0'/0/0",
    getMsg: MSG.GET_ADDRESS, showMsg: MSG.SHOW_ADDRESS,
    valId: 'btc-tr-val', copyId: 'btc-tr-copy', qrId: 'btc-tr-qr', verifyId: 'btc-tr-verify',
    verify: async (r) => {
      const want = r.pubkey?.length === 32 ? btcTaprootOf(r.pubkey) : null;
      return want && r.address === want ? want : null;
    },
  },
  {
    id: 'doge', label: 'DOGE', title: 'Dogecoin', path: "m/44'/3'/0'/0/0",
    getMsg: MSG.GET_ADDRESS, showMsg: MSG.SHOW_ADDRESS,
    valId: 'doge-val', copyId: 'doge-copy', qrId: 'doge-qr', verifyId: 'doge-verify',
    verify: async (r) => {
      const want = r.pubkey?.length === 33 ? await dogeAddressOf(r.pubkey) : null;
      return want && r.address === want ? want : null;
    },
  },
  {
    id: 'sol', label: 'SOL', title: 'Solana', path: "m/44'/501'/0'/0'",
    getMsg: MSG.GET_ADDRESS, showMsg: MSG.SHOW_ADDRESS,
    valId: 'sol-val', copyId: 'sol-copy', qrId: 'sol-qr', verifyId: 'sol-verify',
    verify: async (r) => (r.address && isValidSolAddress(r.address) ? r.address : null),
  },
  {
    id: 'xmr', label: 'XMR', title: 'Monero', path: "m/44'/128'/0'",
    getMsg: MSG.GET_ADDRESS, showMsg: MSG.SHOW_ADDRESS,
    valId: 'xmr-val', copyId: 'xmr-copy', qrId: 'xmr-qr', verifyId: 'xmr-verify',
    verify: async (r) => (r.address && isValidXmrAddress(r.address) ? r.address : null),
  },
  {
    id: 'pq_mldsa', label: 'PQ ML-DSA-65', title: 'Post-Quantum ML-DSA-65', path: "m/44'/9991'/1'/0'/0'",
    getMsg: MSG.PQ_GET_PUBKEY, showMsg: MSG.PQ_SHOW_ADDRESS,
    valId: 'pq-mldsa-val', copyId: 'pq-mldsa-copy', qrId: 'pq-mldsa-qr', verifyId: 'pq-mldsa-verify',
    verify: async (r) => {
      const want = r.pqAlg === 1 && r.hash?.length === 32 ? pqAddressOf(1, r.hash) : null;
      return want && r.address === want ? want : null;
    },
  },
  {
    id: 'pq_slh', label: 'PQ SLH-DSA-128s', title: 'Post-Quantum SLH-DSA-128s', path: "m/44'/9991'/2'/0'/0'",
    getMsg: MSG.PQ_GET_PUBKEY, showMsg: MSG.PQ_SHOW_ADDRESS,
    valId: 'pq-slh-val', copyId: 'pq-slh-copy', qrId: 'pq-slh-qr', verifyId: 'pq-slh-verify',
    verify: async (r) => {
      const want = r.pqAlg === 2 && r.hash?.length === 32 ? pqAddressOf(2, r.hash) : null;
      return want && r.address === want ? want : null;
    },
  },
];
const currentAddrs = Object.fromEntries(CHAIN_ACCOUNTS.map((c) => [c.id, '']));
let activeQrChain = null;
let qrDialogGen = 0;
let client = null;
let connGen = 0;
let activeClose = null;
let connectChain = Promise.resolve();
let bgPort = null;

const log = (line) => { logEl.textContent = `${new Date().toLocaleTimeString()}  ${line}\n` + logEl.textContent; };

function closeQrModal() {
  qrDialogGen++;
  activeQrChain = null;
  if (qrCardEl) qrCardEl.replaceChildren();
  if (qrAddrEl) qrAddrEl.textContent = '';
  if (qrTitleEl) qrTitleEl.textContent = '';
  if (qrPathEl) qrPathEl.textContent = '';
  if (qrNoteEl) {
    qrNoteEl.textContent = 'Verify this address on your Ironbond screen before sending funds.';
    qrNoteEl.classList.remove('verified');
  }
  if (qrModal?.open) qrModal.close();
}

function openQrModal(chain, { verified = false } = {}) {
  const addr = currentAddrs[chain.id];
  if (!addr || !qrModal) return;
  let svg;
  try {
    svg = renderPasskeyQrElement(document, addr, {
      pxSize: 264,
      ariaLabel: `${chain.label} receive address QR code`,
    });
  } catch (e) {
    closeQrModal();
    log(`QR render failed for ${chain.label}: ${e?.message || e}`);
    return;
  }
  qrDialogGen++;
  activeQrChain = chain;
  qrTitleEl.textContent = chain.title;
  qrPathEl.textContent = chain.path;
  qrCardEl.replaceChildren(svg);
  qrAddrEl.textContent = addr;
  qrNoteEl.textContent = verified
    ? 'Verified on your Ironbond screen.'
    : 'Verify this address on your Ironbond screen before sending funds.';
  qrNoteEl.classList.toggle('verified', verified);
  qrCopyBtn.disabled = false;
  qrVerifyBtn.disabled = !client;
  if (!qrModal.open) qrModal.showModal();
}

function setChainUi(chain, addr, note) {
  currentAddrs[chain.id] = addr || '';
  const valEl = document.getElementById(chain.valId);
  const copyBtn = document.getElementById(chain.copyId);
  const qrBtn = document.getElementById(chain.qrId);
  const verifyBtn = document.getElementById(chain.verifyId);
  if (valEl) valEl.textContent = addr || note || (chain.id === 'eth' ? 'Connect and unlock your device to view addresses.' : '—');
  if (copyBtn) copyBtn.disabled = !addr;
  if (qrBtn) qrBtn.disabled = !addr;
  if (verifyBtn) verifyBtn.disabled = !client;
  if (activeQrChain?.id === chain.id) {
    if (!addr || qrAddrEl.textContent !== addr) closeQrModal();
  }
}

function setAddressUi(note) {
  closeQrModal();
  if (addrRefreshBtn) addrRefreshBtn.disabled = !client;
  for (const chain of CHAIN_ACCOUNTS) setChainUi(chain, '', chain.id === 'eth' ? note : '—');
}

async function refreshAddress() {
  const myClient = client;
  const myGen = connGen;
  if (!myClient) { setAddressUi('Connect and unlock your device to view addresses.'); return; }
  if (addrRefreshBtn) addrRefreshBtn.disabled = true;
  return withClient(async () => {
    if (client !== myClient || connGen !== myGen) return;
    setAddressUi('Reading addresses from device...');
    try {
      for (const chain of CHAIN_ACCOUNTS) {
        if (client !== myClient || connGen !== myGen) break;
        try {
          const res = await myClient.request(chain.getMsg, tlv(T.PATH, chain.path));
          if (client !== myClient || connGen !== myGen) return;
          if (res.status !== 'ok') {
            if (chain.id === 'eth') {
              setAddressUi(`Device ${res.status} — unlock on device, then click Refresh.`);
              return;
            }
            setChainUi(chain, '', `Unavailable (${res.status})`);
            continue;
          }
          const verified = await chain.verify(res);
          if (client !== myClient || connGen !== myGen) return;
          if (!verified) {
            setChainUi(chain, '', `STOP: ${chain.label} public key or checksum mismatch!`);
            log(`STOP: ${chain.label} address failed independent verification`);
            continue;
          }
          setChainUi(chain, verified);
        } catch (e) {
          if (client !== myClient || connGen !== myGen) return;
          if (chain.id === 'eth') {
            setAddressUi('Could not read address — unlock device and click Refresh.');
            log(`address read: ${e?.message || e}`);
            return;
          }
          setChainUi(chain, '', '—');
          log(`${chain.label} address read: ${e?.message || e}`);
        }
      }
    } finally {
      if (addrRefreshBtn && connGen === myGen) addrRefreshBtn.disabled = !client;
    }
  });
}

async function copyChainAddress(chain) {
  const val = currentAddrs[chain.id];
  if (!val) return;
  try {
    await navigator.clipboard.writeText(val);
    log(`${chain.label} address copied to clipboard`);
  } catch (e) {
    log(`copy failed: ${e?.message || e}`);
  }
}

async function verifyChainAddress(chain) {
  const myClient = client;
  const myConnGen = connGen;
  if (!myClient) return;
  const modalActive = activeQrChain?.id === chain.id && !!qrModal?.open;
  const myDialogGen = qrDialogGen;
  const displayedAddr = modalActive ? qrAddrEl.textContent : currentAddrs[chain.id];
  if (modalActive) {
    if (qrNoteEl) {
      qrNoteEl.textContent = 'Confirm on your Ironbond screen...';
      qrNoteEl.classList.remove('verified');
    }
    if (qrVerifyBtn) qrVerifyBtn.disabled = true;
  }
  log(`Compare ${chain.label} address on device screen and press OK...`);
  return withClient(async () => {
    if (client !== myClient || connGen !== myConnGen) {
      if (modalActive && qrDialogGen === myDialogGen) closeQrModal();
      return;
    }
    try {
      const pre = await myClient.request(chain.getMsg, tlv(T.PATH, chain.path));
      if (client !== myClient || connGen !== myConnGen) return;
      if (pre.status !== 'ok') {
        setChainUi(chain, '', `${chain.label} verify ${pre.status} — unlock device first.`);
        log(`verify ${chain.label}: ${pre.status}`);
        return;
      }
      const expected = await chain.verify(pre);
      if (client !== myClient || connGen !== myConnGen) return;
      if (!expected) {
        setChainUi(chain, '', `STOP: ${chain.label} public key or checksum mismatch!`);
        log(`STOP: ${chain.label} address failed independent verification`);
        return;
      }
      if (modalActive && displayedAddr && expected !== displayedAddr) {
        // Active wallet changed since QR opened: close modal immediately so user never scans a stale QR!
        setChainUi(chain, expected);
        log(`STOP: ${chain.label} address changed since QR was opened — re-open QR to inspect the new address`);
        return;
      }
      const shown = await myClient.request(chain.showMsg, tlv(T.PATH, chain.path));
      if (client !== myClient || connGen !== myConnGen) return;
      if (shown.status !== 'ok') {
        setChainUi(chain, '', `${chain.label} verify ${shown.status} — re-check device before copying.`);
        log(`verify ${chain.label}: ${shown.status}`);
        return;
      }
      if (!shown.address || shown.address !== expected || (modalActive && displayedAddr && shown.address !== displayedAddr)) {
        setChainUi(chain, '', `STOP: verified ${chain.label} address mismatch!`);
        log(`STOP: verified ${chain.label} address does not match displayed address`);
        return;
      }
      setChainUi(chain, expected);
      if (modalActive && qrDialogGen === myDialogGen && activeQrChain?.id === chain.id && qrAddrEl.textContent === expected) {
        qrNoteEl.textContent = 'Verified on your Ironbond screen.';
        qrNoteEl.classList.add('verified');
      }
      log(`${chain.label} address verified on device`);
    } catch (e) {
      if (client === myClient && connGen === myConnGen) {
        setChainUi(chain, '', `${chain.label} verify failed — re-check device before using.`);
      }
      log(`verify ${chain.label} failed: ${e?.message || e}`);
    } finally {
      if (qrDialogGen === myDialogGen && activeQrChain?.id === chain.id && qrVerifyBtn) {
        qrVerifyBtn.disabled = !client;
      }
    }
  });
}

if (addrRefreshBtn) addrRefreshBtn.onclick = () => refreshAddress();
if (qrCloseBtn) qrCloseBtn.onclick = () => closeQrModal();
if (qrCopyBtn) qrCopyBtn.onclick = () => { if (activeQrChain) copyChainAddress(activeQrChain); };
if (qrVerifyBtn) qrVerifyBtn.onclick = () => { if (activeQrChain) verifyChainAddress(activeQrChain); };
if (qrModal) {
  qrModal.addEventListener('close', () => closeQrModal());
  qrModal.addEventListener('click', (ev) => {
    if (ev.target === qrModal) closeQrModal();
  });
}
for (const chain of CHAIN_ACCOUNTS) {
  const copyBtn = document.getElementById(chain.copyId);
  if (copyBtn) copyBtn.onclick = () => copyChainAddress(chain);
  const qrBtn = document.getElementById(chain.qrId);
  if (qrBtn) qrBtn.onclick = () => openQrModal(chain);
  const verifyBtn = document.getElementById(chain.verifyId);
  if (verifyBtn) verifyBtn.onclick = () => verifyChainAddress(chain);
}

function notifyBgStatus(connected) {
  try { bgPort?.postMessage({ kind: 'status', connected: !!connected }); } catch { /* ignore */ }
}

async function closeActive() {
  const fn = activeClose;
  activeClose = null;
  if (fn) {
    try { await fn(); } catch { /* ignore */ }
  }
}

function open(port) {
  const gen = ++connGen;
  client = null;
  statusEl.textContent = 'Connecting...';
  setAddressUi('Connecting to device...');
  notifyBgStatus(false);
  const run = async () => {
    await closeActive();
    if (connGen !== gen) return;
    let opened = false;
    let reader = null;
    let writer = null;
    let localClient = null;
    const cleanup = async (reason) => {
      if (activeClose === stopFn) activeClose = null;
      localClient?.abort(reason);
      try { await reader?.cancel(); } catch { /* ignore */ }
      try { reader?.releaseLock(); } catch { /* ignore */ }
      try { writer?.releaseLock(); } catch { /* ignore */ }
      if (opened) {
        opened = false;
        try { await port.close(); } catch { /* ignore */ }
      }
      if (connGen === gen) {
        client = null;
        statusEl.textContent = 'Disconnected';
        setAddressUi('');
        notifyBgStatus(false);
      }
    };
    const stopFn = () => cleanup('replaced by a new device connection');
    try {
      await port.open({ baudRate: 115200 });
      opened = true;
      if (connGen !== gen) {
        await cleanup('superseded during open');
        return;
      }
      writer = port.writable.getWriter();
      localClient = new Client((bytes) => writer.write(bytes));
      reader = port.readable.getReader();
      client = localClient;
      activeClose = stopFn;
      statusEl.textContent = 'Connected';
      notifyBgStatus(true);
      log('device connected');
      // Start reader loop before querying address so the response arrives cleanly.
    } catch (e) {
      await cleanup('device open failed');
      throw e;
    }
    (async () => {
      try {
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          localClient.onData(value);
        }
      } catch { /* disconnected */ } finally {
        const wasCurrent = connGen === gen;
        await cleanup('device disconnected');
        if (wasCurrent) log('device disconnected');
      }
    })();
    refreshAddress();
  };
  connectChain = connectChain.catch(() => {}).then(run);
  return connectChain;
}

document.getElementById('connect').onclick = async () => {
  try {
    const port = await navigator.serial.requestPort();
    await open(port);
  } catch (e) {
    log(`connect failed: ${e?.message || e}`);
  }
};

// Development: the simulator through tools/sim_ws_bridge.mjs. Signatures are still
// verified (anti-exfil), but a simulator holds a public test seed: never fund it.
function openSim(url) {
  const gen = ++connGen;
  client = null;
  statusEl.textContent = 'Connecting to simulator...';
  setAddressUi('Connecting to simulator...');
  notifyBgStatus(false);
  const run = async () => {
    await closeActive();
    if (connGen !== gen) return;
    const ws = new WebSocket(url);
    ws.binaryType = 'arraybuffer';
    let localClient = null;
    const stopFn = async () => {
      if (activeClose === stopFn) activeClose = null;
      localClient?.abort('replaced by a new simulator connection');
      ws.close();
      if (connGen === gen) {
        client = null;
        statusEl.textContent = 'Disconnected';
        setAddressUi('');
        notifyBgStatus(false);
      }
    };
    activeClose = stopFn;
    ws.onopen = () => {
      if (connGen !== gen) { ws.close(); return; }
      localClient = new Client((bytes) => ws.send(bytes));
      client = localClient;
      statusEl.textContent = `Connected to simulator (${url})`;
      notifyBgStatus(true);
      log('simulator connected (development only)');
      refreshAddress();
    };
    ws.onmessage = (e) => localClient?.onData(new Uint8Array(e.data));
    ws.onclose = () => {
      if (activeClose === stopFn) activeClose = null;
      localClient?.abort('simulator disconnected');
      if (connGen === gen) {
        client = null;
        statusEl.textContent = 'Disconnected';
        setAddressUi('');
        notifyBgStatus(false);
        log(`simulator disconnected (is tools/sim_ws_bridge.mjs running?)`);
      }
    };
  };
  connectChain = connectChain.catch(() => {}).then(run);
  return connectChain;
}
document.getElementById('sim').onclick = () => openSim('ws://127.0.0.1:7778');
const simParam = new URLSearchParams(location.search).get('sim');
if (simParam && /^ws:\/\/127\.0\.0\.1:\d+$/.test(simParam)) openSim(simParam);
navigator.serial?.getPorts().then((ports) => ports[0] && open(ports[0])).catch((e) => log(`serial auto-connect failed: ${e?.message || e}`));

// The device's account, with its public key checked against the address. The address
// handed on is the one computed here (lowercase), not the device's string, so its
// letter case can't carry anything either.
async function account() {
  const me = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, DEFAULT_PATH));
  if (me.status !== 'ok') {
    if (qrModal?.open) closeQrModal();
    throw new Error(`device answered ${me.status}`);
  }
  const address = me.pubkey && addressOf(me.pubkey);
  if (!address || address !== me.address?.toLowerCase()) throw new AntiExfilError('public key does not match the address');
  // If the user switched wallets (e.g. decoy <-> 25th-word hidden wallet) since
  // addresses were last rendered, immediately close any open QR modal so a stale
  // address from another wallet is never left on screen.
  if (currentAddrs.eth && currentAddrs.eth.toLowerCase() !== address) {
    setAddressUi('Active wallet changed — click Refresh to load addresses.');
  }
  return { address, pubkey: me.pubkey };
}

// Every signature goes through anti-exfil and is verified against a digest
// computed here, from what the dapp asked for, before anything is returned.
async function deviceSign(req, check, format) {
  log('Request sent to the device. Review it there.');
  let out;
  try {
    out = await signWithAntiExfil(client, req, check);
  } catch (e) {
    log(`STOP: ${e.message}`);
    return { error: { code: 4100, message: e instanceof AntiExfilError ? e.message : 'The Ironbond device connection failed.' } };
  }
  log(`device: ${out.status}${out.message ? ' (' + out.message + ')' : ''}`);
  if (out.status === 'ok') return { result: format(out) };
  return deviceError(out);
}

// Errors for dapps are written here, never copied from the device: its text would be
// a channel a malicious device could fill with anything (the seed, say). The device's
// own reason stays in this tab's log.
function deviceError(out) {
  if (out.status === 'refused') return { error: { code: 4200, message: 'The Ironbond device refused this request (reason shown on the device).' } };
  if (out.status === 'rejected') return { error: { code: 4001, message: 'Rejected on the Ironbond device.' } };
  return { error: { code: 4001, message: 'The Ironbond device did not sign.' } };
}

let pendingSitePrompt = false;

async function refreshSites() {
  const box = document.getElementById('site-list');
  if (!box) return;
  try {
    const res = await chrome.runtime.sendMessage({ kind: 'site-origins' });
    const origins = res?.result ?? [];
    box.textContent = '';
    if (!origins.length) {
      box.textContent = 'No websites connected.';
      return;
    }
    for (const origin of origins) {
      const row = document.createElement('div');
      row.className = 'site-row';
      row.textContent = `${origin} `;
      const b = document.createElement('button');
      b.textContent = 'Disconnect';
      b.onclick = async () => {
        await chrome.runtime.sendMessage({ kind: 'site-revoke', origin });
        log(`disconnected site: ${origin}`);
        refreshSites();
      };
      row.append(b);
      box.append(row);
    }
  } catch { /* ignore */ }
}

function shortAddr(addr) {
  return typeof addr === 'string' && /^0x[0-9a-fA-F]{40}$/.test(addr)
    ? `${addr.slice(0, 6)}…${addr.slice(-4)}`
    : '';
}

function promptApproveOrigin(origin, walletChanged = false, address = '') {
  if (pendingSitePrompt)
    return Promise.resolve({ error: { code: -32002, message: 'Another website connection prompt is already open in the Ironbond device tab.' } });
  const box = document.getElementById('site-proposal');
  if (!box) return Promise.resolve({ result: false });
  pendingSitePrompt = true;
  const label = shortAddr(address);
  const acctSuffix = label ? ` (${label})` : '';
  log(walletChanged ? `wallet changed: re-approval requested for ${origin}${acctSuffix}` : `connection request from ${origin}${acctSuffix}`);
  return new Promise((resolve) => {
    box.hidden = false;
    box.textContent = walletChanged
      ? `Active wallet changed: ${origin} was previously connected to a different wallet. Connect current wallet${acctSuffix} to ${origin}? `
      : `${origin} wants to connect to your Ironbond wallet${acctSuffix} (view your address and send signing requests). `;
    const yes = document.createElement('button');
    const no = document.createElement('button');
    yes.id = 'site-approve';
    yes.textContent = 'Approve';
    no.id = 'site-reject';
    no.textContent = 'Reject';
    const finish = (ok) => {
      pendingSitePrompt = false;
      box.hidden = true;
      box.textContent = '';
      log(`site connection ${ok ? 'approved' : 'rejected'}: ${origin}`);
      resolve({ result: ok });
      if (ok) setTimeout(refreshSites, 50);
    };
    yes.onclick = () => finish(true);
    no.onclick = () => finish(false);
    box.append(yes, ' ', no);
  });
}

async function serve(method, params) {
  if (method === 'warn') {  // from the background's account check: text, or null to clear
    const w = document.getElementById('warning');
    if (params[0] && w.textContent !== params[0]) log(`WARNING: ${params[0]}`);
    w.textContent = params[0] || '';
    w.hidden = !params[0];
    return { result: null };
  }
  if (method === 'approveOrigin') {
    if (!params?.[0]) return { result: false };
    return promptApproveOrigin(String(params[0]), Boolean(params[1]), typeof params[2] === 'string' ? params[2] : '');
  }
  if (!client) return { error: { code: 4900, message: 'Ironbond device is not connected.' } };
  // Serialize all USB client operations (including the full two-step anti-exfil
  // signWithAntiExfil exchange) so background eth_accounts polling never collides
  // with or aborts an approved signature during H_AE_WAIT.
  return withClient(() => serveClient(method, params));
}

let clientQueue = Promise.resolve();
function withClient(fn) {
  const run = clientQueue.then(fn, fn);
  clientQueue = run.then(() => {}, () => {});
  return run;
}

async function serveClient(method, params) {
  if (!client) return { error: { code: 4900, message: 'Ironbond device is not connected.' } };
  if (method === 'address') {
    try {
      return { result: (await account()).address };  // checked against its public key: only a real address gets out
    } catch (e) {
      log(`address: ${e.message}`);
      return { error: { code: 4100, message: e instanceof AntiExfilError ? e.message : 'Could not read the address from the Ironbond device.' } };
    }
  }
  if (method === 'signTypedData') {
    let req, me, td, digest;
    const source = params[4] || 'unknown site';
    log(`typed-data request from ${source}`);
    try {
      me = await account();
      const sessionAddr = params[3];
      if (sessionAddr && me.address.toLowerCase() !== String(sessionAddr).toLowerCase())
        throw new Refused('Ironbond account unavailable; connect with eth_requestAccounts.');
      if (String(params[0]).toLowerCase() !== me.address.toLowerCase()) throw new Refused('Request is for a different account.');
      td = typeof params[1] === 'string' ? JSON.parse(params[1]) : params[1];
      const activeChain = params[2] !== undefined ? BigInt(params[2]) : null;
      const isHL = td?.domain?.name === 'HyperliquidSignTransaction' || td?.domain?.name === 'Exchange';
      if (!isHL && activeChain !== null && td?.domain?.chainId !== undefined && BigInt(td.domain.chainId) !== activeChain)
        throw new Refused(`Typed-data chainId (${td.domain.chainId}) does not match active chain (${activeChain}).`);
      const isSeaport = td?.domain?.name === 'Seaport';
      const isPermit = td?.primaryType === 'Permit' || td?.primaryType === 'PermitSingle' ||
        td?.primaryType === 'PermitBatch' || td?.domain?.name === 'Permit2';
      req = isHL
        ? hlTypedDataToRequest(td)
        : isSeaport
          ? seaportTypedDataToRequest(td, me.address)
          : isPermit
            ? permitTypedDataToRequest(td, me.address)
            : genericTypedDataToRequest(td, me.address);
      digest = hashTypedData(td);
    } catch (e) {
      const detail = td ? ` [domain=${td.domain?.name ?? '?'} primaryType=${td.primaryType ?? '?'} fields=${(td.types?.[td.primaryType] || []).map((f) => `${f.name}:${f.type}`).join(',')}]` : '';
      log(`refused before the device: ${e.message}${detail}`);
      return { error: { code: e instanceof Refused ? 4200 : 4100, message: e.message } };
    }
    return deviceSign(req, { digest, pubkey: me.pubkey, vOffset: 27 }, joinSignature);
  }
  if (method === 'personalSign') {
    let req, me;
    log(`message signing request from ${params[3] || params[2] || 'unknown site'}`);
    try {
      me = await account();
      const sessionAddr = params[4];
      if (sessionAddr && me.address.toLowerCase() !== String(sessionAddr).toLowerCase())
        throw new Refused('Ironbond account unavailable; connect with eth_requestAccounts.');
      if (String(params[1]).toLowerCase() !== me.address.toLowerCase()) throw new Refused('Request is for a different account.');
      req = personalSignToRequest(params[0], params[2], DEFAULT_PATH, params[3]);
      if (params[3] && req.bytes && /wants you to sign in/.test(new TextDecoder().decode(req.bytes)))
        log(`Sign-in request relayed by ${params[3]}: Ironbond can't see which website asked. Check the domain on the device.`);
    } catch (e) {
      log(`refused before the device: ${e.message}`);
      return { error: { code: e instanceof Refused ? 4200 : 4100, message: e.message } };
    }
    return deviceSign(req, { digest: personalDigest(req.bytes), pubkey: me.pubkey, vOffset: 27 }, joinSignature);
  }
  if (method === 'signTransaction') {
    const tx = params[0];
    const expectedAccount = params[1];
    const source = params[2] || 'unknown site';
    log(`transaction request from ${source}`);
    let me;
    try {
      me = await account();
    } catch (e) {
      log(`signTransaction: ${e.message}`);
      return { error: { code: 4100, message: e instanceof AntiExfilError ? e.message : 'Could not read the address from the Ironbond device.' } };
    }
    if (!expectedAccount || me.address.toLowerCase() !== String(expectedAccount).toLowerCase()) {
      return { error: { code: 4100, message: 'Ironbond account unavailable; connect with eth_requestAccounts.' } };
    }
    const unsigned = unsignedTx(tx);
    const sel = tx.data && tx.data.length >= 10 ? tx.data.slice(0, 10) : '0x';
    log(`tx: chain=${tx.chainId} to=${tx.to} sel=${sel} data=${tx.data ? (tx.data.length - 2) / 2 : 0}B`);
    const req = { type: MSG.SIGN_EVM_TX, payload: concat(tlv(T.PATH, DEFAULT_PATH), tlv(T.RAW, unsigned)) };
    return deviceSign(req, { digest: keccak256(unsigned), pubkey: me.pubkey, vOffset: 0 },
      (sig) => '0x' + Array.from(signedTx(tx, sig), (b) => b.toString(16).padStart(2, '0')).join(''));
  }
  return { error: { code: 4200, message: 'Unsupported' } };
}

function connectBgPort() {
  if (bgPort) return;
  try {
    const port = chrome.runtime.connect({ name: 'ironbond-device' });
    bgPort = port;
    port.postMessage({ kind: 'status', connected: !!client });
    port.onMessage.addListener((msg) => {
      if (msg?.kind !== 'device') return;
      serve(msg.method, msg.params)
        .then((res) => port.postMessage({ kind: 'device-reply', reqId: msg.reqId, res }))
        .catch((e) => port.postMessage({
          kind: 'device-reply',
          reqId: msg.reqId,
          res: { error: { code: -32603, message: e?.message || 'Internal device handler error' } },
        }));
    });
    port.onDisconnect.addListener(() => {
      if (bgPort === port) bgPort = null;
      setTimeout(connectBgPort, 500);
    });
  } catch { /* extension unloading */ }
}

connectBgPort();

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Only accept wakeups from our own background service worker (never content scripts or tabs).
  if (sender.id !== chrome.runtime.id || sender.tab) return false;
  if (msg?.kind === 'device-wake') {
    connectBgPort();
    sendResponse({ ok: true });
    return false;
  }
  return false;
});

refreshSites();

// ---- WalletConnect bridge (Rabby and other apps that sign through WalletConnect) ----
// Lives here because this tab stays open with the device; a service worker would be
// suspended and drop the relay connection. Requests go through the same background
// handler (and device review) as a website's.
const CHAIN_IDS = [1, 10, 999, 8453, 42161, 11155111];
// RAM-only session storage: WalletConnect session addresses (including hidden 25th-word
// wallets) are never written to browser profile disk.
const wcMem = new Map();
const wcStore = {
  get: async (k) => chrome.storage?.session ? (await chrome.storage.session.get(k))[k] : wcMem.get(k),
  set: (k, v) => chrome.storage?.session ? chrome.storage.session.set({ [k]: v }) : (wcMem.set(k, v), Promise.resolve()),
};
const $ = (id) => document.getElementById(id);
let wc = null;

function renderSessions() {
  const box = $('wc-sessions');
  box.textContent = '';
  for (const s of wc?.listSessions() ?? []) {
    const row = document.createElement('div');
    row.className = 'wc-session';
    row.textContent = `Connected: ${s.peer?.name ?? '?'} (${s.peer?.url ?? '?'}), ${s.chains.length} chains, until ${new Date(s.expiry * 1000).toLocaleDateString()} `;
    const b = document.createElement('button');
    b.textContent = 'Disconnect';
    b.onclick = () => wc.disconnect(s.topic).then(renderSessions);
    row.append(b);
    box.append(row);
  }
}

let pendingWcProposal = false;
const safeMetaStr = (v, fallback, max = 96) => {
  if (typeof v !== 'string') return fallback;
  // Strip ASCII control chars and Unicode BiDi override/isolate controls against UI spoofing.
  const clean = v.replace(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, '').trim();
  return clean ? clean.slice(0, max) : fallback;
};

async function showProposal(p) {
  const box = $('wc-proposal');
  const peerName = safeMetaStr(p?.peer?.name, 'An app');
  const peerUrl = safeMetaStr(p?.peer?.url, 'no URL', 160);
  if (pendingWcProposal || !box.hidden) {  // synchronous lock prevents async TOCTOU clickjacking overwrite
    wc?.reject(p.id).catch(() => {});
    log(`WalletConnect: rejected overlapping proposal from ${peerName}`);
    return;
  }
  pendingWcProposal = true;
  try {
    const initial = await serve('address', []);
    if (initial.error || typeof initial.result !== 'string') {
      pendingWcProposal = false;
      wc?.reject(p.id).catch(() => {});
      log(`WalletConnect: rejected proposal from ${peerName} (connect & unlock device first)`);
      return;
    }
    const initialAddr = initial.result;
    const shortAddr = `${initialAddr.slice(0, 8)}...${initialAddr.slice(-6)}`;
    box.hidden = false;
    box.textContent = `${peerName} (${peerUrl}) wants to connect to active wallet ${shortAddr}. `;
    const yes = document.createElement('button'), no = document.createElement('button');
    yes.id = 'wc-approve';
    yes.textContent = 'Approve';
    no.textContent = 'Reject';
    const done = (msg) => { pendingWcProposal = false; box.hidden = true; log(msg); renderSessions(); };
    let busy = false;
    yes.onclick = async () => {
      if (busy) return;
      busy = true;
      yes.disabled = no.disabled = true;
      // Re-verify active address after approval to prevent hidden-wallet switch TOCTOU.
      const addr = await serve('address', []);
      if (addr.error || addr.result.toLowerCase() !== initialAddr.toLowerCase()) {
        try { await wc.reject(p.id); } catch { /* ignore */ }
        done('WalletConnect: cancelled because active wallet changed or disconnected');
        return;
      }
      try {
        await wc.approve(p.id, addr.result, CHAIN_IDS);
        done(`WalletConnect: connected to ${peerName} (${shortAddr})`);
      } catch (e) { done(`WalletConnect: could not connect (${e.message})`); }
    };
    no.onclick = async () => {
      if (busy) return;
      busy = true;
      yes.disabled = no.disabled = true;
      try {
        await wc.reject(p.id);
        done('WalletConnect: rejected');
      } catch (e) {
        done(`WalletConnect: rejected locally (${e?.message || 'relay error'})`);
      }
    };
    box.append(yes, ' ', no);
  } catch (e) {
    pendingWcProposal = false;
    box.hidden = true;
    box.textContent = '';
    wc?.reject(p?.id).catch(() => {});
    log(`WalletConnect: proposal failed (${e?.message || e})`);
  }
}

async function startWalletConnect() {
  wc?.stop();
  wc = null;
  pendingWcProposal = false;
  const pbox = $('wc-proposal');
  if (pbox) { pbox.hidden = true; pbox.textContent = ''; }
  const projectId = $('wc-project').value.trim();
  if (!projectId) return;
  // Development: tests point the bridge at a local relay (?wcRelay=ws://127.0.0.1:port).
  const dev = new URLSearchParams(location.search).get('wcRelay');
  wc = new WalletConnectWallet({
    projectId,
    relayUrl: dev && /^ws:\/\/127\.0\.0\.1:\d+$/.test(dev) ? dev : 'wss://relay.walletconnect.org',
    metadata: { name: 'Ironbond', description: 'Clear-signing hardware wallet', url: 'https://github.com/zoan37/ironbond', icons: [] },
    store: wcStore,
    log,
    onChange: renderSessions,
    onRevoke: (topic) => { chrome.runtime.sendMessage({ kind: 'wc-revoke', topic }).catch(() => {}); },
    onProposal: showProposal,
    onRequest: async ({ topic, deadline, method, params, chainId, peer, address }) => {
      const peerLabel = safeMetaStr(peer?.name, '') || safeMetaStr(peer?.url, 'a WalletConnect app', 160);
      log(`WalletConnect: ${peerLabel} asks ${method} on chain ${chainId}`);
      const out = await chrome.runtime.sendMessage({ kind: 'wc-rpc', topic, deadline, method, params, chainId, peer: peerLabel, address });
      return out ?? { error: { code: -32603, message: 'No answer from the extension' } };
    },
  });
  try {
    await wc.start();
    log('WalletConnect relay connected');
  } catch (e) { log(`WalletConnect: ${e.message}`); }
  renderSessions();
}

$('wc-project').onchange = async () => { await chrome.storage.local.set({ wcProjectId: $('wc-project').value.trim() }); startWalletConnect(); };
$('wc-pair').onclick = async () => {
  if (!wc) return log('WalletConnect: enter a project ID first');
  try {
    await wc.pair($('wc-uri').value);
    $('wc-uri').value = '';
    log('WalletConnect: paired; waiting for the app to propose a session...');
  } catch (e) { log(`WalletConnect: ${e.message}`); }
};
chrome.storage.local.get('wcProjectId').then(({ wcProjectId }) => { if (wcProjectId) { $('wc-project').value = wcProjectId; startWalletConnect(); } });
