// Owns the USB connection (Web Serial for the ESP32-S3 dev board; WebHID for the
// final device later) and turns background requests into device requests.
import { AntiExfilError, addressOf, signWithAntiExfil } from './antiexfil.js';
import { hashTypedData, personalDigest } from './eip712.js';
import { keccak256 } from './keccak.js';
import { Client, MSG, T, concat, tlv } from './proto.js';
import { DEFAULT_PATH, Refused, genericTypedDataToRequest, hlTypedDataToRequest, joinSignature, permitTypedDataToRequest, personalSignToRequest, seaportTypedDataToRequest, signedTx, unsignedTx } from './requests.js';
import { parsePoint } from './secp256k1.js';
import { WalletConnectWallet } from './walletconnect.js';

const statusEl = document.getElementById('status');
const logEl = document.getElementById('log');
const addrValEl = document.getElementById('addr-val');
const addrCopyBtn = document.getElementById('addr-copy');
const addrVerifyBtn = document.getElementById('addr-verify');
const addrRefreshBtn = document.getElementById('addr-refresh');
const btcValEl = document.getElementById('btc-val');
const btcCopyBtn = document.getElementById('btc-copy');
const btcVerifyBtn = document.getElementById('btc-verify');
const BTC_PATH = "m/84'/0'/0'/0/0";
let client = null;
let currentAddress = '';
let currentBtcAddress = '';
let connGen = 0;
let activeClose = null;
let connectChain = Promise.resolve();
let bgPort = null;

const log = (line) => { logEl.textContent = `${new Date().toLocaleTimeString()}  ${line}\n` + logEl.textContent; };

function setAddressUi(addr, note, btcAddr) {
  currentAddress = addr || '';
  currentBtcAddress = btcAddr || '';
  if (addrValEl) addrValEl.textContent = addr || note || 'Connect and unlock your device to view addresses.';
  if (addrCopyBtn) addrCopyBtn.disabled = !addr;
  if (addrVerifyBtn) addrVerifyBtn.disabled = !client;
  if (addrRefreshBtn) addrRefreshBtn.disabled = !client;
  if (btcValEl) btcValEl.textContent = btcAddr || (addr ? '—' : '—');
  if (btcCopyBtn) btcCopyBtn.disabled = !btcAddr;
  if (btcVerifyBtn) btcVerifyBtn.disabled = !client;
}

// Pure-JS RIPEMD-160 + Bech32 SegWit v0 verifier so BTC addresses returned over USB
// are independently verified against T_PUBKEY (33-byte compressed secp256k1 pubkey),
// matching ETH's pubkey-to-address check.
function ripemd160(msg) {
  const rl = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13];
  const rr = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11];
  const sl = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6];
  const sr = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11];
  const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
  const f = (j, x, y, z) => j < 16 ? (x ^ y ^ z) : j < 32 ? ((x & y) | (~x & z)) : j < 48 ? ((x | ~y) ^ z) : j < 64 ? ((x & z) | (y & ~z)) : (x ^ (y | ~z));
  const kl = (j) => j < 16 ? 0 : j < 32 ? 0x5a827999 : j < 48 ? 0x6ed9eba1 : j < 64 ? 0x8f1bbcdc : 0xa953fd4e;
  const kr = (j) => j < 16 ? 0x50a28be6 : j < 32 ? 0x5c4dd124 : j < 48 ? 0x6d703ef3 : j < 64 ? 0x7a6d76e9 : 0;
  const padLen = ((msg.length + 9 + 63) & ~63);
  const buf = new Uint8Array(padLen);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, (msg.length << 3) >>> 0, true);
  dv.setUint32(padLen - 4, Math.floor(msg.length / 0x20000000), true);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
  const x = new Uint32Array(16);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) x[i] = dv.getUint32(off + i * 4, true);
    let al = h0, bl = h1, cl = h2, dl = h3, el = h4;
    let ar = h0, br = h1, cr = h2, dr = h3, er = h4;
    for (let j = 0; j < 80; j++) {
      let t = (rotl((al + f(j, bl, cl, dl) + x[rl[j]] + kl(j)) >>> 0, sl[j]) + el) >>> 0;
      al = el; el = dl; dl = rotl(cl, 10); cl = bl; bl = t;
      t = (rotl((ar + f(79 - j, br, cr, dr) + x[rr[j]] + kr(j)) >>> 0, sr[j]) + er) >>> 0;
      ar = er; er = dr; dr = rotl(cr, 10); cr = br; br = t;
    }
    const t = (h1 + cl + dr) >>> 0;
    h1 = (h2 + dl + er) >>> 0; h2 = (h3 + el + ar) >>> 0; h3 = (h4 + al + br) >>> 0; h4 = (h0 + bl + cr) >>> 0; h0 = t;
  }
  const out = new Uint8Array(20), odv = new DataView(out.buffer);
  [h0, h1, h2, h3, h4].forEach((h, i) => odv.setUint32(i * 4, h, true));
  return out;
}
function bech32EncodeSegwitV0(hrp, prog20) {
  const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  const polymod = (vals) => {
    const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let chk = 1;
    for (const v of vals) {
      const b = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk ^= GEN[i];
    }
    return chk >>> 0;
  };
  const data = [0];
  let acc = 0, bits = 0;
  for (const b of prog20) {
    acc = (acc << 8) | b; bits += 8;
    while (bits >= 5) { bits -= 5; data.push((acc >>> bits) & 31); }
  }
  if (bits > 0) data.push((acc << (5 - bits)) & 31);
  const exp = [...[...hrp].map((c) => c.charCodeAt(0) >>> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31)];
  const pm = polymod([...exp, ...data, 0, 0, 0, 0, 0, 0]) ^ 1;
  const chk = [0, 1, 2, 3, 4, 5].map((i) => (pm >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...data, ...chk].map((d) => CHARSET[d]).join('')}`;
}
async function btcSegwitOf(pubkey33) {
  if (!pubkey33 || pubkey33.length !== 33) return null;
  // Verify pubkey33 is a valid compressed secp256k1 curve point before hashing.
  try { parsePoint(pubkey33); } catch { return null; }
  const sha = new Uint8Array(await crypto.subtle.digest('SHA-256', pubkey33));
  return bech32EncodeSegwitV0('bc', ripemd160(sha));
}

async function refreshAddress() {
  if (!client) { setAddressUi('', 'Connect and unlock your device to view addresses.'); return; }
  if (addrRefreshBtn) addrRefreshBtn.disabled = true;
  return withClient(async () => {
    if (!client) { setAddressUi('', 'Connect and unlock your device to view addresses.'); return; }
    try {
      const me = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, DEFAULT_PATH));
      if (me.status !== 'ok') {
        setAddressUi('', `Device ${me.status} — unlock on device, then click Refresh.`);
        return;
      }
      const check = me.pubkey && addressOf(me.pubkey);
      if (!check || check !== me.address?.toLowerCase()) {
        setAddressUi('', 'STOP: public key does not match address!');
        log('STOP: public key does not match the address');
        return;
      }
      let btcAddr = '';
      try {
        const btc = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, BTC_PATH));
        if (btc.status === 'ok' && btc.address) {
          const expectedBtc = btc.pubkey?.length === 33 ? await btcSegwitOf(btc.pubkey) : null;
          if (!expectedBtc || expectedBtc !== btc.address) {
            setAddressUi('', 'STOP: BTC public key missing or does not match address!');
            log('STOP: BTC public key missing or does not match the address');
            return;
          }
          btcAddr = btc.address;
        }
      } catch { /* ignore */ }
      setAddressUi(me.address, '', btcAddr);
    } catch (e) {
      setAddressUi('', 'Could not read address — unlock device and click Refresh.');
      log(`address read: ${e?.message || e}`);
    }
  });
}

if (addrCopyBtn) addrCopyBtn.onclick = async () => {
  if (!currentAddress) return;
  try {
    await navigator.clipboard.writeText(currentAddress);
    log('ETH address copied to clipboard');
  } catch (e) {
    log(`copy failed: ${e?.message || e}`);
  }
};
if (btcCopyBtn) btcCopyBtn.onclick = async () => {
  if (!currentBtcAddress) return;
  try {
    await navigator.clipboard.writeText(currentBtcAddress);
    log('BTC address copied to clipboard');
  } catch (e) {
    log(`copy failed: ${e?.message || e}`);
  }
};
if (addrRefreshBtn) addrRefreshBtn.onclick = () => refreshAddress();
if (addrVerifyBtn) addrVerifyBtn.onclick = async () => {
  if (!client) return;
  log('Compare ETH address on device screen and press OK...');
  return withClient(async () => {
    if (!client) return;
    try {
      const expected = await account();
      const me = await client.request(MSG.SHOW_ADDRESS, tlv(T.PATH, DEFAULT_PATH));
      if (me.status !== 'ok') {
        setAddressUi('', `ETH verify ${me.status} — re-check device before copying.`);
        log(`verify ETH: ${me.status}`);
        return;
      }
      if (!me.address || me.address.toLowerCase() !== expected.address) {
        setAddressUi('', 'STOP: verified ETH address mismatch!');
        log('STOP: verified ETH address does not match pubkey-derived address');
        return;
      }
      let btcAddr = '';
      try {
        const btc = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, BTC_PATH));
        if (btc.status === 'ok' && btc.address && btc.pubkey?.length === 33 &&
            (await btcSegwitOf(btc.pubkey)) === btc.address)
          btcAddr = btc.address;
      } catch { /* ignore */ }
      setAddressUi(me.address, '', btcAddr);
      log('ETH address verified on device');
    } catch (e) {
      log(`verify ETH failed: ${e?.message || e}`);
    }
  });
};
if (btcVerifyBtn) btcVerifyBtn.onclick = async () => {
  if (!client) return;
  log('Compare BTC address on device screen and press OK...');
  return withClient(async () => {
    if (!client) return;
    try {
      const expectedEth = await account();
      const btcCheck = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, BTC_PATH));
      if (btcCheck.status !== 'ok' || !btcCheck.address) {
        setAddressUi('', 'Could not verify BTC address.');
        return;
      }
      const expectedBtc = btcCheck.pubkey?.length === 33 ? await btcSegwitOf(btcCheck.pubkey) : null;
      if (!expectedBtc || expectedBtc !== btcCheck.address) {
        setAddressUi('', 'STOP: BTC public key missing or mismatch!');
        log('STOP: BTC public key missing or does not match address');
        return;
      }
      const me = await client.request(MSG.SHOW_ADDRESS, tlv(T.PATH, BTC_PATH));
      if (me.status !== 'ok') {
        setAddressUi('', `BTC verify ${me.status} — re-check device before copying.`);
        log(`verify BTC: ${me.status}`);
        return;
      }
      if (!me.address || me.address !== btcCheck.address) {
        setAddressUi('', 'STOP: verified BTC address mismatch!');
        log('STOP: verified BTC address does not match pubkey-derived address');
        return;
      }
      setAddressUi(expectedEth.address, '', me.address);
      log('BTC address verified on device');
    } catch (e) {
      log(`verify BTC failed: ${e?.message || e}`);
    }
  });
};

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
  if (me.status !== 'ok') throw new Error(`device answered ${me.status}`);
  const address = me.pubkey && addressOf(me.pubkey);
  if (!address || address !== me.address?.toLowerCase()) throw new AntiExfilError('public key does not match the address');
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
const safeMetaStr = (v, fallback, max = 96) =>
  (typeof v === 'string' && v.trim()) ? v.trim().slice(0, max) : fallback;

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
    onProposal: showProposal,
    onRequest: async ({ method, params, chainId, peer, address }) => {
      const peerLabel = safeMetaStr(peer?.name, '') || safeMetaStr(peer?.url, 'a WalletConnect app', 160);
      log(`WalletConnect: ${peerLabel} asks ${method} on chain ${chainId}`);
      const out = await chrome.runtime.sendMessage({ kind: 'wc-rpc', method, params, chainId, peer: peerLabel, address });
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
