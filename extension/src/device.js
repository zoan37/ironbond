// Owns the USB connection (Web Serial for the ESP32-S3 dev board; WebHID for the
// final device later) and turns background requests into device requests.
import { AntiExfilError, addressOf, signWithAntiExfil } from './antiexfil.js';
import { hashTypedData, personalDigest } from './eip712.js';
import { keccak256 } from './keccak.js';
import { Client, MSG, T, concat, tlv } from './proto.js';
import { DEFAULT_PATH, Refused, hlTypedDataToRequest, joinSignature, permitTypedDataToRequest, personalSignToRequest, signedTx, unsignedTx } from './requests.js';

const statusEl = document.getElementById('status');
const logEl = document.getElementById('log');
let client = null;

const log = (line) => { logEl.textContent = `${new Date().toLocaleTimeString()}  ${line}\n` + logEl.textContent; };

async function open(port) {
  await port.open({ baudRate: 115200 });
  const writer = port.writable.getWriter();
  client = new Client((bytes) => writer.write(bytes));
  statusEl.textContent = 'Connected';
  log('device connected');
  const reader = port.readable.getReader();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      client.onData(value);
    }
  } finally {
    client = null;
    statusEl.textContent = 'Disconnected';
    log('device disconnected');
  }
}

document.getElementById('connect').onclick = async () => open(await navigator.serial.requestPort());

// Development: the simulator through tools/sim_ws_bridge.mjs. Signatures are still
// verified (anti-exfil), but a simulator holds a public test seed: never fund it.
function openSim(url) {
  const ws = new WebSocket(url);
  ws.binaryType = 'arraybuffer';
  ws.onopen = () => {
    client = new Client((bytes) => ws.send(bytes));
    statusEl.textContent = `Connected to simulator (${url})`;
    log('simulator connected (development only)');
  };
  ws.onmessage = (e) => client?.onData(new Uint8Array(e.data));
  ws.onclose = () => {
    client = null;
    statusEl.textContent = 'Disconnected';
    log(`simulator disconnected (is tools/sim_ws_bridge.mjs running?)`);
  };
}
document.getElementById('sim').onclick = () => openSim('ws://127.0.0.1:7778');
const simParam = new URLSearchParams(location.search).get('sim');
if (simParam && /^ws:\/\/127\.0\.0\.1:\d+$/.test(simParam)) openSim(simParam);
navigator.serial?.getPorts().then((ports) => ports[0] && open(ports[0]));

// The device's account, with its public key checked against the address.
async function account() {
  const me = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, DEFAULT_PATH));
  if (me.status !== 'ok' || !me.pubkey || addressOf(me.pubkey) !== me.address?.toLowerCase())
    throw new AntiExfilError('public key does not match the address');
  return me;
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
    return { error: { code: 4100, message: e.message } };
  }
  log(`device: ${out.status}${out.message ? ' (' + out.message + ')' : ''}`);
  if (out.status === 'ok') return { result: format(out) };
  return { error: { code: out.status === 'refused' ? 4200 : 4001, message: out.message || `Device ${out.status}` } };
}

async function serve(method, params) {
  if (method === 'warn') {  // from the background's account check: text, or null to clear
    const w = document.getElementById('warning');
    if (params[0] && w.textContent !== params[0]) log(`WARNING: ${params[0]}`);
    w.textContent = params[0] || '';
    w.hidden = !params[0];
    return { result: null };
  }
  if (!client) return { error: { code: 4900, message: 'Clearsign device is not connected.' } };
  if (method === 'address') {
    const out = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, DEFAULT_PATH));
    return out.status === 'ok' ? { result: out.address } : { error: { code: 4100, message: out.message } };
  }
  if (method === 'signTypedData') {
    let req, me, td;
    try {
      me = await account();
      if (String(params[0]).toLowerCase() !== me.address.toLowerCase()) throw new Refused('Request is for a different account.');
      td = typeof params[1] === 'string' ? JSON.parse(params[1]) : params[1];
      req = td?.domain?.name === 'HyperliquidSignTransaction' || td?.domain?.name === 'Exchange'
        ? hlTypedDataToRequest(td) : permitTypedDataToRequest(td, me.address);
    } catch (e) {
      log(`refused before the device: ${e.message}`);
      return { error: { code: e instanceof Refused ? 4200 : 4100, message: e.message } };
    }
    return deviceSign(req, { digest: hashTypedData(td), pubkey: me.pubkey, vOffset: 27 }, joinSignature);
  }
  if (method === 'personalSign') {
    let req, me;
    try {
      me = await account();
      if (String(params[1]).toLowerCase() !== me.address.toLowerCase()) throw new Refused('Request is for a different account.');
      req = personalSignToRequest(params[0], params[2]);
    } catch (e) {
      log(`refused before the device: ${e.message}`);
      return { error: { code: e instanceof Refused ? 4200 : 4100, message: e.message } };
    }
    return deviceSign(req, { digest: personalDigest(req.bytes), pubkey: me.pubkey, vOffset: 27 }, joinSignature);
  }
  if (method === 'signTransaction') {
    const tx = params[0];
    let me;
    try {
      me = await account();
    } catch (e) {
      return { error: { code: 4100, message: e.message } };
    }
    const unsigned = unsignedTx(tx);
    const req = { type: MSG.SIGN_EVM_TX, payload: concat(tlv(T.PATH, DEFAULT_PATH), tlv(T.RAW, unsigned)) };
    return deviceSign(req, { digest: keccak256(unsigned), pubkey: me.pubkey, vOffset: 0 },
      (sig) => '0x' + Array.from(signedTx(tx, sig), (b) => b.toString(16).padStart(2, '0')).join(''));
  }
  return { error: { code: 4200, message: 'Unsupported' } };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.kind !== 'device') return false;
  serve(msg.method, msg.params).then(sendResponse);
  return true;
});
