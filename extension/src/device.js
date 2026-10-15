// Owns the USB connection (Web Serial for the ESP32-S3 dev board; WebHID for the
// final device later) and turns background requests into device requests.
import { Client, MSG, T, concat, tlv } from './proto.js';
import { DEFAULT_PATH, Refused, hlTypedDataToRequest, joinSignature, permitTypedDataToRequest, signedTx, unsignedTx } from './requests.js';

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
navigator.serial?.getPorts().then((ports) => ports[0] && open(ports[0]));

async function deviceSign(req, format) {
  log('Request sent to the device. Review it there.');
  const out = await client.request(req.type, req.payload);
  log(`device: ${out.status}${out.message ? ' (' + out.message + ')' : ''}`);
  if (out.status === 'ok') return { result: format(out) };
  return { error: { code: out.status === 'refused' ? 4200 : 4001, message: out.message || `Device ${out.status}` } };
}

async function serve(method, params) {
  if (!client) return { error: { code: 4900, message: 'Clearsign device is not connected.' } };
  if (method === 'address') {
    const out = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, DEFAULT_PATH));
    return out.status === 'ok' ? { result: out.address } : { error: { code: 4100, message: out.message } };
  }
  if (method === 'signTypedData') {
    let req;
    try {
      const me = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, DEFAULT_PATH));
      if (String(params[0]).toLowerCase() !== me.address?.toLowerCase()) throw new Refused('Request is for a different account.');
      const td = typeof params[1] === 'string' ? JSON.parse(params[1]) : params[1];
      req = td?.domain?.name === 'HyperliquidSignTransaction' || td?.domain?.name === 'Exchange'
        ? hlTypedDataToRequest(td) : permitTypedDataToRequest(td, me.address);
    } catch (e) {
      log(`refused before the device: ${e.message}`);
      return { error: { code: e instanceof Refused ? 4200 : 4100, message: e.message } };
    }
    return deviceSign(req, joinSignature);
  }
  if (method === 'signTransaction') {
    const tx = params[0];
    const req = { type: MSG.SIGN_EVM_TX, payload: concat(tlv(T.PATH, DEFAULT_PATH), tlv(T.RAW, unsignedTx(tx))) };
    return deviceSign(req, (sig) => '0x' + Array.from(signedTx(tx, sig), (b) => b.toString(16).padStart(2, '0')).join(''));
  }
  return { error: { code: 4200, message: 'Unsupported' } };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.kind !== 'device') return false;
  serve(msg.method, msg.params).then(sendResponse);
  return true;
});
