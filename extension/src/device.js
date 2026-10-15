// Owns the USB connection (Web Serial for the ESP32-S3 dev board; WebHID for the
// final device later) and turns background requests into device requests.
import { Client, MSG, T, tlv } from './proto.js';
import { DEFAULT_PATH, Refused, hlTypedDataToRequest, joinSignature } from './requests.js';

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

async function serve(method, params) {
  if (!client) return { error: { code: 4900, message: 'Clearsign device is not connected.' } };
  if (method === 'address') {
    const out = await client.request(MSG.GET_ADDRESS, tlv(T.PATH, DEFAULT_PATH));
    return out.status === 'ok' ? { result: out.address } : { error: { code: 4100, message: out.message } };
  }
  if (method === 'signTypedData') {
    let req;
    try {
      req = hlTypedDataToRequest(params[1]);
    } catch (e) {
      log(`refused before the device: ${e.message}`);
      return { error: { code: e instanceof Refused ? 4200 : 4100, message: e.message } };
    }
    log('Hyperliquid request sent to the device. Review it there.');
    const out = await client.request(req.type, req.payload);
    log(`device: ${out.status}${out.message ? ' (' + out.message + ')' : ''}`);
    if (out.status === 'ok') return { result: joinSignature(out) };
    return { error: { code: 4001, message: out.message || `Device ${out.status}` } };
  }
  return { error: { code: 4200, message: 'Unsupported' } };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.kind !== 'device') return false;
  serve(msg.method, msg.params).then(sendResponse);
  return true;
});
