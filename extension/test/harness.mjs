// Shared harness for the browser tests: the real extension in a throwaway headless
// Chromium profile, connected to the simulator through tools/sim_ws_bridge.mjs, and
// a synthetic dapp page. Dependency-free: Chrome DevTools Protocol over Node's
// built-in WebSocket.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { startBridge } from '../../tools/sim_ws_bridge.mjs';

export const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../..');
export const ACCOUNT = '0x9858effd232b4033e47d90003d41ec34ecaeda94';  // m/44'/60'/0'/0/0 of the test seed
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const hexb = (h) => new Uint8Array(Buffer.from(h.replace(/^0x/, ''), 'hex'));

let failures = 0;
export const check = (cond, msg) => { console.log((cond ? 'ok    ' : 'FAIL  ') + msg); if (!cond) failures++; };
export const failed = () => failures;

// Minimal CDP client (flattened sessions).
class Cdp {
  constructor(url) { this.ws = new WebSocket(url); this.id = 0; this.pending = new Map(); this.events = []; }
  open() {
    this.ws.onmessage = (e) => {
      const m = JSON.parse(e.data);
      if (m.id && this.pending.has(m.id)) { const p = this.pending.get(m.id); this.pending.delete(m.id); m.error ? p.reject(new Error(m.error.message)) : p.resolve(m.result); }
      else this.events.push(m);
    };
    return new Promise((r, j) => { this.ws.onopen = r; this.ws.onerror = j; });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    this.ws.send(JSON.stringify({ id, method, params, sessionId }));
    return new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
  }
  async evaluate(sessionId, expression) {
    const r = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  }
  async page(url) {
    const { targetId } = await this.send('Target.createTarget', { url });
    const { sessionId } = await this.send('Target.attachToTarget', { targetId, flatten: true });
    await this.send('Runtime.enable', {}, sessionId);
    return sessionId;
  }
}

export const freePort = () => new Promise((res) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => res(port)); }); });

// Simulator + bridge + Chromium with the extension, every chain's RPC pointed at
// rpcUrl (must be http://127.0.0.1:<port>/), and a dapp page. Returns
// { cdp, dev, dapp, call(method, params), close() }.
export async function launch(rpcUrl, deviceQuery = '') {  // deviceQuery: extra device-tab parameters (e.g. &wcRelay=...)
  const [SIM, BRIDGE, WEB, CDP] = [await freePort(), await freePort(), await freePort(), await freePort()];
  const procs = [];
  const profile = mkdtempSync(path.join(os.tmpdir(), 'clearsign-browser-test-'));
  const web = http.createServer((_req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end('<!doctype html><title>dapp</title><h1>Synthetic dapp</h1>'); });
  let bridge;
  const close = async () => {
    bridge?.close();
    for (const p of procs) p.kill();
    web.close();
    await sleep(300);
    rmSync(profile, { recursive: true, force: true });  // the throwaway profile this harness created
  };
  try {
    procs.push(spawn(path.join(ROOT, 'build/host/sim'), ['--serve', 'approve'], { env: { ...process.env, CLEARSIGN_SIM_PORT: String(SIM) }, stdio: 'ignore' }));
    for (let i = 0; i < 100; i++) {  // wait until the simulator is listening
      const up = await new Promise((res) => { const c = net.connect(SIM, '127.0.0.1', () => { c.destroy(); res(true); }); c.on('error', () => res(false)); });
      if (up) break;
      await sleep(50);
    }
    bridge = await startBridge(BRIDGE, SIM);
    await new Promise((r) => web.listen(WEB, '127.0.0.1', r));
    procs.push(spawn(process.env.CHROMIUM || 'chromium', ['--headless=new', `--user-data-dir=${profile}`, `--remote-debugging-port=${CDP}`,
      `--load-extension=${path.join(ROOT, 'extension')}`, `--disable-extensions-except=${path.join(ROOT, 'extension')}`,
      '--no-first-run', '--no-default-browser-check', '--disable-gpu', 'about:blank'], { stdio: 'ignore' }));

    let wsUrl;
    for (let i = 0; i < 100 && !wsUrl; i++) {
      try { wsUrl = (await (await fetch(`http://127.0.0.1:${CDP}/json/version`)).json()).webSocketDebuggerUrl; } catch { await sleep(100); }
    }
    const cdp = new Cdp(wsUrl);
    await cdp.open();
    let extId;
    for (let i = 0; i < 50 && !extId; i++) {
      const { targetInfos } = await cdp.send('Target.getTargets');
      // Our service worker, not one of Chromium's built-in component extensions.
      extId = targetInfos.map((t) => t.url.match(/^chrome-extension:\/\/([a-p]{32})\/src\/background\.js$/)?.[1]).find(Boolean);
      if (!extId) await sleep(100);
    }
    check(!!extId, `extension loaded (${extId})`);

    // Right after startup the extension may not be registered yet, and the tab gets
    // Chromium's error page instead: navigate again until the extension page is up.
    const devUrl = `chrome-extension://${extId}/device.html?sim=ws://127.0.0.1:${BRIDGE}${deviceQuery}`;
    const dev = await cdp.page(devUrl);
    const devReady = () => cdp.evaluate(dev, `location.protocol === 'chrome-extension:' && document.readyState === 'complete' && !!globalThis.chrome?.storage?.local`);
    for (let i = 0; i < 100 && !(await devReady()); i++) {
      await sleep(100);
      if (i % 10 === 9) await cdp.send('Page.navigate', { url: devUrl }, dev);
    }
    check(await devReady(), 'device tab loaded the extension page');
    await cdp.evaluate(dev, `chrome.storage.local.set({ rpcOverride: ${JSON.stringify(rpcUrl)} })`);
    for (let i = 0; i < 50; i++) {
      if ((await cdp.evaluate(dev, `document.getElementById('status').textContent`)).startsWith('Connected')) break;
      await sleep(100);
    }
    check((await cdp.evaluate(dev, `document.getElementById('status').textContent`)).startsWith('Connected to simulator'), 'device tab connected to the simulator through the bridge');

    const dapp = await cdp.page(`http://127.0.0.1:${WEB}/`);
    for (let i = 0; i < 100 && !(await cdp.evaluate(dapp, '!!window.ethereum')); i++) await sleep(50);  // no fixed sleeps: CI machines are slow
    const call = (method, params = []) => cdp.evaluate(dapp, `window.ethereum.request(${JSON.stringify({ method, params })}).then((r) => ({ r }), (e) => ({ code: e.code, message: e.message }))`);
    return { cdp, dev, dapp, call, close, web: `127.0.0.1:${WEB}` };
  } catch (e) {
    await close();
    throw e;
  }
}
