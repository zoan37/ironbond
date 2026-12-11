#!/usr/bin/env node
// Executable Lean 4 <-> Real Chrome Extension (extension/src/background.js) Bridge Check.
//
// Imports the Lean-4-emitted JS spec (`formal/lean/lean_spec_gen.mjs`, pretty-printed
// directly from proved CExpr ASTs in VerifiedCBridge.lean) and drives the REAL
// shipping `extension/src/background.js` service worker across all combinations of
// (hasBinding, boundAddr, activeAddr) to verify:
//   - eth_accounts matches `leanSpecExtAccountsExposed`
//   - personal_sign / eth_signTypedData_v4 / eth_sendTransaction match `leanSpecExtCanSign`
//   - wallet_switchEthereumChain matches `leanSpecExtCanSwitchChain`
//   - 25th-word decoy <-> hidden wallet switch never silently links accounts or writes to chrome.storage.local
import assert from 'node:assert/strict';
import { keccak256 } from '../../extension/src/keccak.js';
import {
  leanSpecExtAccountsExposed,
  leanSpecExtCanSign,
  leanSpecExtCanSwitchChain,
} from './lean_spec_gen.mjs';

function hexHash(hex) {
  const s = hex.startsWith('0x') ? hex.slice(2) : hex;
  const b = new Uint8Array(s.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  const h = keccak256(b);
  return '0x' + [...h].map((x) => x.toString(16).padStart(2, '0')).join('');
}

const ADDR_DECOY = '0x1111111111111111111111111111111111111111';
const ADDR_HIDDEN = '0x2222222222222222222222222222222222222222';
const ADDRS = [ADDR_DECOY, ADDR_HIDDEN];

// ---- Deterministic local fetch mock (zero network access) ----
globalThis.fetch = async (_url, init) => {
  const body = JSON.parse(init?.body ?? '{}');
  let result = '0x';
  switch (body.method) {
    case 'eth_getCode': result = '0x'; break;
    case 'eth_getTransactionCount': result = '0x1'; break;
    case 'eth_estimateGas': result = '0x5208'; break;
    case 'eth_maxPriorityFeePerGas': result = '0x3b9aca00'; break;
    case 'eth_gasPrice': result = '0x3b9aca00'; break;
    case 'eth_getBlockByNumber': result = { baseFeePerGas: '0x3b9aca00' }; break;
    case 'eth_sendRawTransaction': result = hexHash(body.params[0]); break;
    default: result = '0x0';
  }
  return {
    ok: true,
    status: 200,
    async json() { return { jsonrpc: '2.0', id: body.id ?? 1, result }; },
  };
};

// ---- Minimal Chrome MV3 API mock ----
const EXT_ID = 'ironbond-test-ext-id';
const connectListeners = [];
const messageListeners = [];
const sessionMem = {};
const localMem = {};
const localWrites = [];

function makeStorage(store, recordWrites) {
  return {
    async setAccessLevel() {},
    async get(keys) {
      if (typeof keys === 'string') return { [keys]: store[keys] };
      const out = {};
      for (const k of (Array.isArray(keys) ? keys : Object.keys(store))) {
        if (k in store) out[k] = store[k];
      }
      return out;
    },
    async set(obj) {
      if (recordWrites) localWrites.push(...Object.keys(obj));
      Object.assign(store, obj);
    },
    async remove(keys) {
      for (const k of (Array.isArray(keys) ? keys : [keys])) delete store[k];
    },
  };
}

globalThis.chrome = {
  runtime: {
    id: EXT_ID,
    getURL: (p) => `chrome-extension://${EXT_ID}/${p}`,
    onConnect: { addListener: (fn) => connectListeners.push(fn) },
    onMessage: { addListener: (fn) => messageListeners.push(fn) },
    async sendMessage() {},
  },
  action: { onClicked: { addListener() {} } },
  tabs: { async update() {}, async create() {} },
  windows: { async update() {} },
  storage: {
    local: makeStorage(localMem, true),
    session: makeStorage(sessionMem, false),
    onChanged: { addListener() {} },
  },
};

// Import the real shipping extension background service worker!
await import('../../extension/src/background.js');

// Attach a mock device-tab port and page port
let activeDeviceAddr = ADDR_DECOY;
let deviceAddrError = null;
let approveOriginDecision = true;
let onApproveOriginHook = null;
const deviceCalls = [];
const pageEvents = [];

let deviceOnMessage = null;
const devicePort = {
  name: 'ironbond-device',
  sender: { id: EXT_ID, url: `chrome-extension://${EXT_ID}/device.html`, tab: { id: 1, windowId: 1 } },
  onMessage: { addListener: (fn) => { deviceOnMessage = fn; } },
  onDisconnect: { addListener() {} },
  disconnect() { throw new Error('unexpected device port disconnect'); },
  postMessage(msg) {
    if (msg.kind !== 'device') return;
    deviceCalls.push({ method: msg.method, params: msg.params });
    let res;
    switch (msg.method) {
      case 'address': res = deviceAddrError ? { error: deviceAddrError } : { result: activeDeviceAddr }; break;
      case 'approveOrigin':
        if (onApproveOriginHook) onApproveOriginHook(msg.params);
        res = { result: approveOriginDecision };
        break;
      case 'warn': res = { result: null }; break;
      case 'personalSign': res = { result: '0x' + '11'.repeat(65) }; break;
      case 'signTypedData': res = { result: '0x' + '22'.repeat(65) }; break;
      case 'signTransaction': res = { result: '0x' + '33'.repeat(64) }; break;
      default: res = { error: { code: -32601, message: 'unknown' } };
    }
    queueMicrotask(() => deviceOnMessage({ kind: 'device-reply', reqId: msg.reqId, res }));
  },
};
for (const fn of connectListeners) fn(devicePort);
deviceOnMessage({ kind: 'status', connected: true });

function attachPagePort(origin) {
  const port = {
    name: 'ironbond-page',
    sender: { id: EXT_ID, tab: { id: 2 }, frameId: 0, origin },
    onMessage: { addListener() {} },
    onDisconnect: { addListener() {} },
    disconnect() { throw new Error(`unexpected page port disconnect for ${origin}`); },
    postMessage(msg) { pageEvents.push({ origin, ...msg }); },
  };
  for (const fn of connectListeners) fn(port);
}

function sendPageRpc(origin, method, params = []) {
  return new Promise((resolve) => {
    const sender = { id: EXT_ID, tab: { id: 2 }, frameId: 0, origin };
    for (const fn of messageListeners) {
      fn({ kind: 'rpc', method, params }, sender, resolve);
    }
  });
}

function sendDeviceMgmt(kind, extra = {}) {
  return new Promise((resolve) => {
    const sender = { id: EXT_ID, url: `chrome-extension://${EXT_ID}/device.html` };
    for (const fn of messageListeners) {
      fn({ kind, ...extra }, sender, resolve);
    }
  });
}

// Exhaustively test every (hasBinding, boundId, activeId) combination against Lean 4 spec!
let checks = 0;
let originIdx = 0;

for (const hasBinding of [false, true]) {
  for (const boundId of (hasBinding ? [0, 1] : [0])) {
    for (const activeId of [0, 1]) {
      const origin = `https://dapp-${originIdx++}.example`;
      attachPagePort(origin);

      // Establish initial origin binding if hasBinding is true
      if (hasBinding) {
        activeDeviceAddr = ADDRS[boundId];
        approveOriginDecision = true;
        const conn = await sendPageRpc(origin, 'eth_requestAccounts');
        assert.deepEqual(conn, { result: [ADDRS[boundId]] });
      }

      // Now switch hardware device to activeId (simulating decoy <-> 25th-word switch!)
      activeDeviceAddr = ADDRS[activeId];
      deviceCalls.length = 0;
      pageEvents.length = 0;

      // 1. eth_accounts <-> leanSpecExtAccountsExposed
      const accts = await sendPageRpc(origin, 'eth_accounts');
      const specExposed = leanSpecExtAccountsExposed(hasBinding, boundId, activeId);
      assert.equal(Array.isArray(accts.result) && accts.result.length === 1, specExposed,
        `eth_accounts mismatch: hasBinding=${hasBinding} bound=${boundId} active=${activeId}`);
      if (specExposed) {
        assert.equal(accts.result[0], ADDRS[activeId]);
      } else {
        assert.deepEqual(accts, { result: [] });
        // Plausible deniability: switching to a hidden 25th-word wallet MUST NOT emit
        // an unsolicited accountsChanged event (otherwise a decoy site can tell it apart
        // from a locked or unplugged device).
        assert.equal(
          pageEvents.filter((e) => e.origin === origin && e.event === 'accountsChanged').length,
          0,
          'eth_accounts mismatch must NOT emit accountsChanged oracle event',
        );
      }
      checks++;

      // 2. personal_sign <-> leanSpecExtCanSign
      deviceCalls.length = 0;
      const psig = await sendPageRpc(origin, 'personal_sign', ['0x68656c6c6f', ADDRS[activeId]]);
      const specCanSign = leanSpecExtCanSign(hasBinding, boundId, activeId);
      assert.equal(!psig.error, specCanSign,
        `personal_sign mismatch: hasBinding=${hasBinding} bound=${boundId} active=${activeId}`);
      assert.equal(deviceCalls.some((c) => c.method === 'personalSign'), specCanSign);
      if (!specCanSign) {
        assert.equal(psig.error.code, 4100);
        assert.ok(!/wallet changed|walletconnect/i.test(psig.error.message), `deniability leak in personal_sign: ${psig.error.message}`);
      }
      checks++;

      // 3. eth_signTypedData_v4 <-> leanSpecExtCanSign
      deviceCalls.length = 0;
      const tsig = await sendPageRpc(origin, 'eth_signTypedData_v4', [ADDRS[activeId], '{}']);
      assert.equal(!tsig.error, specCanSign,
        `eth_signTypedData_v4 mismatch: hasBinding=${hasBinding} bound=${boundId} active=${activeId}`);
      assert.equal(deviceCalls.some((c) => c.method === 'signTypedData'), specCanSign);
      if (!specCanSign) {
        assert.equal(tsig.error.code, 4100);
        assert.ok(!/wallet changed|walletconnect/i.test(tsig.error.message), `deniability leak in eth_signTypedData_v4: ${tsig.error.message}`);
      }
      checks++;

      // 4. eth_sendTransaction <-> leanSpecExtCanSign
      deviceCalls.length = 0;
      const txsig = await sendPageRpc(origin, 'eth_sendTransaction', [{ from: ADDRS[activeId], to: ADDR_DECOY, value: '0x0' }]);
      assert.equal(!txsig.error, specCanSign,
        `eth_sendTransaction mismatch: hasBinding=${hasBinding} bound=${boundId} active=${activeId}`);
      assert.equal(deviceCalls.some((c) => c.method === 'signTransaction'), specCanSign);
      if (!specCanSign) {
        assert.equal(txsig.error.code, 4100);
        assert.ok(!/wallet changed|walletconnect/i.test(txsig.error.message), `deniability leak in eth_sendTransaction: ${txsig.error.message}`);
      }
      checks++;

      // 5. wallet_switchEthereumChain <-> leanSpecExtCanSwitchChain
      const sw = await sendPageRpc(origin, 'wallet_switchEthereumChain', [{ chainId: '0x3e7' }]); // HyperEVM 999
      const specCanSwitch = leanSpecExtCanSwitchChain(hasBinding);
      assert.equal(!sw.error, specCanSwitch,
        `wallet_switchEthereumChain mismatch: hasBinding=${hasBinding}`);
      if (!specCanSwitch) assert.equal(sw.error.code, 4100);
      checks++;

      // 6. Hidden-wallet presence deniability on eth_requestAccounts:
      // an already-bound site MUST receive immediate uniform 4100 (no modal prompt)
      // when a different wallet is active, matching the locked/unplugged response.
      if (hasBinding && boundId !== activeId) {
        deviceCalls.length = 0;
        const rej = await sendPageRpc(origin, 'eth_requestAccounts');
        assert.equal(rej.error?.code, 4100);
        assert.ok(!deviceCalls.some((c) => c.method === 'approveOrigin'),
          'already-bound origin must NOT open approveOrigin prompt on wallet mismatch (hidden-wallet oracle)');
        // Binding must remain the original wallet
        activeDeviceAddr = ADDRS[boundId];
        const stillBound = await sendPageRpc(origin, 'eth_accounts');
        assert.deepEqual(stillBound, { result: [ADDRS[boundId]] });
        checks++;
      }

      // Clean up binding via site-revoke
      if (hasBinding) {
        await sendDeviceMgmt('site-revoke', { origin });
      }
    }
  }
}

// 7. eth_requestAccounts TOCTOU guard: switching wallet during approveOrigin prompt must abort and NOT bind!
{
  const toctouOrigin = 'https://toctou.example';
  attachPagePort(toctouOrigin);
  activeDeviceAddr = ADDR_DECOY;
  approveOriginDecision = true;
  onApproveOriginHook = (params) => {
    assert.equal(params[2], ADDR_DECOY, 'approveOrigin must display the pre-checked address');
    activeDeviceAddr = ADDR_HIDDEN; // user switches to hidden wallet before clicking Approve
  };
  const r = await sendPageRpc(toctouOrigin, 'eth_requestAccounts');
  onApproveOriginHook = null;
  assert.equal(r.error?.code, 4100, 'mid-prompt wallet switch must fail closed with 4100');
  const after = await sendPageRpc(toctouOrigin, 'eth_accounts');
  assert.deepEqual(after, { result: [] }, 'aborted TOCTOU must leave origin unbound');
  checks++;
}

// 8. Plausible deniability: locked/disconnected device returns uniform [] on eth_accounts
// AND identical 4100 error on signing calls (indistinguishable from switched hidden wallet)
{
  const denOrigin = 'https://deniable.example';
  attachPagePort(denOrigin);
  activeDeviceAddr = ADDR_DECOY;
  approveOriginDecision = true;
  assert.deepEqual(await sendPageRpc(denOrigin, 'eth_requestAccounts'), { result: [ADDR_DECOY] });
  deviceAddrError = { code: 4900, message: 'Ironbond device is not connected.' };
  const lockedRes = await sendPageRpc(denOrigin, 'eth_accounts');
  const lockedSign = await sendPageRpc(denOrigin, 'personal_sign', ['0x6869', ADDR_DECOY]);
  deviceAddrError = null;
  activeDeviceAddr = ADDR_HIDDEN;
  const hiddenSign = await sendPageRpc(denOrigin, 'personal_sign', ['0x6869', ADDR_DECOY]);
  assert.deepEqual(lockedRes, { result: [] }, 'disconnected/locked device must return [] like switched wallet');
  assert.deepEqual(lockedSign, hiddenSign, 'signing error on disconnected/locked must match switched hidden wallet');
  assert.equal(lockedSign.error?.code, 4100);
  await sendDeviceMgmt('site-revoke', { origin: denOrigin });
  checks++;
}

// 9. Mid-flight revocation TOCTOU guard (Round 4): revoking an origin while eth_accounts
// or personal_sign is awaiting the device MUST fail closed (never leak address or sign).
{
  const revOrigin = 'https://revoke-race.example';
  attachPagePort(revOrigin);
  activeDeviceAddr = ADDR_DECOY;
  approveOriginDecision = true;
  assert.deepEqual(await sendPageRpc(revOrigin, 'eth_requestAccounts'), { result: [ADDR_DECOY] });
  const acctP = sendPageRpc(revOrigin, 'eth_accounts');
  const signP = sendPageRpc(revOrigin, 'personal_sign', ['0x6869', ADDR_DECOY]);
  await sendDeviceMgmt('site-revoke', { origin: revOrigin });
  const [acctRes, signRes] = await Promise.all([acctP, signP]);
  assert.deepEqual(acctRes, { result: [] }, 'revoked mid-flight eth_accounts must return []');
  assert.equal(signRes.error?.code, 4100, 'revoked mid-flight personal_sign must fail closed with 4100');
  checks++;
}

// 10. RAM-only deniability invariant: chrome.storage.local NEVER stores origin bindings
assert.equal(localWrites.length, 0, `unexpected chrome.storage.local writes: ${localWrites}`);
checks++;

console.log(`PASS  Extension background.js <-> Lean 4 lean_spec_gen.mjs     ${checks} exact matches`);
