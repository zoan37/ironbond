// Content script (isolated world): page <-> extension background.
let eventPort = null;
function ensureEventPort() {
  if (eventPort || window.top !== window) return;
  try {
    const p = chrome.runtime.connect({ name: 'ironbond-page' });
    eventPort = p;
    p.onMessage.addListener((msg) => {
      if (msg?.event)
        window.postMessage({ target: 'ironbond-inpage', event: msg.event, data: msg.data }, window.location.origin);
    });
    p.onDisconnect.addListener(() => { if (eventPort === p) eventPort = null; });
  } catch { /* extension context invalidated */ }
}
ensureEventPort();

window.addEventListener('message', async (e) => {
  if (e.source !== window || e.data?.target !== 'ironbond-relay') return;
  ensureEventPort();
  const { id, method, params } = e.data;
  let reply;
  try {
    reply = await chrome.runtime.sendMessage({ kind: 'rpc', method, params, origin: window.location.origin });
  } catch (err) {
    reply = { error: { code: 4900, message: 'Ironbond extension is not reachable: ' + err.message } };
  }
  window.postMessage({ target: 'ironbond-inpage', id, ...reply }, window.location.origin);
});
