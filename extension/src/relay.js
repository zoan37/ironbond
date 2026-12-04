// Content script (isolated world): page <-> extension background.
window.addEventListener('message', async (e) => {
  if (e.source !== window || e.data?.target !== 'ironbond-relay') return;
  const { id, method, params } = e.data;
  let reply;
  try {
    reply = await chrome.runtime.sendMessage({ kind: 'rpc', method, params, origin: window.location.origin });
  } catch (err) {
    reply = { error: { code: 4900, message: 'Ironbond extension is not reachable: ' + err.message } };
  }
  window.postMessage({ target: 'ironbond-inpage', id, ...reply }, window.location.origin);
});
