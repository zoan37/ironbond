// Runs in the page (MAIN world): an EIP-1193 provider, announced via EIP-6963
// so it shows up next to other wallets instead of replacing them.
(() => {
  const pending = new Map();
  const listeners = new Map();
  let nextId = 1;

  window.addEventListener('message', (e) => {
    if (e.source !== window || e.data?.target !== 'clearsign-inpage') return;
    const { id, result, error, event, data } = e.data;
    if (event) {
      for (const fn of listeners.get(event) || []) fn(data);
      return;
    }
    const p = pending.get(id);
    if (!p) return;
    pending.delete(id);
    if (error) p.reject(Object.assign(new Error(error.message), { code: error.code }));
    else p.resolve(result);
  });

  const provider = {
    isClearsign: true,
    request({ method, params }) {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject });
        window.postMessage({ target: 'clearsign-relay', id, method, params }, window.location.origin);
      });
    },
    on(event, fn) {
      if (!listeners.has(event)) listeners.set(event, new Set());
      listeners.get(event).add(fn);
      return provider;
    },
    removeListener(event, fn) {
      listeners.get(event)?.delete(fn);
      return provider;
    },
  };

  const icon = 'data:image/svg+xml;utf8,' + encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect x="4" y="2" width="24" height="28" rx="4" fill="none" stroke="%2350e6c8" stroke-width="2"/><rect x="8" y="6" width="16" height="12" fill="%2350e6c8"/></svg>');
  const info = Object.freeze({ uuid: crypto.randomUUID(), name: 'Clearsign', icon, rdns: 'dev.clearsign' });
  const announce = () =>
    window.dispatchEvent(new CustomEvent('eip6963:announceProvider', { detail: Object.freeze({ info, provider }) }));
  window.addEventListener('eip6963:requestProvider', announce);
  announce();
  if (!window.ethereum) window.ethereum = provider;
})();
