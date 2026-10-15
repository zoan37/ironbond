# Clearsign extension (dev skeleton)

Connects web apps to the device. **The extension isn't a trust boundary.** It only
forwards requests; the device decodes everything itself and refuses what it can't show.

- `src/proto.js`: the protocol codec, mirroring `firmware/ui/include/proto.h`.
- `src/requests.js`: maps `eth_signTypedData_v4` for Hyperliquid user actions (withdraw,
  usdSend, spotSend, approveAgent) to device requests. Hyperliquid L1 "phantom agent"
  actions are refused (trade through an agent wallet instead).
- `src/inpage.js`: EIP-1193 provider, announced via EIP-6963.
- `src/relay.js`, `src/background.js`: plumbing between the page and the device tab.
- `device.html`, `src/device.js`: the tab that holds the USB connection (Web Serial for
  the ESP32-S3 dev board; WebHID for the final device).

**Tested:** `proto.js` and `requests.js` against the simulator, with results checked against
the Hyperliquid SDK and eth-account. **Untested:** the browser glue. It needs Chrome plus a
real device. Not supported yet: `eth_sendTransaction`, which needs an RPC for nonce and
fees, and `personal_sign`.

```sh
node extension/test/protocol.test.mjs     # from the repo root; needs build/host/sim
```

Load it: chrome://extensions → Developer mode → Load unpacked → this folder. Then click
the toolbar icon to open the device tab and connect.
