# Clearsign extension (dev skeleton)

Connects web apps to the device. **The extension isn't a trust boundary.** It only
forwards requests; the device decodes everything itself and refuses what it can't show.

- `src/proto.js`: the protocol codec, mirroring `firmware/ui/include/proto.h`.
- `src/requests.js`: maps requests to device messages.
  - `eth_signTypedData_v4` for Hyperliquid user actions (withdraw, usdSend, spotSend,
    approveAgent). Hyperliquid L1 "phantom agent" actions are refused (trade through an
    agent wallet instead).
  - `eth_signTypedData_v4` for token permits: EIP-2612 `Permit` (owner must be this
    account) and Uniswap Permit2 `PermitSingle`. The device shows token, spender,
    allowance and expiry, and marks unlimited or long-lived permits as dangerous.
    Other typed data (Permit2 batch, Seaport orders, …) is refused.
  - An EIP-1559 RLP builder for transactions and the signed result.
- `src/antiexfil.js` (+ `secp256k1.js`, `keccak.js`, `eip712.js`, no npm dependencies):
  every signature uses anti-exfil and is verified against a digest computed here before it
  is returned. See `docs/anti-exfil.md`.
- `src/rpc.js`: chain RPC. Read-only methods (`eth_call`, `eth_getBalance`, …) are
  forwarded. For `eth_sendTransaction` it fills in missing nonce, gas (+20%) and fees,
  the device signs, and the extension broadcasts with `eth_sendRawTransaction`. The RPC
  is not trusted: the device shows every field it signs. Endpoints are public ones for
  development (they see your address and IP).
- `src/inpage.js`: EIP-1193 provider, announced via EIP-6963.
- `src/relay.js`, `src/background.js`: plumbing between the page and the device tab.
- `device.html`, `src/device.js`: the tab that holds the USB connection (Web Serial for
  the ESP32-S3 dev board; WebHID for the final device).

**Tested:** `proto.js` and `requests.js` against the simulator, with signatures and signed
transactions checked byte for byte against the Hyperliquid SDK and eth-account; `rpc.js`
against a fake RPC. **Untested:** the browser glue and the live RPC endpoints. They need
Chrome plus a real device. Not supported yet: `personal_sign`, contract deployment,
access lists.

```sh
node extension/test/protocol.test.mjs     # from the repo root; needs build/host/sim
node extension/test/rpc.test.mjs
node extension/test/antiexfil.test.mjs
```

Load it: chrome://extensions → Developer mode → Load unpacked → this folder. Then click
the toolbar icon to open the device tab and connect.
