# Using Clearsign with Rabby (WalletConnect)

> **Status (2026-10-15): built and tested against WalletConnect's official SDK; not yet
> tried with the real Rabby and relay.** That needs a WalletConnect project ID (below).

Rabby supports a fixed list of hardware wallets, but it also accepts **any
WalletConnect wallet as a signer.** Clearsign's extension is one. Rabby then keeps its
own interface (portfolio, transaction checks), and every signature is still reviewed
and approved on the device.

## Setting it up

1. **Get a WalletConnect project ID.** It's free at [cloud.reown.com](https://cloud.reown.com).
   The relay requires one per wallet app.
2. **Enter it in the Clearsign device tab** (click the extension icon), under "Use with
   Rabby".
3. **In Rabby:** Add address → Wallet Connect. Switch the QR panel to "URL" and copy
   the `wc:` link.
4. **Paste the link into the Clearsign tab** and click "Connect app". When the tab shows
   "Rabby (https://rabby.io) wants to use this device", click Approve.

Rabby now shows the device's account. Keep the Clearsign tab open: it holds both the
USB connection and the WalletConnect link. Sessions last 7 days and survive tab
reloads. "Disconnect" in either app ends one.

## What happens to each request

| Rabby sends | Clearsign does |
|---|---|
| `eth_sendTransaction` (legacy `gasPrice`, with its own nonce and gas) | Signs it as EIP-1559, with fees from the chain RPC, and broadcasts it. Same path and checks as a website's transaction |
| `personal_sign` | Same as from a website, with one difference: a **Sign-In-With-Ethereum** message isn't checked against the asking website, because Rabby doesn't say which site it is serving. The device shows the domain, Rabby checks it, and the tab logs a note |
| `eth_signTypedData` (Rabby's name for v4) | Same as `eth_signTypedData_v4`: permits and Hyperliquid actions are shown in full; anything else is refused |
| `eth_sign` | Never offered, so it can't be asked |

Chains: Ethereum, Optimism, HyperEVM, Base, Arbitrum and Sepolia. The session offers
only the ones Rabby asks for.

## How it's built

`extension/src/walletconnect.js` is our own WalletConnect v2 wallet:
- **No npm dependencies.** Like the rest of the extension, it uses WebCrypto for
  X25519, Ed25519, HKDF and SHA-256, plus our ChaCha20-Poly1305
  (`chacha20poly1305.js`).
- **It runs in the device tab.** An MV3 service worker would be suspended and drop the
  relay connection.

**What the relay sees:**
- Only encrypted messages, topic ids and timing.
- Your network address, and the extension's random relay identity (an Ed25519 key kept
  in the extension's storage).

**Hardening:**
- **No request is handled twice.** WalletConnect request ids increase, and the last one
  handled is stored per session, so a relay that redelivers after a reconnect can't
  replay one. Without this, the SDK dropped the session.
- **Only our own device tab can send WalletConnect requests to the background.** The
  background checks the sender's extension id and page.

## Tests

- **`extension/test/walletconnect.test.mjs`** (CTest):
  - ChaCha20-Poly1305 against Node's OpenSSL;
  - the X25519 + HKDF session key both ways;
  - envelopes, pairing links, did:key, and the namespaces offered.
- **`walletconnect.interop.test.mjs`:** WalletConnect's official SDK (sign-client 2.25.0,
  the dapp side Rabby uses) against our wallet, through a local relay.
  - The relay is `wc_relay.mjs`, which models the real relay's mailbox, per-client
    delivery, and the SDK's newer `wc_proposeSession`.
  - Checked: the SDK's own `relay-auth` accepts our login token; pairing; Rabby's
    namespaces; requests and errors; ping; a restart; disconnect.
- **`walletconnect.browser.test.mjs`:** the same SDK drives the real extension in
  headless Chromium and the simulator signs.
  - Covered: personal_sign, a relayed sign-in, Rabby's legacy-gas transaction on Base
    (sent as EIP-1559 with Rabby's nonce and gas), and an `eth_signTypedData` permit.
  - Every signature recovers to the account.
- **The SDK is a test oracle only.** It's pinned with integrity hashes in
  `tools/ci/wc-oracle/package-lock.json` and installed on the CI box with
  `npm ci --ignore-scripts`. It is never part of the extension.
