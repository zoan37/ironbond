# Chain support plan

All chains come from a trezor-firmware fork. None of them needs anything chain-specific
in the hardware: the STM32U585 (2 MB flash, 786 KB SRAM) is the same MCU that runs all
of them on the Trezor Safe 3/5.

| Chain | Curve / key | Derivation | Firmware work |
|---|---|---|---|
| Bitcoin | secp256k1 | BIP44/49/84/86 | None; PSBT already supported |
| Dogecoin | secp256k1 | m/44'/3'/... | None |
| Ethereum | secp256k1 | m/44'/60'/0'/0/n | None (EIP-1559, EIP-712) |
| Arbitrum One | same key as ETH | same | Chain ID 42161 in our network definitions |
| Base | same key as ETH | same | Chain ID 8453 |
| Robinhood Chain | same key as ETH | same | EVM (Arbitrum Orbit). Chain ID from official docs (not filled in yet); stock-token definitions |
| Hyperliquid | same key as ETH | same | Readable EIP-712 screens for withdraw / transfer / approve-agent. Deposits are USDC over Arbitrum. HyperEVM is a standard EVM chain |
| Solana | ed25519 | m/44'/501'/n'/0' | Decoding exists for system, SPL token, stake and compute-budget programs. Unknown programs show raw data, which is the main blind-signing risk |
| Monero | ed25519 + Monero scheme | SLIP-10 m/44'/128'/n' | Exists and is the most complex app. Track the FCMP++/Carrot upgrade |

## Clear-signing rules (our layer on top of Trezor)

1. **Network banner on every EVM screen.** ETH, Arbitrum, Base, Hyperliquid and Robinhood
   Chain share one address, so the confirm screen shows a large, color-coded
   "BASE · 8453" first. EIP-155 stops replay; the banner stops *you* signing on the wrong chain.
2. **Own definitions signing key.** Trezor ships signed network and token lists; the fork signs
   its own with our key and adds Robinhood Chain tokens, Hyperliquid action types and
   commonly used Solana programs.
3. **No blind signing by default.** Unknown EIP-712 types and Solana programs need an
   explicit "I understand this is blind" setting.

## Host apps to test against

| Chain | App |
|---|---|
| BTC | Sparrow |
| EVM + Hyperliquid | Rabby (+ Hyperliquid web app via Rabby) |
| SOL | Solflare or Trezor Suite (check current hardware-wallet support) |
| XMR | Feather |
| DOGE | Trezor Suite (warns on unofficial firmware) |
