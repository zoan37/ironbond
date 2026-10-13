# Why a clear-case hardware wallet, and where wallets are heading

## What the clear case does and doesn't do

**Does:**
- Makes crude tampering visible: extra chips, bodge wires and swapped boards (the
  "modded Ledger" class of attack) stand out against a published reference photo.
- Strengthens the seal: glitter epoxy behind clear plastic gives every unit a random,
  photographable fingerprint that can't be recreated after the case is opened.
- Sends an honest signal: anyone can see there's no radio, battery or mystery chip.

**Doesn't:**
- Verify chips. A counterfeit or reprogrammed chip looks identical, and malicious firmware
  is invisible.
- Stop the most common losses: phishing, blind signing, bad seed backups and fake
  companion apps.

So the case is one layer in a stack:

1. Open firmware with **reproducible builds**: anyone can check the binary matches the source.
2. **Device attestation**: the device proves it's genuine and running signed firmware.
3. **Clear signing**: "withdraw 500 USDC on Arbitrum", not a hex hash.
4. **Clear case + per-unit seal fingerprint**: physical tamper evidence.

commercial hardware wallet already sells clear-case editions, so the case alone isn't a differentiator.
The full stack is.

## Where mainstream wallets are going

| Approach | What it is | Example |
|---|---|---|
| Secure enclave | The phone's own security chip (Apple Secure Enclave, Android StrongBox / Titan M) holds the key; Face ID or a fingerprint acts as the PIN | Built into phones |
| Passkeys | The wallet *is* a passkey, synced via iCloud or Google. No seed phrase. Uses the P-256 curve, so it needs a smart-contract account to verify signatures on Ethereum | Coinbase Smart Wallet |
| Smart-contract wallets | The account is a program with rules: multiple signers, spending limits, social recovery, session keys (ERC-4337, EIP-7702) | Safe |
| MPC | The key is split into shares (phone, server, backup) that sign together without ever being combined | Fireblocks, ZenGo |

These win on convenience, not peak security: phones have a huge attack surface, and
synced passkeys mean trusting Apple's or Google's cloud. Dedicated, open hardware stays the
strongest option for serious holdings.

**Fit:** this device can also act as the "big withdrawals need this" signer in a
smart-contract wallet, alongside a phone passkey for daily use.

## Product notes

- Firmware is a trezor-firmware fork (GPLv3): it has to be published, which fits the brand.
- Trezor's trademarks are not covered by that license, so the product needs its own name.
- "clearsign-wallet" is a working name.
- Even a USB-only device needs FCC/CE (unintentional radiator) testing before sale.
