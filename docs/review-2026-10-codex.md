# External review, October 2026 (Codex, gpt-6.1-sol, reasoning high)

Three read-only reviews: the signing path, keys and hardening, and the
extension/WalletConnect/supply chain. 24 findings (one reported twice). Each was
checked against the code before acting on it.

## Fixed

| Finding | Fix |
|---|---|
| Permit deadlines: `seconds * 1000` wrapped, so a huge deadline displayed as a near date | `format_utc()` takes seconds; past year 9999 it says "never" |
| The host picks the derivation path, but no review showed which account signs | Every review has a **From** field: account index (and address for EVM/Solana); PSBTs show the inputs' account(s) |
| BTC: "not before ..." shown when every input's sequence is final (lock time not enforced) | Shows "none (every input is final)" |
| Monero integrated addresses (106 chars) lost 5 characters when grouped for display | Grouping buffer sized for the longest field |
| Solana token amounts and symbols truncated in the label | Full amount in the label; **any** field that doesn't fit now refuses the request (`intent.overflow`) instead of being cut or dropped. This also caught an existing label ("Network fee (max, incl. priority)") that was being cut |
| A Monero key-image session survived a passphrase switch | Sessions (key images, Monero transfer, PSBT signatures, anti-exfil) end whenever the device takes the screen (lock, PIN, passphrase, menus) |
| Hyperliquid agent history evicted old agents after 64, so they could be re-approved | A 4096-bit Bloom filter remembers every agent ever approved |
| Fault attack: one skipped instruction in Ed25519 signing gives the key away (S = h·a) | Every signature (ECDSA, BIP340, Ed25519) is verified on the device before release, result read twice |
| ATECC608: the first reset-key write was encrypted under slot 5's fresh value, zeros, so a bus recording decrypts it | Fresh chips hold a bootstrap key from the pairing key (`atc_bootstrap_key`), written at bring-up |
| BIP39 words looked up by secret index at every unlock | Fixed-scan lookup; covered by the valgrind constant-time test |
| TROPIC01 record erased then rewritten on every attempt: a power cut in between lost it | Records alternate between R-memory slots 510/511 with a sequence number and checksum |
| Any SE error (bus, session) wiped the wallet | Only an explicit lockout (`SE_LOCKED`) wipes; other errors return `KS_ERROR` |
| `sign_firmware.py sign` truncated the image before reading it | Read, sign, write to a temp file, `os.replace` |
| Python image verifier accepted headers the C verifier rejects | Same header checks as `fwimage.c`; hashes the real header |
| Device-provided error text was forwarded to dapps (a channel for a malicious device) | Fixed extension-written errors; device text stays in the device tab's log; the address handed out is recomputed from the public key |
| Zero-padded r/s passed anti-exfil checks and reached the dapp (a covert channel) | Exactly 32-byte r and s, v in {0,1}+offset, re-serialized from the verified values |
| WalletConnect: methods outside the session, expired sessions and requests were served | Rejected (5101, 6100, 8000) |
| CI setup re-pinned the oracle hashes from whatever it downloaded | Setup installs the committed pins with `--require-hashes`; re-pinning is `setup.sh --repin`, and its diff is reviewed |

## Not changed (and why)

- **CI runs each branch's own `tools/ci.sh` as the runner's user, so a malicious
  branch could tamper with later runs.** True, and accepted: the CI box only runs
  this private repository's own branches, the same code that runs on the laptop.
  If outside contributions are ever tested there, each run moves to a disposable
  container first.
- **WalletConnect SIWE requests skip the extension's domain check.** By design: the
  extension can't know which site a paired wallet app (Rabby) serves, the peer
  is one the user paired, and the device always shows the sign-in domain.
- **Software AES (OPTIGA shielded connection) indexes S-boxes by key-dependent
  values.** True for the portable build. On the U585 the PAL moves to the hardware
  AES unit (part of the port work); the host build is only for development.
- **v1 → v2 keystore migration is not atomic.** True: a power cut mid-migration
  means restoring from the words, which works (same words, same reset keys). The
  misleading comment is fixed. The same holds for setting a new PIN.
