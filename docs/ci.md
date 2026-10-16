# CI

Every check the project has is in one script, `tools/ci.sh`, so a laptop run and a
CI run are the same thing. A spare machine on the LAN (the Beelink SER8, ssh host
`beelink`) runs it on every push and every night. There is no GitHub Actions and no
third-party runner: just a bare git repo, a hook, and two systemd user units.

## What runs

| Step | What |
|---|---|
| vendor | every vendored file matches `third_party/MANIFEST.sha256` |
| tests | the CTest suite: wallet/boot/keystore/proto unit tests, the TROPIC01 model, OPTIGA and ATECC608 drivers, the constant-time check under valgrind and its canary, and the extension's Node tests |
| host, sim_* | the simulator builds; the protocol, Bitcoin, Solana and Monero end-to-end tests run against it |
| browser | the real extension in headless Chromium (throwaway profile, synthetic dapp, fake RPC) |
| xmr_regtest, xmr_spend | monerod regtest: a view-only wallet imports the device's key images; the device signs Monero transfers (CLSAG, outputs it derived itself; range proof on the host) that monerod accepts and mines, and the recipient's wallet receives (`tools/xmr_regtest_test.py`, `tools/xmr_spend_regtest_test.py`) |
| btc_regtest | Bitcoin Core 31.1 on regtest builds PSBTs for the device's descriptors (SegWit, Taproot, mixed, anti-exfil, own change); the simulator signs; Core finalizes, accepts and mines them (`tools/btc_regtest_test.py`) |
| eth_mainnet_fork | Anvil forks Ethereum mainnet. Through the real extension the device signs an ETH send, a USDC transfer, an EIP-2612 USDC permit and a Permit2 PermitSingle, and mainnet's own USDC and Permit2 contracts accept them (`extension/test/anvil.test.mjs`). Reads state from a public RPC and never broadcasts to it; prints SKIP if it can't fork |
| u585, repro | the STM32U585 image builds, passes `check_firmware.sh`, and builds byte-identical twice |
| faultsim | the single-glitch simulation of the boot verifier |
| esp32s3, qemu | the ESP32-S3 dev image builds, passes `check_firmware.sh`, and boots in QEMU |
| fuzz | the three libFuzzer targets: 60 s each on a push, 1 h each at night |

**A step whose tool is missing prints SKIP, never PASS.** The summary ends with the
U585 image hash, which a signed release must match.

## Using it

```sh
git push                       # also queues a CI run; a desktop notification says how it went
tools/ci/status.sh             # the latest run's summary
tools/ci/status.sh 10          # names of the last 10 runs
ssh beelink cat ci/logs/<run>/<step>.log
VECENV=... TVLENV=... tools/ci.sh            # the same checks, here
```

**How a push reaches CI:**
- **The `pre-push` hook** also pushes the same commits to the `ci` remote
  (`beelink:ci/clearsign-wallet.git`).
- **The repo's `post-receive` hook** queues each commit and starts
  `clearsign-ci.service`.
- **The runner works through the queue** one commit at a time, in a reused work tree
  (incremental builds).
- **On the laptop,** a detached job waits for the result and shows it with
  `notify-send`.
- **A push never waits on CI and never fails because of it.** If the Beelink is
  off, you get a notification that the commit wasn't tested.

**Nightly:**
- `clearsign-ci-nightly.timer` starts a run on `main` at 02:30, with an hour of
  fuzzing per target.
- Fuzz corpora persist in `~/ci/corpus` and grow night after night.
- A push made during the nightly run waits in the queue until it finishes.

**One cross-machine check comes free.** The Beelink and the laptop run the same
`arm-none-eabi-gcc` 16.2.0, and the U585 image hash in each run's summary matches the
laptop's byte for byte: `de19178c…` at `b335a95`.

## Setup

```sh
VECENV=<oracle venv> TVLENV=<ts-tvl venv> tools/ci/setup.sh beelink
```

**The script is idempotent. It:**
- installs `valgrind`, `arm-none-eabi-gcc`, `arm-none-eabi-newlib`, `chromium`,
  `bitcoin-daemon` and `libslirp` (for ESP-IDF's QEMU) on the Beelink from the official
  Arch repos;
- turns on linger, so CI runs with nobody logged in;
- copies this laptop's ESP-IDF and its tools to the same paths;
- installs `~/ci`, the hooks and the units;
- adds the `ci` remote and the `pre-push` hook here.

**Test oracles** (embit, solders, eth-account, unicorn, ts-tvl, ...):
- These are installed only in CI virtualenvs. They are never vendored and never in
  firmware.
- `setup.sh` downloads the exact versions installed here and writes their SHA-256
  hashes to `tools/ci/oracles-vec.txt` and `oracles-tvl.txt`.
- The Beelink then installs them **offline** with `pip --require-hashes`, so it runs
  the same bits.
- A changed oracle shows up as a diff in those files.
- **Anvil (Foundry v1.8.3)** is installed as a single binary in `~/ci/bin`. The release
  tarball is checked against a pinned SHA-256 and against its GitHub build provenance:
  it was built by foundry-rs's release workflow from tag v1.8.3.

## A finding from the mainnet fork

**The test seed's account has an EIP-7702 delegation on real mainnet.** Its code is
`0xef0100…`; its key is public, so anyone could attach one.
- With code present, USDC and Permit2 check signatures with EIP-1271 through the
  attached contract instead of `ecrecover`, so even valid permits fail.
- The test clears the code on the fork to model an ordinary account.

**What this means for users:**
- A delegation on a user's own account would take over that account.
- The device refuses type-4 (EIP-7702) transactions by policy (`evm.c`), so it can't
  attach one.
- **The extension now warns when the account has code.** It checks `eth_getCode` on
  connect and before every signature, and shows a red banner in the device tab naming
  the delegate contract (`codeWarning` in `requests.js`). It doesn't block, since some
  people delegate on purpose. The mainnet-fork test checks the banner against this
  real delegation.
