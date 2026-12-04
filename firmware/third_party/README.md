# Third-party code

Every file here was copied from a pinned upstream commit and is listed with its
SHA-256 in `MANIFEST.sha256`. Nothing is fetched at build time and nothing
auto-updates, so any change to borrowed code shows up as a git diff.

| Folder | What | Pin | License |
|---|---|---|---|
| `secp256k1/upstream` | libsecp256k1 (Bitcoin Core): keys, ECDSA, recovery, Schnorr | v0.8.0 `6e2c8bc` | MIT |
| `mldsa_native/upstream` | pq-code-package/mldsa-native: NIST FIPS 204 ML-DSA-65 (CBMC-verified C) | v2.0.0 `834a90d` | Apache-2.0 / ISC / MIT |
| `trezor_crypto/upstream` | trezor-crypto: SHA-2, Keccak/SHA-3, RIPEMD-160, HMAC, PBKDF2, ChaCha20-Poly1305, consteq, memzero | core/v2.12.5 `66ac729` | MIT |
| `bips` | BIP39 English wordlist, BIP32 spec (test vectors) | `927b6de` | per BIP header (BIP32: BSD-2-Clause) |
| `python-mnemonic` | BIP39 test vectors (tests only) | v0.21 `d4b106c` | MIT |

**Why these:** libsecp256k1 is the most heavily reviewed secp256k1 code there is
(constant-time, RFC 6979 nonces) and is what Trezor's own firmware uses for this
curve. From trezor-crypto we take only hash functions. Its curve code would
pull in address helpers for unrelated coins. Its `rand.c` / `rand_insecure.c`
(a weak default RNG) are deliberately not vendored, and `tools/check_firmware.sh`
fails if their symbols ever show up in a device build.

`trezor_crypto/fault_halt.c` is ours: it halts on a detected glitch, in place of trezor-crypto's
no-op fault handler.

**Ours, not vendored:** BIP39, BIP32, ETH addresses, entropy mixing and RNG
health checks (`firmware/wallet/`), and everything above them.

The `CMakeLists.txt` next to each `upstream/` is ours (build wrapper only).

```sh
python3 tools/vendor.py verify   # offline: files match MANIFEST (also a ctest)
python3 tools/vendor.py fetch    # re-download at the pins in tools/vendor.py
```

To update a dependency: change its pin in `tools/vendor.py`, run `fetch`, read the diff.
