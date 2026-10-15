# Anti-exfil signing

> **Status (2026-10-15): implemented** for every EVM, Hyperliquid and permit signature.
> Device: `firmware/wallet/secp.c` (`secp_ae_*`), `firmware/ui/host.c`. Host:
> `extension/src/antiexfil.js`, `secp256k1.js`, `keccak.js`, `eip712.js`.

## The attack it stops

An ECDSA signature needs a nonce `k`. Malicious firmware can choose nonces that look
random but encode bits of the seed. Every signature you broadcast then leaks a little,
and the attacker reads it straight from the chain. No exploit is needed after the bad
firmware gets in, whether through a supply-chain attack, a backdoored build or a tampered
update. Nothing looks wrong: the signatures are valid, the transactions are the ones you
approved, and the device shows the right thing. This is the same risk as a bugged
dependency slipping into the firmware, which is why it's worth closing.

## The protocol

The host's randomness goes into every nonce, after the device has committed to its own
part. This is ECDSA sign-to-contract, the same construction as secp256k1-zkp's
`ecdsa_s2c` anti-exfil (used by BitBox02 and Blockstream Jade):

```
host    picks random host_data (32 bytes)
host -> commit = TaggedHash("s2c/ecdsa/data", host_data)            (in the sign request: T_AE_COMMIT)
        ... the user reviews and approves on the device ...
device  k0 = RFC6979(digest, key, extra = commit);  R0 = k0*G
device -> R0                                                       (reply: T_AE_R0, no signature)
host -> host_data                                                  (MSG_AE_REVEAL: T_AE_DATA)
device  checks commit; k = k0 + TaggedHash("s2c/ecdsa/point", R0 || host_data); signs with k
device -> r, s, v
host    checks before using the signature:
          r == x(R0 + TaggedHash(...)*G)         the nonce really includes host_data
          s <= n/2                               no free choice between s and n-s
          (r, s, v) recovers to the account's key over a digest the HOST computed
                                                 from the dapp's request: no data hidden in s or v
```

The device commits to R0 before it sees `host_data`, so it can't steer the final `R`; it
looks uniformly random to the device. Once `r` is fixed, `s` and `v` are fully determined
by the digest and the key, and the host checks both. The only freedom left is refusing
to sign, which is visible and costs at most a fraction of a bit per attempt.

**Bonus:** the host hashes the dapp's request itself (Keccak of the transaction, or the
EIP-712 hash) and checks the signature against that digest. A device that signs anything
other than what the page asked for fails the check too.

The extension always uses anti-exfil. It refuses to return a signature that fails any
check and tells the user to stop using the device. The device still accepts plain
requests (no `T_AE_COMMIT`) from dev tools like `tools/cswallet.py`; that's safe, because
the check runs on the host, and only the host can tell whether a signature is clean.

Any other request between the two steps, a reject press, or 30 s of waiting cancels
the signature. Nothing is signed until `host_data` arrives.

## Supply chain: no new dependencies

- **Firmware:** built only on libsecp256k1 v0.8.0's public API, which we already vendor
  and pin (`secp256k1_nonce_function_rfc6979`, `ec_seckey_tweak_add`, a fixed-nonce
  callback for `ecdsa_sign_recoverable`). secp256k1-zkp is **not** vendored or linked.
- **Reference oracle:** zkp (commit 8e1f96c2, 2026-09-23) is built out of tree only to
  generate `firmware/tests/antiexfil_vectors.h` (`tools/gen_antiexfil_vectors.c`). Our
  commitment, R0 and signatures match it byte for byte.
- **Extension:** no npm packages. Keccak-256, secp256k1 point math and EIP-712 hashing are
  small, dependency-free files, checked against:
  - eth-account digests
  - the Hyperliquid SDK
  - the EIP-712 spec example
  - the zkp vectors

  They handle only public data (keys, signatures, nonce points, digests), so constant
  time doesn't matter. A bug there would fail closed: a good signature gets rejected,
  and the tests cover that path.
- **Tamper tests:** each vector is also checked with a modified host_data, s, high-s twin,
  v, digest or R0. All of them must be rejected.

## Not covered (yet)

- BTC/DOGE (PSBT) and SOL/XMR when they arrive: Schnorr/Ed25519 need their own variants.
- `personal_sign` (not supported at all yet).
- The other exfiltration paths: a malicious device can still show you the wrong thing,
  or leak through timing or refusals. Those are the jobs of clear signing, reproducible
  builds and signed firmware.
