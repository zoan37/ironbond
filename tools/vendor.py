#!/usr/bin/env python3
"""Third-party code, pinned and hash-checked.

Every outside file in this repo lives under firmware/third_party/ and is listed
in firmware/third_party/MANIFEST.sha256. Nothing is downloaded at build time.

    python3 tools/vendor.py verify    # check files against MANIFEST (offline; run by tests)
    python3 tools/vendor.py fetch     # re-download at the pinned commits and rewrite MANIFEST

`fetch` refuses to run if any upstream commit differs from the pin below, so
updating a dependency is always a reviewed edit to this file plus a git diff.
"""
import fnmatch
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TP = os.path.join(ROOT, "firmware", "third_party")
MANIFEST = os.path.join(TP, "MANIFEST.sha256")

# Test, benchmark and table-generator sources are left out on purpose.
SECP_SKIP = ["src/bench*", "src/test*", "src/tests*", "src/unit_test*", "src/ctime_tests.c",
             "src/precompute_ecmult*.c", "src/ecmult_compute_table*", "src/ecmult_gen_compute_table*"]

SOURCES = [
    {
        "name": "secp256k1",
        "repo": "https://github.com/bitcoin-core/secp256k1.git",
        "tag": "v0.8.0",
        "commit": "6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d",
        "dest": "secp256k1/upstream",
        "strip": "",
        "files": ["COPYING", "include/secp256k1.h", "include/secp256k1_preallocated.h",
                  "include/secp256k1_recovery.h", "include/secp256k1_extrakeys.h",
                  "include/secp256k1_schnorrsig.h", "src/*.h", "src/secp256k1.c",
                  "src/precomputed_ecmult.c", "src/precomputed_ecmult_gen.c",
                  "src/modules/recovery/main_impl.h", "src/modules/extrakeys/main_impl.h",
                  "src/modules/schnorrsig/main_impl.h"],
        "skip": SECP_SKIP,
    },
    {
        "name": "trezor-crypto (hashes, ChaCha20-Poly1305, Ed25519, Monero)",
        "repo": "https://github.com/trezor/trezor-firmware.git",
        "tag": "core/v2.12.5",
        "commit": "66ac7295aaa0aa9fb427a0cc035b34dd61b6d472",
        "dest": "trezor_crypto/upstream",
        "strip": "crypto/",
        "files": ["crypto/LICENSE", "crypto/options.h", "crypto/byte_order.h",
                  "crypto/memzero.c", "crypto/memzero.h", "crypto/sha2.c", "crypto/sha2.h",
                  "crypto/sha3.c", "crypto/sha3.h", "crypto/ripemd160.c", "crypto/ripemd160.h",
                  "crypto/hmac.c", "crypto/hmac.h", "crypto/pbkdf2.c", "crypto/pbkdf2.h",
                  "crypto/consteq.c", "crypto/consteq.h", "crypto/fault_handler.h", "crypto/chacha20poly1305/*",
                  "crypto/ed25519-donna/*", "crypto/rand.h", "crypto/monero/*", "crypto/aes/*"],
        "skip": ["crypto/aes/aestst*"],
    },
    {
        "name": "libtropic (TROPIC01 host library: core, trezor-crypto backend, TCP port for the model)",
        "repo": "https://github.com/tropicsquare/libtropic.git",
        "tag": "v4.1.0",
        "commit": "0aa7e8873f08b0727138b7887b942268afca468a",
        "dest": "libtropic/upstream",
        "strip": "",
        "files": ["LICENSE.md", "include/*", "src/*", "cal/trezor_crypto/*", "hal/posix/tcp/*",
                  "scripts/tropic01_model/model_cfg.yml"],
        "skip": ["cal/trezor_crypto/CMakeLists.txt"],
    },
    {
        "name": "optiga-trust-m (OPTIGA Trust M host library: core only, no PALs/examples/docs)",
        "repo": "https://github.com/Infineon/optiga-trust-m.git",
        "tag": "release-v5.8.3",
        "commit": "03a3ebe8e87216cb60b8572eafa1e46c13fb87fb",
        "dest": "optiga/upstream",
        "strip": "",
        "files": ["LICENSE", "include/*.h", "include/cmd/*", "include/common/*", "include/comms/*",
                  "include/ifx_i2c/*", "include/pal/*", "src/cmd/*", "src/common/*", "src/comms/*.c",
                  "src/comms/ifx_i2c/*", "src/crypt/*", "src/util/*"],
        "skip": ["include/pal/pal_linux.h"],
    },
    {
        "name": "trezor-firmware Monero device tests (test vectors only)",
        "repo": "https://github.com/trezor/trezor-firmware.git",
        "tag": "core/v2.12.5",
        "commit": "66ac7295aaa0aa9fb427a0cc035b34dd61b6d472",
        "dest": "trezor_tests",
        "strip": "tests/",
        "files": ["tests/common.py", "tests/device_tests/monero/test_getaddress.py",
                  "tests/device_tests/monero/test_getwatchkey.py"],
        "skip": [],
    },
    {
        "name": "cmsis-device-u5 (STM32U585 register definitions, startup)",
        "repo": "https://github.com/STMicroelectronics/cmsis-device-u5.git",
        "tag": "v1.4.2",
        "commit": "6e67187dec98035893692ab2923914cb5f4e0117",
        "dest": "cmsis_u5/upstream",
        "strip": "",
        "files": ["LICENSE.md", "Include/stm32u5xx.h", "Include/stm32u585xx.h", "Include/system_stm32u5xx.h",
                  "Include/partition_stm32u5xx.h", "Source/Templates/gcc/startup_stm32u585xx.s",
                  "Source/Templates/system_stm32u5xx.c"],
        "skip": [],
    },
    {
        "name": "CMSIS_6 core (Cortex-M33 headers)",
        "repo": "https://github.com/ARM-software/CMSIS_6.git",
        "tag": "v6.4.0",
        "commit": "af1b110e46a1720349f6f125e386e126767699bd",
        "dest": "cmsis_core/upstream",
        "strip": "CMSIS/Core/Include/",
        "files": ["LICENSE", "CMSIS/Core/Include/cmsis_compiler.h", "CMSIS/Core/Include/cmsis_gcc.h",
                  "CMSIS/Core/Include/cmsis_version.h", "CMSIS/Core/Include/core_cm33.h",
                  "CMSIS/Core/Include/tz_context.h", "CMSIS/Core/Include/m-profile/armv8m_mpu.h",
                  "CMSIS/Core/Include/m-profile/cmsis_gcc_m.h"],
        "skip": [],
    },
    {
        "name": "bips (BIP39 wordlist; BIP32/84/143/173/350 test vectors; BIP340 reference + vectors; BIP86/341 vectors)",
        "repo": "https://github.com/bitcoin/bips.git",
        "tag": "",
        "commit": "927b6de9915c9262615a6399de51b200f81e5aa4",
        "dest": "bips",
        "strip": "",
        "files": ["bip-0039/english.txt", "bip-0032.mediawiki", "bip-0084.mediawiki", "bip-0143.mediawiki",
                  "bip-0173.mediawiki", "bip-0350.mediawiki", "bip-0340/reference.py", "bip-0340/test-vectors.csv",
                  "bip-0086.mediawiki", "bip-0341/wallet-test-vectors.json"],
        "skip": [],
    },
    {
        "name": "slips (SLIP-10 test vectors)",
        "repo": "https://github.com/satoshilabs/slips.git",
        "tag": "",
        "commit": "570ed55b7fde158f1116be34fc2faa35dada5912",
        "dest": "slips",
        "strip": "",
        "files": ["slip-0010.md"],
        "skip": [],
    },
    {
        "name": "mldsa-native (NIST FIPS 204 ML-DSA-65, portable C, CBMC-verified)",
        "repo": "https://github.com/pq-code-package/mldsa-native.git",
        "tag": "v2.0.0",
        "commit": "834a90d5e846ffa1e1611bd24e160bb2e9b86d35",
        "dest": "mldsa_native/upstream",
        "strip": "",
        "files": ["LICENSE", "mldsa/mldsa_native.c", "mldsa/mldsa_native.h",
                  "mldsa/src/*.c", "mldsa/src/*.h", "mldsa/src/zetas.inc",
                  "mldsa/src/fips202/*.c", "mldsa/src/fips202/*.h"],
        "skip": [],
    },
    {
        "name": "python-mnemonic (BIP39 test vectors)",
        "repo": "https://github.com/trezor/python-mnemonic.git",
        "tag": "v0.21",
        "commit": "d4b106cdec196202d44628026fcb8fedc8ea50c1",
        "dest": "python-mnemonic",
        "strip": "",
        "files": ["LICENSE", "vectors.json"],
        "skip": [],
    },
]


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def git(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def fetch_one(src, tmp):
    work = os.path.join(tmp, src["dest"].replace("/", "_"))
    os.makedirs(work)
    git("init", "-q", cwd=work)
    git("remote", "add", "origin", src["repo"], cwd=work)
    git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", src["commit"], cwd=work)
    git("sparse-checkout", "set", "--no-cone", *src["files"], cwd=work)
    git("checkout", "-q", "FETCH_HEAD", cwd=work)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=work, capture_output=True, text=True).stdout.strip()
    if head != src["commit"]:
        sys.exit(f"{src['name']}: got {head}, pinned {src['commit']}")

    picked = []
    for dirpath, _, names in os.walk(work):
        if ".git" in dirpath.split(os.sep):
            continue
        for n in names:
            rel = os.path.relpath(os.path.join(dirpath, n), work)
            if any(fnmatch.fnmatch(rel, p) and rel.count("/") == p.count("/") for p in src["files"]) and \
               not any(fnmatch.fnmatch(rel, p) for p in src["skip"]):
                picked.append(rel)
    for pattern in src["files"]:
        if not any(fnmatch.fnmatch(p, pattern) for p in picked):
            sys.exit(f"{src['name']}: nothing matched {pattern}")

    dest = os.path.join(TP, src["dest"])
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    out = []
    for rel in sorted(picked):
        target = rel[len(src["strip"]):] if rel.startswith(src["strip"]) else rel
        os.makedirs(os.path.dirname(os.path.join(dest, target)), exist_ok=True)
        shutil.copy2(os.path.join(work, rel), os.path.join(dest, target))
        out.append(os.path.join(src["dest"], target))
    return out


def fetch():
    lines = []
    with tempfile.TemporaryDirectory() as tmp:
        for src in SOURCES:
            files = fetch_one(src, tmp)
            lines.append(f"# {src['name']}: {src['repo']} {src['tag'] or ''} {src['commit']}".replace("  ", " "))
            lines += [f"{sha256(os.path.join(TP, f))}  {f}" for f in files]
            print(f"{src['name']}: {len(files)} files")
    with open(MANIFEST, "w") as f:
        f.write("\n".join(lines) + "\n")


def verify():
    listed, bad = set(), 0
    for line in open(MANIFEST):
        if not line.strip() or line.startswith("#"):
            continue
        digest, path = line.rstrip("\n").split("  ", 1)
        listed.add(path)
        full = os.path.join(TP, path)
        if not os.path.exists(full):
            print(f"MISSING  {path}")
            bad += 1
        elif sha256(full) != digest:
            print(f"CHANGED  {path}")
            bad += 1
    # Anything inside an upstream folder that the manifest doesn't list is also a failure.
    for src in SOURCES:
        for dirpath, _, names in os.walk(os.path.join(TP, src["dest"])):
            for n in names:
                rel = os.path.relpath(os.path.join(dirpath, n), TP)
                if rel not in listed:
                    print(f"EXTRA    {rel}")
                    bad += 1
    print(f"{len(listed)} vendored files, {bad} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if cmd == "fetch":
        fetch()
        sys.exit(verify())
    sys.exit(verify())
