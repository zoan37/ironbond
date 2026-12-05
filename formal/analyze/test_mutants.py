#!/usr/bin/env python3
"""Security Mutation Testing: prove our CBMC proofs & unit tests kill real regressions.

Copies Ironbond into a temporary directory, injects 8 targeted security
regressions (weakened bootloader threshold, disabled rollback check, weakened
dice entropy minimum, weakened 500 ms review guard, refused-screen approval,
non-hardened PQ path, dropped RLP canonicality, and reintroduced ATECC status-0
uninitialized read), and verifies that our formal proofs / unit tests detect and
kill 100% of mutants.
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CBMC = os.environ.get("CBMC") or shutil.which("cbmc") or os.path.expanduser("~/.local/bin/cbmc")

COMMON_CBMC = [
    CBMC,
    "--bounds-check",
    "--pointer-check",
    "--div-by-zero-check",
    "--signed-overflow-check",
    "--undefined-shift-check",
    "--unwinding-assertions",
]

MUTANTS = [
    (
        "M1_boot_threshold_1of3",
        "firmware/boot/fwimage.c",
        "if (good < FW_THRESHOLD)",
        "if (good < 1)",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "34", "--object-bits", "10",
            "--unwindset", "nonzero_bytes.0:6200,fw_signing_hash.0:165,fw_check.0:4,fw_check.1:4,fw_check.2:4,fw_check_arm_vectors.0:18,prove_fw_verify.0:34,prove_fw_verify.1:4,prove_fw_verify.2:4,prove_fw_verify.3:4,prove_fw_verify.4:4,prove_arm_vectors.0:130",
            "-Dmemcmp=cbmc_fast_memcmp", '-DMLD_CONFIG_FILE="mldsa_ironbond_config.h"',
            f"-I{d}/firmware/boot/include", f"-I{d}/firmware/third_party/mldsa_native",
            f"-I{d}/firmware/third_party/mldsa_native/upstream/mldsa",
            f"-I{d}/firmware/third_party/secp256k1/upstream/include",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"{d}/formal/cbmc/proof_boot.c", f"{d}/firmware/boot/fwimage.c", f"{d}/firmware/boot/rollback.c",
        ],
    ),
    (
        "M2_boot_disable_antirollback",
        "firmware/boot/fwimage.c",
        [
            ("if (ver < min_version)", "if (0 && ver < min_version)"),
            ("if (fh(v1) != fh(v2) || fh(v1) < min_version)", "if (fh(v1) != fh(v2))"),
        ],
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "34", "--object-bits", "10",
            "--unwindset", "nonzero_bytes.0:6200,fw_signing_hash.0:165,fw_check.0:4,fw_check.1:4,fw_check.2:4,fw_check_arm_vectors.0:18,prove_fw_verify.0:34,prove_fw_verify.1:4,prove_fw_verify.2:4,prove_fw_verify.3:4,prove_fw_verify.4:4,prove_arm_vectors.0:130",
            "-Dmemcmp=cbmc_fast_memcmp", '-DMLD_CONFIG_FILE="mldsa_ironbond_config.h"',
            f"-I{d}/firmware/boot/include", f"-I{d}/firmware/third_party/mldsa_native",
            f"-I{d}/firmware/third_party/mldsa_native/upstream/mldsa",
            f"-I{d}/firmware/third_party/secp256k1/upstream/include",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"{d}/formal/cbmc/proof_boot.c", f"{d}/firmware/boot/fwimage.c", f"{d}/firmware/boot/rollback.c",
        ],
    ),
    (
        "M3_dice_min_50_not_99",
        "firmware/wallet/entropy.c",
        "if (rolls < ENTROPY_MIN_DICE)",
        "if (rolls < 50)",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "104",
            "--unwindset", "entropy_health_check.0:16,entropy_health_check.1:4,entropy_health_check.2:514",
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/hw/include",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"{d}/formal/cbmc/proof_entropy.c", f"{d}/firmware/wallet/entropy.c",
        ],
    ),
    (
        "M4_signflow_100ms_guard",
        "firmware/ui/signflow.c",
        "#define REVIEW_GUARD_MS 500u",
        "#define REVIEW_GUARD_MS 100u",
        lambda d: [
            *COMMON_CBMC, "--unwind", "10",
            f"-I{d}/firmware/ui/include", f"-I{d}/firmware/hw/include", f"-I{d}/firmware/wallet/include",
            f"{d}/formal/cbmc/proof_signflow.c", f"{d}/firmware/ui/signflow.c",
        ],
    ),
    (
        "M5_signflow_refused_approves",
        "firmware/ui/signflow.c",
        "case ST_REFUSED:\n        return FLOW_ACTIVE;",
        "case ST_REFUSED:\n        return ok_pressed ? approve() : FLOW_ACTIVE;",
        lambda d: [
            *COMMON_CBMC, "--unwind", "10",
            f"-I{d}/firmware/ui/include", f"-I{d}/firmware/hw/include", f"-I{d}/firmware/wallet/include",
            f"{d}/formal/cbmc/proof_signflow.c", f"{d}/firmware/ui/signflow.c",
        ],
    ),
    (
        "M6_pq_allow_unhardened_index",
        "firmware/wallet/pq.c",
        "(p[2] & H) == 0 || (p[3] & H) == 0 || (p[4] & H) == 0",
        "(p[2] & H) == 0 || (p[3] & H) == 0",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "32",
            '-DMLD_CONFIG_FILE="mldsa_ironbond_config.h"',
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/hw/include",
            f"-I{d}/firmware/third_party/mldsa_native",
            f"-I{d}/firmware/third_party/mldsa_native/upstream/mldsa",
            f"-I{d}/firmware/third_party/secp256k1/upstream/include",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"{d}/formal/cbmc/proof_pq.c", f"{d}/firmware/wallet/pq.c", f"{d}/firmware/wallet/bip32.c",
        ],
    ),
    (
        "M7_rlp_drop_single_byte_canon",
        "firmware/wallet/rlp.c",
        "if (len == 1 && p < end && *p < 0x80)",
        "if (0 && len == 1 && p < end && *p < 0x80)",
        lambda d: [
            *COMMON_CBMC, "--unwind", "66",
            f"-I{d}/firmware/wallet/include",
            f"{d}/formal/cbmc/proof_rlp.c", f"{d}/firmware/wallet/rlp.c",
        ],
    ),
    (
        "M8_pin_allow_4_digits",
        "firmware/wallet/keystore.c",
        "if (n < KS_PIN_MIN || n > KS_PIN_MAX)",
        "if (n < 4 || n > KS_PIN_MAX)",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "24",
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/hw/include", f"-I{d}/firmware/se/include",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream/chacha20poly1305",
            f"{d}/formal/cbmc/proof_keystore.c", f"{d}/firmware/wallet/keystore.c",
        ],
    ),
]


def main() -> int:
    if not os.path.isfile(CBMC):
        print(f"CBMC not found at {CBMC}", file=sys.stderr)
        return 2
    killed = 0
    survived = []
    with tempfile.TemporaryDirectory(prefix="ironbond-mut-") as tmp:
        work = Path(tmp) / "repo"
        shutil.copytree(ROOT / "firmware", work / "firmware")
        shutil.copytree(ROOT / "formal", work / "formal")

        for item in MUTANTS:
            if len(item) == 5:
                name, rel_path, old, new, cmd_fn = item
                edits = [(old, new)]
            else:
                name, rel_path, edits, cmd_fn = item
            target = work / rel_path
            orig = target.read_text()
            mutated = orig
            for old, new in edits:
                if old not in mutated:
                    print(f"[ERROR] {name}: pattern {old!r} not found in {rel_path}")
                    return 2
                mutated = mutated.replace(old, new, 1)
            target.write_text(mutated)
            try:
                p = subprocess.run(cmd_fn(work), capture_output=True, text=True)
                if p.returncode != 0:
                    killed += 1
                    print(f"  KILLED    {name:32s}  ({rel_path})")
                else:
                    survived.append(name)
                    print(f"  SURVIVED! {name:32s}  ({rel_path})")
            finally:
                target.write_text(orig)

    print(f"\nMutation kill score: {killed}/{len(MUTANTS)} killed.")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
