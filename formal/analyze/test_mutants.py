#!/usr/bin/env python3
"""Security Mutation Testing: prove our CBMC proofs kill real security regressions.

Copies Ironbond into a temporary directory, injects 20 targeted security
regressions across bootloader, rollback, entropy, UI approval, PQ paths, RLP,
PIN policy, Seaport, EVM, Solana, EIP-191/SIWE, Permit, Hyperliquid, Bitcoin,
Monero, flashstore, EIP-55, Bech32/Bech32m, and SLIP-10 Ed25519 hardening, and
verifies that our formal proofs detect and kill 100% of mutants.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import shutil
import subprocess
import sys
import tempfile
import time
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
    "--stop-on-fail",
]

MUTANTS = [
    (
        "M1_boot_threshold_1of3",
        "firmware/boot/fwimage.c",
        "if (good < FW_THRESHOLD)",
        "if (good < 1)",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "34", "--object-bits", "10",
            "--unwindset", "nonzero_bytes.0:6200,fw_signing_hash.0:165,fw_check.0:4,fw_check.1:4,fw_check.2:4,fw_check_arm_vectors_once.0:18,prove_fw_verify.0:34,prove_fw_verify.1:4,prove_fw_verify.2:4,prove_fw_verify.3:4,prove_fw_verify.4:4,prove_arm_vectors.0:130",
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
            "--unwindset", "nonzero_bytes.0:6200,fw_signing_hash.0:165,fw_check.0:4,fw_check.1:4,fw_check.2:4,fw_check_arm_vectors_once.0:18,prove_fw_verify.0:34,prove_fw_verify.1:4,prove_fw_verify.2:4,prove_fw_verify.3:4,prove_fw_verify.4:4,prove_arm_vectors.0:130",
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
            "--unwindset", "entropy_health_check.0:1026,entropy_health_check.1:514,entropy_health_check.2:4",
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
    (
        "M9_seaport_allow_unknown_conduit",
        "firmware/wallet/seaport.c",
        "if (!direct_conduit && !opensea_conduit)",
        "if (0 && !direct_conduit && !opensea_conduit)",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "34", "--object-bits", "10",
            "--unwindset", "seaport_parse_raw.0:3,seaport_parse_raw.1:5,seaport_intent.0:3,seaport_intent.1:5,seaport_intent.2:3,seaport_intent.3:5,find_token.0:2,strip_commas.0:4,le64.0:9",
            "-Dsnprintf=cbmc_snprintf", "-Dmemcmp=cbmc_fast_memcmp",
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"{d}/formal/cbmc/proof_seaport.c", f"{d}/firmware/wallet/seaport.c",
        ],
    ),
    (
        "M10_evm_allow_value_with_call",
        "firmware/wallet/evm.c",
        "if (!u256_is_zero(&tx->value))",
        "if (0 && !u256_is_zero(&tx->value))",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "34", "--object-bits", "10",
            "--unwindset", "evm_chain.0:7,find_token.0:23,decode_intent.1:4",
            "-Dsnprintf=cbmc_snprintf", "-Dmemcmp=cbmc_fast_memcmp",
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"{d}/formal/cbmc/proof_evm.c", f"{d}/firmware/wallet/evm.c",
        ],
    ),
    (
        "M11_sol_allow_unknown_program",
        "firmware/wallet/sol.c",
        "if (!memcmp(pid, SYSTEM_PROGRAM, 32) && x->dlen == 12 && le(x->data, 4) == 2 && x->nacc == 2)",
        "if (x->dlen == 12 && le(x->data, 4) == 2 && x->nacc == 2)",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "34", "--object-bits", "10",
            "--function", "prove_legacy_system_and_unknown_prog",
            "--unwindset", "sol_ata.0:2,sol_message_intent.0:5,sol_message_intent.1:3,sol_message_intent.2:4,sol_message_intent.3:4,sol_message_intent.4:3,sol_message_intent.5:2,sol_message_intent.6:3,sol_message_intent.7:2,fmt_units.0:11,fmt_units.1:11,shortvec.0:4,le.0:9",
            "-Dsnprintf=cbmc_snprintf", "-Dmemcmp=cbmc_fast_memcmp",
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream/ed25519-donna",
            f"{d}/formal/cbmc/proof_sol.c", f"{d}/firmware/wallet/sol.c",
        ],
    ),
    (
        "M12_msg_allow_raw_hex_blindsign",
        "firmware/wallet/message.c",
        "if (e - s >= 40 && is_hex(m + s, e - s))",
        "if (0 && e - s >= 40 && is_hex(m + s, e - s))",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "22", "--object-bits", "10",
            "--function", "prove_bare_hex_refused",
            "--unwindset", "msg_intent.0:240,msg_intent.1:10,msg_intent.2:10,msg_intent.3:60,msg_intent.4:10,siwe_intent.0:43,siwe_intent.1:4,siwe_intent.2:3,siwe_intent.3:10,add_long.0:2,is_hex.0:44,next_line.0:60,host_of.0:26,host_of.1:26,host_of.2:26,cbmc_fast_memcmp.0:50,prove_bare_hex_refused.0:44,prove_siwe_policy.0:42",
            "-Dsnprintf=cbmc_snprintf", "-Dmemcmp=cbmc_fast_memcmp", "-Dstrcmp=cbmc_fast_strcmp", "-Dstrlen=cbmc_fast_strlen",
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"{d}/formal/cbmc/proof_message.c", f"{d}/firmware/wallet/message.c",
        ],
    ),
    (
        "M13_permit_allow_unknown_kind",
        "firmware/wallet/permit.c",
        "if (p->kind != PERMIT_EIP2612 && p->kind != PERMIT2_SINGLE)",
        "if (0 && p->kind != PERMIT_EIP2612 && p->kind != PERMIT2_SINGLE)",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "34", "--object-bits", "10",
            "--unwindset", "token_info.0:2,permit_intent.0:14,permit_intent.1:28",
            "-Dsnprintf=cbmc_snprintf", "-Dmemcmp=cbmc_fast_memcmp",
            f"-I{d}/firmware/wallet/include",
            f"{d}/formal/cbmc/proof_permit.c", f"{d}/firmware/wallet/permit.c",
        ],
    ),
    (
        "M14_hl_allow_spoofed_spot_name",
        "firmware/wallet/hyperliquid.c",
        "        else if (a->kind == HL_SPOT_SEND) {\n"
        "            const char *colon = strchr(a->token, ':');\n"
        "            bool name_ok = colon && colon > a->token;\n"
        "            for (const char *p = a->token; name_ok && p < colon; p++) {\n"
        "                unsigned char c = (unsigned char)*p;\n"
        "                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||\n"
        "                      c == '_' || c == '-'))\n"
        "                    name_ok = false;\n"
        "            }\n"
        "            if (!name_ok || strncmp(colon + 1, \"0x\", 2) || !is_lower_hex(colon + 3, 32)) {\n"
        "                *why = \"Bad token (expected NAME:0x<32 lowercase hex>)\";\n"
        "            } else {\n"
        "                const hl_spot_token_t *known = hl_find_known_token(a->mainnet, colon + 1);\n"
        "                size_t nlen = (size_t)(colon - a->token);\n"
        "                const hl_spot_token_t *by_name = hl_find_known_token_by_name(a->mainnet, a->token, nlen);\n"
        "                if (known && (strlen(known->name) != nlen || strncmp(a->token, known->name, nlen) != 0))",
        "        else if (a->kind == HL_SPOT_SEND) {\n"
        "            const char *colon = strchr(a->token, ':');\n"
        "            bool name_ok = colon && colon > a->token;\n"
        "            for (const char *p = a->token; name_ok && p < colon; p++) {\n"
        "                unsigned char c = (unsigned char)*p;\n"
        "                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||\n"
        "                      c == '_' || c == '-'))\n"
        "                    name_ok = false;\n"
        "            }\n"
        "            if (!name_ok || strncmp(colon + 1, \"0x\", 2) || !is_lower_hex(colon + 3, 32)) {\n"
        "                *why = \"Bad token (expected NAME:0x<32 lowercase hex>)\";\n"
        "            } else {\n"
        "                const hl_spot_token_t *known = hl_find_known_token(a->mainnet, colon + 1);\n"
        "                size_t nlen = (size_t)(colon - a->token);\n"
        "                const hl_spot_token_t *by_name = hl_find_known_token_by_name(a->mainnet, a->token, nlen);\n"
        "                if (0 && known && (strlen(known->name) != nlen || strncmp(a->token, known->name, nlen) != 0))",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "48", "--object-bits", "10",
            "--function", "prove_lean_hl_spot_equivalence",
            "-Dsnprintf=cbmc_snprintf",
            f"-I{d}/firmware/wallet/include",
            f"{d}/formal/cbmc/proof_hyperliquid.c", f"{d}/firmware/wallet/hyperliquid.c",
        ],
    ),
    (
        "M15_btc_allow_dup_prevout",
        "firmware/wallet/btc.c",
        "if (memcmp(tx->in[j].prevout, tx->in[i].prevout, 36) == 0)",
        "if (0 && memcmp(tx->in[j].prevout, tx->in[i].prevout, 36) == 0)",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "44", "--object-bits", "10",
            "--function", "prove_btc_parse_unsigned",
            "--unwindset", "cbmc_fast_memcmp.0:38,parse_tx_body.0:4,parse_tx_body.1:4,parse_tx_body.2:3,rd_le.0:9",
            "-Dsnprintf=cbmc_snprintf", "-Dmemcmp=cbmc_fast_memcmp",
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"{d}/formal/cbmc/proof_btc.c", f"{d}/firmware/wallet/btc.c", f"{d}/firmware/wallet/feeguard.c",
        ],
    ),
    (
        "M16_xmr_allow_unbalanced_sum",
        "firmware/wallet/monero_tx.c",
        "if (__builtin_add_overflow(sum_out, tx->fee, &need) || need != sum_in)",
        "if (0 && (__builtin_add_overflow(sum_out, tx->fee, &need) || need != sum_in))",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "20", "--object-bits", "10",
            "--function", "prove_xmr_tx_parse_invariants",
            "--unwindset", "cbmc_fast_memcmp.0:34,xmr_tx_verify_inputs.0:3,xmr_tx_parse_inner.0:2,xmr_tx_parse_inner.1:2,xmr_tx_parse_inner.2:2,xmr_tx_parse_inner.3:2,xmr_tx_parse_inner.4:2,xmr_tx_parse_inner.5:2,xmr_tx_parse_inner.6:3,xmr_tx_parse_inner.7:2,xmr_tx_parse_inner.8:2,xmr_tx_parse_inner.9:17,xmr_tx_parse_inner.10:2,xmr_tx_parse_inner.11:2,xmr_tx_parse_inner.12:3,xmr_tx_parse_inner.13:3,xmr_tx_parse_inner.14:3,xmr_format_amount.0:14,xmr_format_amount.1:14",
            "-Dsnprintf=cbmc_snprintf", "-Dmemcmp=cbmc_fast_memcmp",
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/hw/include",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream/ed25519-donna",
            f"{d}/formal/cbmc/proof_monero_tx.c", f"{d}/firmware/wallet/monero_tx.c", f"{d}/firmware/wallet/feeguard.c",
        ],
    ),
    (
        "M17_flashstore_allow_equal_gen",
        "firmware/hw/flashstore.c",
        "if (g0 == g1)\n            return -1;",
        "if (0 && g0 == g1)\n            return -1;",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "20", "--object-bits", "10",
            "--function", "prove_equal_gen_refused",
            "--unwindset", "reset_flash.0:258,sim_erase.0:130,sim_program.0:18,write_hdr_slot.0:18,is_erased.0:130,crc32.0:10,crc32.1:14,ref_crc32.0:10,ref_crc32.1:14,walk.0:5,erase_bank.0:3,program_bytes.0:3,wipe_buf.0:5,fs_eq_flash.0:4,fs_copy_from_flash.0:4,strlen.0:27",
            f"-I{d}/firmware/hw/include",
            f"{d}/formal/cbmc/proof_flashstore.c", f"{d}/firmware/hw/flashstore.c",
        ],
    ),
    (
        "M18_eth_skip_eip55_checksum",
        "firmware/wallet/eth.c",
        "if (lower && upper)",
        "if (0 && lower && upper)",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "66", "--object-bits", "10",
            "--unwindset", "bip39_to_seed.0:260,ct_strlen_public.0:260,hw_zeroize.0:266,prove_bip39_guards.0:18,prove_bip39_guards.1:260",
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/hw/include",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"-I{d}/firmware/third_party/secp256k1/upstream/include",
            f"{d}/formal/cbmc/proof_bip39_eth.c", f"{d}/firmware/wallet/bip39.c", f"{d}/firmware/wallet/eth.c",
        ],
    ),
    (
        "M19_bech32_allow_mixed_case",
        "firmware/wallet/bech32.c",
        "if (lower && upper)\n        return -1;",
        "if (0 && lower && upper)\n        return -1;",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "40", "--object-bits", "10",
            "--function", "prove_segwit_v1_roundtrip_and_mixed_case",
            "--unwindset", "convert_bits.0:4,convert_bits.1:56,segwit_addr_encode.0:4,segwit_addr_encode.1:56,segwit_addr_encode.2:8,segwit_addr_encode.3:8,segwit_addr_decode.0:64,segwit_addr_decode.1:64,segwit_addr_decode.2:4,segwit_addr_decode.3:62,strlen.0:64,hrp_checksum.0:4,hrp_checksum.1:4,prove_segwit_v1_roundtrip_and_mixed_case.2:66",
            "-Dstrchr=cbmc_fast_strchr",
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"{d}/formal/cbmc/proof_bech32_base58.c", f"{d}/firmware/wallet/bech32.c", f"{d}/firmware/wallet/base58.c",
        ],
    ),
    (
        "M20_slip10_allow_unhardened",
        "firmware/wallet/slip10.c",
        "if (!(path[i] & BIP32_HARDENED)) {",
        "if (0 && !(path[i] & BIP32_HARDENED)) {",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "68", "--object-bits", "10",
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/hw/include",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"-I{d}/firmware/third_party/secp256k1/upstream/include",
            f"{d}/formal/cbmc/proof_slip10_bip32.c", f"{d}/firmware/wallet/bip32.c", f"{d}/firmware/wallet/slip10.c",
        ],
    ),
    (
        "M21_xmr_allow_testnet_address",
        "firmware/wallet/monero_wallet.c",
        "if (raw[0] == 0x12 && n == 69)",
        "if ((raw[0] == 0x12 || raw[0] == 0x35) && n == 69)",
        lambda d: [
            *COMMON_CBMC, "--slice-formula", "--unwind", "20", "--object-bits", "10",
            "--function", "prove_xmr_address_and_lean_equiv",
            "--unwindset", "strlen.0:112,cbmc_fast_memcmp.0:34,keccak_256.0:76,xmr_base58_encode.0:12,xmr_base58_encode.1:13,xmr_base58_encode.2:12,xmr_base58_decode.0:10,xmr_base58_decode.1:12,xmr_base58_decode.2:13,xmr_base58_decode.3:12",
            "-DUSE_MONERO=1", "-Dstrchr=cbmc_fast_strchr", "-Dmemcmp=cbmc_fast_memcmp",
            f"-I{d}/firmware/wallet/include", f"-I{d}/firmware/hw/include",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream",
            f"-I{d}/firmware/third_party/trezor_crypto/upstream/ed25519-donna",
            f"{d}/formal/cbmc/proof_monero_addr.c", f"{d}/firmware/wallet/monero_wallet.c",
        ],
    ),
]


def _run_one(item) -> tuple[str, str, str, float, str]:
    if len(item) == 5:
        name, rel_path, old, new, cmd_fn = item
        edits = [(old, new)]
    else:
        name, rel_path, edits, cmd_fn = item
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"ironbond-mut-{name}-") as tmp:
        work = Path(tmp) / "repo"
        shutil.copytree(ROOT / "firmware", work / "firmware")
        shutil.copytree(ROOT / "formal", work / "formal")
        target = work / rel_path
        mutated = target.read_text()
        for old, new in edits:
            if old not in mutated:
                return name, rel_path, "ERROR", time.monotonic() - t0, f"pattern {old!r} not found in {rel_path}"
            mutated = mutated.replace(old, new, 1)
        target.write_text(mutated)
        p = subprocess.run(cmd_fn(work), capture_output=True, text=True)
        dt = time.monotonic() - t0
        combined = p.stdout + "\n" + p.stderr
        if p.returncode != 0 and "VERIFICATION FAILED" in combined:
            return name, rel_path, "KILLED", dt, ""
        if p.returncode != 0:
            tail = "\n".join(combined.strip().splitlines()[-8:])
            return name, rel_path, "ERROR", dt, tail
        return name, rel_path, "SURVIVED", dt, ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-j", "--jobs", type=int, default=min(8, os.cpu_count() or 1), help="parallel CBMC workers")
    args = ap.parse_args()
    if not CBMC or not os.path.isfile(CBMC):
        print(f"CBMC not found at {CBMC}", file=sys.stderr)
        return 2
    killed = 0
    survived = []
    errors = []
    t_all = time.monotonic()
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as ex:
        futs = [ex.submit(_run_one, item) for item in MUTANTS]
        for fut in as_completed(futs):
            name, rel_path, status, dt, detail = fut.result()
            if status == "KILLED":
                killed += 1
                print(f"  KILLED    {name:32s}  ({rel_path})  [{dt:.1f}s]", flush=True)
            elif status == "SURVIVED":
                survived.append(name)
                print(f"  SURVIVED! {name:32s}  ({rel_path})  [{dt:.1f}s]", flush=True)
            else:
                errors.append((name, detail))
                print(f"  ERROR!    {name:32s}  ({rel_path})  [{dt:.1f}s]\n{detail}", flush=True)

    print(f"\nMutation kill score: {killed}/{len(MUTANTS)} killed in {time.monotonic() - t_all:.1f}s.", flush=True)
    return 1 if (survived or errors) else 0


if __name__ == "__main__":
    sys.exit(main())
