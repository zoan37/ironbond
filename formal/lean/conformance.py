#!/usr/bin/env python3
"""Executable Lean 4 <-> Real Compiled C Firmware & Extension Bridge Conformance Check.

Compiles `formal/lean/IronbondProtocol.lean` (61 protocol theorems) and
`formal/lean/VerifiedCBridge.lean` (39 deep-embedded C/JS AST soundness theorems),
re-emits BOTH `formal/cbmc/lean_spec_gen.h` and `formal/lean/lean_spec_gen.mjs`
from the machine-checked AST and asserts byte-for-byte freshness against the
committed files, verifies `extension/src/background.js` against `lean_spec_gen.mjs`,
and launches the executable Lean 4 oracle (`lean_oracle.lean`) side-by-side with
the compiled C firmware oracle (`lean_c_oracle`) across 13 firmware subsystems.
"""
import argparse
import os
import pathlib
import random
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
LEAN_DIR = ROOT / "formal" / "lean"


def find_lean():
    env_path = os.environ.get("PATH", "")
    elan_bin = str(pathlib.Path.home() / ".elan" / "bin")
    search = f"{env_path}:{elan_bin}" if elan_bin not in env_path else env_path
    return shutil.which("lean", path=search)


class OracleProc:
    def __init__(self, cmd, env=None):
        self.p = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )

    def ask(self, line: str) -> str:
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        out = self.p.stdout.readline()
        if not out:
            err = self.p.stderr.read()
            raise RuntimeError(f"oracle exited on {line!r}: {err}")
        return out.strip()

    def close(self):
        try:
            self.p.stdin.write("QUIT\n")
            self.p.stdin.flush()
            self.p.stdin.close()
        except Exception:
            pass
        self.p.wait(timeout=5)


def check_source_constants(lean_text: str, c_consts: dict):
    """Verify sentinel and threshold constants match across Lean 4, C source, and CBMC."""
    policy_c = (ROOT / "firmware" / "wallet" / "policy.c").read_text()
    signflow_c = (ROOT / "firmware" / "ui" / "signflow.c").read_text()
    cbmc_ent = (ROOT / "formal" / "cbmc" / "proof_entropy.c").read_text()
    cmsis_u5 = (ROOT / "firmware" / "third_party" / "cmsis_u5" / "upstream" / "Include" / "stm32u585xx.h").read_text()
    mock_u5 = (ROOT / "formal" / "cbmc" / "mock_stm32" / "stm32u585xx.h").read_text()

    def same_macro_pos(name: str) -> bool:
        m1 = re.search(rf"#define\s+{name}\s+\((\d+)UL\)", cmsis_u5)
        m2 = re.search(rf"#define\s+{name}\s+\((\d+)UL\)", mock_u5)
        return m1 is not None and m2 is not None and m1.group(1) == m2.group(1)

    checks = [
        ("LOAD_EMPTY sentinel", "0x3C5A9669" in lean_text and "0x3C5A9669" in policy_c),
        ("LOAD_OK sentinel", "0x5A3C6996" in lean_text and "0x5A3C6996" in policy_c),
        ("REVIEW_GUARD_MS = 500", "#define REVIEW_GUARD_MS 500u" in signflow_c and c_consts["guardMs"] == "500"),
        ("PQ_CHECK_OK sentinel", "0x5A3CC3A5" in lean_text and c_consts["pqOk"].lower() == "0x5a3cc3a5"),
        ("SOL_CHECK_OK sentinel", "0x5A9669A5" in lean_text and c_consts["solOk"].lower() == "0x5a9669a5"),
        ("XMR_CHECK_OK sentinel", "0x5A3C6996" in lean_text and c_consts["xmrOk"].lower() == "0x5a3c6996"),
        ("CBMC entropy min-dice 99", "dice98[98] = 0" in cbmc_ent and "dice99[99] = 0" in cbmc_ent),
        ("STM32U585 FLASH_OPTR_SRAM_RST_Pos", same_macro_pos("FLASH_OPTR_SRAM_RST_Pos")),
        ("STM32U585 FLASH_OPTR_SWAP_BANK_Pos", same_macro_pos("FLASH_OPTR_SWAP_BANK_Pos")),
        ("STM32U585 FLASH_OPTR_SRAM2_RST_Pos", same_macro_pos("FLASH_OPTR_SRAM2_RST_Pos")),
        ("STM32U585 FLASH_WRP1AR_WRP1A_PSTRT_Pos", same_macro_pos("FLASH_WRP1AR_WRP1A_PSTRT_Pos")),
        ("STM32U585 FLASH_WRP1AR_WRP1A_PEND_Pos", same_macro_pos("FLASH_WRP1AR_WRP1A_PEND_Pos")),
        ("STM32U585 FLASH_WRP1AR_UNLOCK_Pos", same_macro_pos("FLASH_WRP1AR_UNLOCK_Pos")),
        ("Lean zero sorry", re.search(r"\bsorry\b", lean_text) is None),
    ]
    for label, ok in checks:
        if not ok:
            raise AssertionError(f"Constant/source sync FAILED: {label}")
    return len(checks)


def parse_kv(line: str) -> dict:
    return dict(tok.split("=", 1) for tok in line.split())


def make_sane_dice(rng: random.Random, n: int) -> str:
    # Generate a genuinely well-distributed dice string so C's entropy_dice_sanity() accepts it.
    if n < 99:
        return "".join(str(rng.randint(1, 6)) for _ in range(n))
    while True:
        s = "".join(str(rng.randint(1, 6)) for _ in range(n))
        counts = [s.count(str(d)) for d in range(1, 7)]
        if min(counts) >= max(5, n // 12):
            # Avoid long runs / simple ascending/descending cycles
            run = 1
            bad_run = False
            for i in range(1, len(s)):
                run = run + 1 if s[i] == s[i - 1] else 1
                if run >= 8:
                    bad_run = True
                    break
            if not bad_run:
                return s


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--c-oracle", default=str(ROOT / "build" / "tests" / "lean_c_oracle"))
    ap.add_argument("--seed", type=int, default=20261206)
    args = ap.parse_args()

    lean_bin = find_lean()
    if not lean_bin:
        print("SKIP: lean 4 not found on PATH or ~/.elan/bin", file=sys.stderr)
        sys.exit(77)

    c_oracle_path = pathlib.Path(args.c_oracle)
    if not c_oracle_path.exists():
        raise SystemExit(f"C conformance oracle not found at {c_oracle_path}; build firmware/tests first")

    lean_text = (LEAN_DIR / "IronbondProtocol.lean").read_text()

    with tempfile.TemporaryDirectory(prefix="ironbond-lean-conf-") as tmp:
        olean = pathlib.Path(tmp) / "IronbondProtocol.olean"
        r_proto = subprocess.run(
            [lean_bin, "-o", str(olean), "IronbondProtocol.lean"],
            cwd=str(LEAN_DIR),
            capture_output=True,
            text=True,
            check=True,
        )
        if "sorry" in (r_proto.stdout + r_proto.stderr):
            raise AssertionError(f"IronbondProtocol.lean uses sorry:\n{r_proto.stdout}{r_proto.stderr}")
        env = {**os.environ, "LEAN_PATH": tmp}
        bridge_olean = pathlib.Path(tmp) / "VerifiedCBridge.olean"
        r_bridge = subprocess.run(
            [lean_bin, "-o", str(bridge_olean), "VerifiedCBridge.lean"],
            cwd=str(LEAN_DIR),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        if "sorry" in (r_bridge.stdout + r_bridge.stderr):
            raise AssertionError(f"VerifiedCBridge.lean uses sorry:\n{r_bridge.stdout}{r_bridge.stderr}")
        emitted = subprocess.run(
            [lean_bin, "--run", str(LEAN_DIR / "emit_c_spec.lean")],
            cwd=str(LEAN_DIR),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        committed_hdr = ROOT / "formal" / "cbmc" / "lean_spec_gen.h"
        if not committed_hdr.exists() or committed_hdr.read_text() != emitted:
            raise AssertionError(
                f"{committed_hdr} is out of sync with VerifiedCBridge.lean! "
                "Re-generate with `lean --run formal/lean/emit_c_spec.lean > formal/cbmc/lean_spec_gen.h`."
            )
        emitted_js = subprocess.run(
            [lean_bin, "--run", str(LEAN_DIR / "emit_js_spec.lean")],
            cwd=str(LEAN_DIR),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        committed_js = LEAN_DIR / "lean_spec_gen.mjs"
        if not committed_js.exists() or committed_js.read_text() != emitted_js:
            raise AssertionError(
                f"{committed_js} is out of sync with VerifiedCBridge.lean! "
                "Re-generate with `lean --run formal/lean/emit_js_spec.lean > formal/lean/lean_spec_gen.mjs`."
            )
        lean = OracleProc([lean_bin, "--run", str(LEAN_DIR / "lean_oracle.lean")], env=env)
        c_bin = OracleProc([str(c_oracle_path)])

        rng = random.Random(args.seed)
        bridge_text = (LEAN_DIR / "VerifiedCBridge.lean").read_text()
        n_ast = len(re.findall(r"^theorem\s+ast_\w+_sound\b", bridge_text, re.MULTILINE))
        results = [(f"VerifiedCBridge.lean ({n_ast} AST proofs + C/JS spec sync)", n_ast + 2)]
        node_bin = shutil.which("node")
        if node_bin:
            r_ext = subprocess.run(
                [node_bin, str(LEAN_DIR / "check_ext_bridge.mjs")],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=True,
            )
            m_ext = re.search(r"(\d+)\s+exact matches", r_ext.stdout)
            if not m_ext:
                raise AssertionError(f"Could not parse check_ext_bridge.mjs match count:\n{r_ext.stdout}{r_ext.stderr}")
            results.append(("Extension background.js <-> lean_spec_gen.mjs", int(m_ext.group(1))))

        def run_pair(domain: str, cmd: str):
            lo = lean.ask(cmd)
            co = c_bin.ask(cmd)
            if lo != co:
                raise AssertionError(
                    f"DRIFT DETECTED in [{domain}]!\n"
                    f"  cmd:  {cmd}\n"
                    f"  Lean: {lo}\n"
                    f"  C:    {co}"
                )

        try:
            # 1. Constant & Sentinel Sync (Lean <-> C headers <-> CBMC)
            l_consts = parse_kv(lean.ask("CONSTS"))
            c_consts = parse_kv(c_bin.ask("CONSTS"))
            for k in ("guardMs", "holdWarn", "holdDanger", "fwValid", "diceMin", "ksAttempts"):
                if l_consts[k] != c_consts[k]:
                    raise AssertionError(f"Constant mismatch for {k}: Lean={l_consts[k]} vs C={c_consts[k]}")
            n_src = check_source_constants(lean_text, c_consts)
            results.append(("Constants & sentinels (Lean <-> C <-> CBMC)", 6 + n_src))

            # 2. Fee Guard (feeguard.c <-> feeGuard)
            fee_cases = 0
            limit_sets = [
                (50000, 200000, 1000000),              # FEE_BTC
                (50000, 200000, 0),                    # FEE_BTC_TEST
                (200000000, 2000000000, 20000000000),  # FEE_DOGE
                (5000000, 50000000, 500000000),        # FEE_SOL
                (1000000000, 10000000000, 100000000000),  # FEE_XMR
            ]
            for warn, danger, refuse in limit_sets:
                boundary_fees = [0, 1, warn - 1, warn, warn + 1, danger - 1, danger, danger + 1]
                if refuse > 0:
                    boundary_fees += [refuse - 1, refuse, refuse + 1, refuse * 2]
                for cur in (0, 1, 2):
                    for fee in boundary_fees:
                        for sent in (0, fee, fee + 1, fee * 10, fee * 10 + 1):
                            run_pair("feeguard", f"FEE {cur} {fee} {sent} {warn} {danger} {refuse}")
                            fee_cases += 1
            for _ in range(300):
                warn, danger, refuse = rng.choice(limit_sets)
                cur = rng.randint(0, 2)
                fee = rng.randint(0, max(refuse * 2, danger * 3))
                sent = rng.choice([0, rng.randint(0, max(fee * 15, 1000))])
                run_pair("feeguard", f"FEE {cur} {fee} {sent} {warn} {danger} {refuse}")
                fee_cases += 1
            results.append(("Fee guard (feeguard.c <-> feeGuard)", fee_cases))

            # 3. Clear-Signing State Machine (signflow.c <-> signStep / runTrace)
            sign_cases = 0
            for _ in range(250):
                risk = rng.randint(0, 2)
                pages = rng.randint(1, 4)
                refused = 1 if rng.random() < 0.15 else 0
                now = 1000
                evs = []
                n_steps = rng.randint(5, 25)
                for _s in range(n_steps):
                    now += rng.choice([0, 50, 250, 500, 600, 1499, 1500, 2999, 3000])
                    r = rng.random()
                    if r < 0.08:
                        okP, okH, rej, nxt, prv = 0, 0, 1, 0, 0
                    elif r < 0.20:
                        okP, okH, rej, nxt, prv = 0, 0, 0, 1, 0
                    elif r < 0.28:
                        okP, okH, rej, nxt, prv = 0, 0, 0, 0, 1
                    elif r < 0.55:
                        okP, okH, rej, nxt, prv = 1, 1, 0, 0, 0
                    elif r < 0.80:
                        okP, okH, rej, nxt, prv = 0, 1, 0, 0, 0
                    else:
                        okP, okH, rej, nxt, prv = 0, 0, 0, 0, 0
                    evs.append(f"{now},{okP},{okH},{rej},{nxt},{prv}")
                run_pair("signflow", f"SIGN {risk} {pages} {refused} 1000 " + " ".join(evs))
                sign_cases += 1
            results.append(("Clear-signing traces (signflow.c <-> signStep)", sign_cases))

            # 4. Seed & 4x TRNG + 99+ Dice Entropy (entropy.c <-> seedGenPreimage)
            ent_cases = 0
            good99 = make_sane_dice(rng, 99)
            good120 = make_sane_dice(rng, 120)
            good256 = make_sane_dice(rng, 256)
            good1024 = make_sane_dice(rng, 1024)
            bad_short = make_sane_dice(rng, 98)
            bad_char = good99[:40] + "7" + good99[41:]
            bad_pat = "123456" * 17
            # Exhaustive health matrix on good99 (2^5 = 32 chip combos)
            for mask in range(32):
                mcu = (mask >> 0) & 1
                tr01 = (mask >> 1) & 1
                opt = (mask >> 2) & 1
                apres = (mask >> 3) & 1
                aok = (mask >> 4) & 1
                run_pair("entropy", f"ENTROPY {mcu} {tr01} {opt} {apres} {aok} 1 {good99}")
                ent_cases += 1
            # Edge dice strings (empty, 1, 98, 99, 120, 256, 1024, bad char, pattern)
            for dstr, sane in [("-", 0), ("1", 0), (bad_short, 1), (good99, 1), (good120, 1), (good256, 1), (good1024, 1), (bad_char, 1), (bad_pat, 0)]:
                for apres in (0, 1):
                    run_pair("entropy", f"ENTROPY 1 1 1 {apres} 1 {sane} {dstr}")
                    ent_cases += 1
            for _ in range(40):
                dlen = rng.choice([0, 50, 98, 99, 100, 115])
                dstr = "-" if dlen == 0 else make_sane_dice(rng, dlen)
                mcu, tr01, opt, apres, aok = (rng.randint(0, 1) for _ in range(5))
                run_pair("entropy", f"ENTROPY {mcu} {tr01} {opt} {apres} {aok} 1 {dstr}")
                ent_cases += 1
            results.append(("4x TRNG + 99+ dice (entropy.c <-> seedGenPreimage)", ent_cases))

            # 5. Seaport 1.6 Anti-Drainer (seaport.c <-> seaportAccept) — EXHAUSTIVE!
            sea_cases = 0
            for offOk in (0, 1):
                for cond in (0, 1, 2):
                    for zhZero in (0, 1):
                        for nOff in (0, 1, 2):
                            for paid in (0, 1):
                                for longL in (0, 1):
                                    run_pair("seaport", f"SEAPORT {offOk} {cond} {zhZero} {nOff} {paid} {longL}")
                                    sea_cases += 1
            results.append(("Seaport 1.6 exhaustive (seaport.c <-> seaportAccept)", sea_cases))

            # 6. Permits EIP-2612 & Permit2 (permit.c <-> permitAccept) — EXHAUSTIVE!
            perm_cases = 0
            for kind in (0, 1, 2):
                for chOk in (0, 1):
                    for tokOk in (0, 1):
                        for ownOk in (0, 1):
                            for p2Ok in (0, 1):
                                for unlim in (0, 1):
                                    for longL in (0, 1):
                                        run_pair("permit", f"PERMIT {kind} {chOk} {tokOk} {ownOk} {p2Ok} {unlim} {longL}")
                                        perm_cases += 1
            results.append(("Permits exhaustive (permit.c <-> permitAccept)", perm_cases))

            # 7. Keystore PIN Counter & Mac-and-Destroy (keystore.c <-> tryUnlock)
            ks_cases = 0
            for _ in range(25):
                att = rng.choice([1, 2, 3, 10])
                wiped = 1 if rng.random() < 0.2 else 0
                tpin = 123456
                guesses = [str(tpin if rng.random() < 0.25 else rng.randint(100000, 999999)) for _ in range(rng.randint(3, 12))]
                run_pair("keystore", f"KS {att} {wiped} {tpin} " + " ".join(guesses))
                ks_cases += 1
            results.append(("Keystore PIN lockout (keystore.c <-> tryUnlock)", ks_cases))

            # 8. Vault Interrupted-Setup Guard (keystore.c <-> vaultUnlock) — EXHAUSTIVE!
            v_cases = 0
            for pend in (0, 1):
                for blob in (0, 1):
                    for att in (1, 5, 10):
                        for pinOk in (0, 1):
                            if not blob and att != 10:
                                continue
                            run_pair("vault", f"VAULT {pend} {blob} {att} {pinOk}")
                            v_cases += 1
            results.append(("Vault ks_pend guard (keystore.c <-> vaultUnlock)", v_cases))

            # 9. 25th-Word Plausible Deniability (policy.c <-> runPolicySaves)
            pol_cases = 0
            for hasPass in (0, 1):
                for nWrites in (0, 1, 2, 5, 8):
                    run_pair("policy", f"POLICY {hasPass} {nWrites}")
                    pol_cases += 1
            results.append(("25th-word zero-flash policy (policy.c <-> policySave)", pol_cases))

            # 10. Flashstore Dual-Bank Anti-Rollback (flashstore.c <-> fsSelectBank) — EXHAUSTIVE!
            fs_cases = 0
            for s0 in (0, 1, 2, 3):
                for s1 in (0, 1, 2, 3):
                    for g0, g1 in ((5, 10), (10, 10), (10, 5)):
                        run_pair("flashstore", f"FLASH {s0} {s1} {g0} {g1}")
                        fs_cases += 1
            results.append(("Flashstore exhaustive (flashstore.c <-> fsSelectBank)", fs_cases))

            # 11. SLIP-10 Hardened-Only Derivation (slip10.c <-> slip10PathValid) — EXHAUSTIVE!
            s10_cases = 0
            for depth in range(0, 5):
                for mask in range(1 << depth):
                    toks = [str((mask >> i) & 1) for i in range(depth)] or ["-"]
                    run_pair("slip10", "SLIP10 " + " ".join(toks))
                    s10_cases += 1
            results.append(("SLIP-10 hardened-only (slip10.c <-> slip10PathValid)", s10_cases))

            # 12. Message Blind-Sign Policy (message.c <-> msgPolicyValid) — EXHAUSTIVE!
            msg_cases = 0
            for pr in (0, 1):
                for hx in (0, 1):
                    run_pair("message", f"MSG {pr} {hx}")
                    msg_cases += 1
            results.append(("Message policy (message.c <-> msgPolicyValid)", msg_cases))

            # 13. Hyperliquid Spot Anti-Spoofing (hyperliquid.c <-> hlSpotValid) — EXHAUSTIVE!
            hl_cases = 0
            for is_main in (0, 1):
                for canon in ("0", "1", "2"):  # canonical Mainnet USDC / HYPE / PURR IDs
                    for sup in (0, 1, 2, 3):   # supplied names: USDC, HYPE, PURR, MEME
                        run_pair("hlspot", f"HLSPOT {is_main} {canon} {sup}")
                        hl_cases += 1
                # Unknown token ID with non-canonical name ("MEME")
                run_pair("hlspot", f"HLSPOT {is_main} - 3")
                hl_cases += 1
            results.append(("Hyperliquid spot (hyperliquid.c <-> hlSpotValid)", hl_cases))

            # 14. Monero Account Path (monero_wallet.c <-> xmrPathValid) — EXHAUSTIVE BOUNDARIES!
            xmr_path_cases = 0
            H = 0x80000000
            for n in (0, 2, 3, 4):
                for p0 in (44, 44 | H, 84 | H):
                    for p1 in (128, 128 | H, 501 | H):
                        for p2 in (0, H, 1 | H, 99 | H, 100 | H):
                            run_pair("xmrpath", f"XMRPATH {n} {p0} {p1} {p2}")
                            xmr_path_cases += 1
            results.append(("Monero path (monero_wallet.c <-> xmrPathValid)", xmr_path_cases))

            # 15. Monero Mainnet Address Decode (monero_wallet.c <-> xmrAddrDecodeKind) — EXHAUSTIVE!
            xmr_addr_cases = 0
            for pfx in (0x12, 0x2a, 0x13, 0x35, 0x3f, 0x36, 0x18, 0x24, 0x19, 0x00):
                for raw_len in (68, 69, 77):
                    for chk in (0, 1):
                        for pts in (0, 1):
                            run_pair("xmraddr", f"XMRADDR {pfx} {raw_len} {chk} {pts}")
                            xmr_addr_cases += 1
            results.append(("Monero address decode (monero_wallet.c <-> xmrAddrDecodeKind)", xmr_addr_cases))

        finally:
            lean.close()
            c_bin.close()

    total = sum(n for _, n in results)
    print("=== Lean 4 <-> Real C Firmware Conformance Results ===")
    for name, n in results:
        print(f"  PASS  {name:<54} {n:5d} exact matches")
    print(f"\nALL {total} executable Lean 4 <-> compiled C firmware conformance checks matched 100%.")


if __name__ == "__main__":
    main()
