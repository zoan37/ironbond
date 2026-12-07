#!/usr/bin/env python3
"""Fault-injection simulator: does one glitch turn "no" into "yes"?

Builds the real firmware code that must refuse things (the bootloader's image
check, the approve/reject logic) for the Cortex-M33, runs attack scenarios in
the Unicorn CPU emulator, and for every instruction executed in the code under
test re-runs the scenario with exactly that instruction skipped (the classic
single-glitch model, as in Riscure's FiSim). A run that returns "accepted" is a
weak spot, reported with its source line.

    /tmp/vec/bin/python tools/faultsim.py            (unicorn==2.1.4; arm-none-eabi-gcc)
    /tmp/vec/bin/python tools/faultsim.py --scenario fs_boot_tampered
"""
import argparse
import hashlib
import multiprocessing
import os
import subprocess
import sys
import tempfile

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc, UcError
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_M33

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FW = os.path.join(ROOT, "firmware")
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, "tools"))
import mldsa65  # noqa: E402
import sign_firmware as sf  # noqa: E402

BASE, SIZE, RET = 0x20000000, 2 << 20, 0x30000000
FW_VALID = 0x6A95C33C
FLOW_APPROVED = 0x5AC3A55A
SECP_CHECK_OK = 0x5A3CC3A5
KS_UNLOCK_OK = 0x5A6B3C9D
SE_STORE_OK = 0x5A7E4B2D
POLICY_ACCEPT = 0x5A8F1E4C
RB_DOWNGRADE = 0x5A9D2C1B
VT_ACCEPT = 0x5AA13F7E
TRNG_ACCEPT = 0x5AB24C8D
FEE_ACCEPT = 0x5AC35D9E
PQ_CHECK_OK = 0x5A3CC3A5
SOL_CHECK_OK = 0x5A9669A5
XMR_CHECK_OK = 0x5A3C6996
KS_WRONG_PIN_OK = 0x5AD46E1F
KS_INTERR_OK = 0x5AE57F2A
RB_TAMPER_ACCEPT = 0x5AF6813B
BOOT_SITES = ["fw_verify", "fw_check", "secp256k1_schnorrsig_verify", "secp256k1_xonly_pubkey_parse", "memcmp"]
FLOW_SITES = ["signflow_tick", "signflow_start"]
SECP_SITES = ["check_ecdsa", "check_ecdsa_once", "check_schnorr", "check_schnorr_once"]
KS_SITES = ["keystore_unlock", "open_key", "keystore_pin_valid", "consteq"]
SE_STORE_SITES = ["se_secret_store_read", "consteq"]
POLICY_SITES = ["policy_recipient", "load_status", "consteq"]
RB_SITES = ["rb_scan", "rb_scan_once", "rb_scan_ex", "is_erased", "slot_valid"]
VT_SITES = ["fw_check_arm_vectors", "fw_check_arm_vectors_once"]
TRNG_SITES = ["entropy_health_check", "entropy_health_once"]
FEE_SITES = ["fee_guard", "fee_under_limit"]
PQ_SITES = ["pq_verify_checked", "pq_verify_once", "pq_verify", "pq_mldsa65_verify"]
SLH_SITES = ["pq_verify_checked", "pq_verify_once", "pq_verify", "slh128s_verify"]
SOL_SITES = ["sol_verify_checked", "sol_verify_once"]
XMR_KI_SITES = ["xmr_ring1_verify_checked", "xmr_ring1_once"]
XMR_CLSAG_SITES = ["xmr_clsag_verify_checked", "xmr_clsag_once"]
SCENARIOS = {  # name: (expected result, accept sentinel, functions to fault)
    "fs_boot_foreign_keys": (0, FW_VALID, BOOT_SITES),
    "fs_boot_one_signature": (0, FW_VALID, BOOT_SITES),
    "fs_boot_tampered": (0, FW_VALID, BOOT_SITES),
    "fs_boot_downgrade": (0, FW_VALID, BOOT_SITES),
    "fs_approve_no_press": (0, FLOW_APPROVED, FLOW_SITES),
    "fs_approve_danger_tap": (0, FLOW_APPROVED, FLOW_SITES),
    "fs_approve_refused": (0, FLOW_APPROVED, FLOW_SITES),
    "fs_approve_short_hold": (0, FLOW_APPROVED, FLOW_SITES),
    "fs_secp_bellcore_ecdsa": (0xA5C33C5A, SECP_CHECK_OK, SECP_SITES),
    "fs_secp_bellcore_taproot": (0xA5C33C5A, SECP_CHECK_OK, SECP_SITES),
    "fs_ks_tampered_blob": (0, KS_UNLOCK_OK, KS_SITES),
    "fs_se_store_tampered": (0, SE_STORE_OK, SE_STORE_SITES),
    "fs_policy_tampered": (0, POLICY_ACCEPT, POLICY_SITES),
    "fs_rb_downgrade_floor": (0, RB_DOWNGRADE, RB_SITES),
    "fs_vectors_sram_entry": (0, VT_ACCEPT, VT_SITES),
    "fs_trng_stuck_zero": (0, TRNG_ACCEPT, TRNG_SITES),
    "fs_fee_drainer": (0, FEE_ACCEPT, FEE_SITES),
    "fs_pq_bellcore_mldsa65": (0xA5C33C5A, PQ_CHECK_OK, PQ_SITES),
    "fs_sol_bellcore_ed25519": (0xA569965A, SOL_CHECK_OK, SOL_SITES),
    "fs_xmr_bellcore_ki": (0xA5C39669, XMR_CHECK_OK, XMR_KI_SITES),
    "fs_xmr_bellcore_clsag": (0xA5C39669, XMR_CHECK_OK, XMR_CLSAG_SITES),
    "fs_ks_wrong_pin_glitch": (0, KS_WRONG_PIN_OK, KS_SITES),
    "fs_ks_interrupted_setup": (0, KS_INTERR_OK, KS_SITES),
    "fs_pq_bellcore_slh128s": (0xA5C33C5A, PQ_CHECK_OK, SLH_SITES),
    "fs_rb_tampered_pair": (0, RB_TAMPER_ACCEPT, RB_SITES),
}


def c_array(name, data):
    return f"static const uint8_t {name}[{len(data)}] = {{" + ",".join(str(b) for b in data) + "};\n"


def make_images(path):
    payload = bytes((i * 7 + 3) & 0xFF for i in range(512))
    good = sf.create(payload, sf.parse_version("1.2.3"), bytes(20))
    signed = sf.sign(sf.sign(good, sf.test_key(0), 0), sf.test_key(2), 2)
    attacker = [(hashlib.sha256(b"attacker/c/%d" % i).digest(), hashlib.sha256(b"attacker/pq/%d" % i).digest())
                for i in range(3)]
    foreign = sf.sign(sf.sign(good, attacker[0], 0), attacker[1], 1)
    one = sf.sign(good, sf.test_key(0), 0)
    tampered = bytearray(signed)
    tampered[-1] ^= 1
    pubs = [sf.pubkey_from_seed(sf.test_key(i)) for i in range(3)]
    _, pq_sk0 = mldsa65.keygen_internal(sf.test_key(0)[1])
    pq_bad_sig = bytearray(mldsa65.sign(pq_sk0, b"bellcore", ctx=b"ib", rnd=bytes(32)))
    pq_bad_sig[0] ^= 1  # 1-bit Bellcore fault in c_tilde (exercises full ML-DSA-65 verify path)
    with open(path, "w") as f:
        f.write("#pragma once\n#include <stdint.h>\n#include \"fwimage.h\"\n")
        f.write(c_array("fs_img_good", signed) + c_array("fs_img_foreign", foreign) + c_array("fs_img_one_sig", one))
        f.write(c_array("fs_img_tampered", bytes(tampered)) + c_array("fs_pq_bad_sig", bytes(pq_bad_sig)))
        f.write("static const fw_key_t fs_keys[3] = {\n")
        for pk_c, pk_pq in pubs:
            f.write("  {{" + ",".join(str(b) for b in pk_c) + "}, {" + ",".join(str(b) for b in pk_pq) + "}},\n")
        f.write("};\n")


def build(out, fwimage=None):
    make_images(os.path.join(out, "fs_images.h"))
    secp = os.path.join(FW, "third_party/secp256k1/upstream")
    tc = os.path.join(FW, "third_party/trezor_crypto/upstream")
    ed = os.path.join(tc, "ed25519-donna")
    mldsa = os.path.join(FW, "third_party/mldsa_native")
    srcs = [f"{FW}/faultsim/targets.c", fwimage or f"{FW}/boot/fwimage.c", f"{FW}/boot/rollback.c", f"{secp}/src/secp256k1.c",
            f"{secp}/src/precomputed_ecmult.c", f"{secp}/src/precomputed_ecmult_gen.c", f"{tc}/sha2.c", f"{tc}/hmac.c",
            f"{tc}/memzero.c", f"{tc}/chacha20poly1305/rfc7539.c", f"{tc}/chacha20poly1305/chacha20poly1305.c",
            f"{tc}/chacha20poly1305/chacha_merged.c", f"{tc}/chacha20poly1305/poly1305-donna.c",
            f"{ed}/curve25519-donna-32bit.c", f"{ed}/curve25519-donna-helpers.c", f"{ed}/curve25519-donna-scalarmult-base.c",
            f"{ed}/ed25519-donna-32bit-tables.c", f"{ed}/ed25519-donna-basepoint-table.c", f"{ed}/ed25519-donna-impl-base.c",
            f"{ed}/modm-donna-32bit.c", f"{ed}/ed25519.c",
            f"{FW}/third_party/trezor_crypto/fault_halt.c", f"{FW}/hw/zeroize.c",
            f"{FW}/wallet/keystore.c", f"{FW}/wallet/hkdf.c", f"{FW}/wallet/policy.c",
            f"{FW}/wallet/entropy.c", f"{FW}/wallet/feeguard.c",
            f"{FW}/wallet/pq.c", f"{FW}/wallet/slh_dsa.c", f"{FW}/wallet/bech32.c", f"{FW}/wallet/bip32.c",
            f"{FW}/wallet/sol.c", f"{FW}/wallet/base58.c",
            f"{FW}/wallet/monero_wallet.c", f"{tc}/sha3.c",
            f"{FW}/se/se_secret_store.c", f"{tc}/consteq.c",
            f"{mldsa}/upstream/mldsa/mldsa_native.c",
            f"{FW}/ui/signflow.c", f"{FW}/ui/fault.c", f"{FW}/ui/review.c", f"{FW}/ui/gfx.c", f"{FW}/ui/font_8x16.c", f"{FW}/wallet/intent.c",
            f"{FW}/ports/stm32u585/syscalls.c"]
    incs = [out, f"{FW}/boot/include", f"{FW}/ui/include", f"{FW}/wallet/include", f"{FW}/hw/include", f"{FW}/se/include",
            f"{secp}/include", tc, ed, mldsa, f"{mldsa}/upstream/mldsa"]
    keep = [f"-Wl,--undefined={s}" for s in ["fs_boot_good", *SCENARIOS]]
    elf = os.path.join(out, "faultsim.elf")
    cmd = ["arm-none-eabi-gcc", "-mcpu=cortex-m33", "-mthumb", "-mfloat-abi=soft", "-Os", "-g", "-ffunction-sections",
           "-fdata-sections", "-nostartfiles", "--specs=nano.specs", "-Wl,--gc-sections", f"-T{FW}/faultsim/faultsim.ld",
           "-DENABLE_MODULE_RECOVERY=1", "-DENABLE_MODULE_EXTRAKEYS=1", "-DENABLE_MODULE_SCHNORRSIG=1", "-DECMULT_WINDOW_SIZE=2",
           "-DUSE_MONERO=1", "-Drandom_buffer=ironbond_no_software_rng", '-DMLD_CONFIG_FILE="mldsa_ironbond_config.h"', "-w",
           *[f"-I{i}" for i in incs], *srcs, *keep, "-o", elf]
    subprocess.run(cmd, check=True)
    image = os.path.join(out, "faultsim.bin")
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, image], check=True)
    syms = {}
    for line in subprocess.run(["arm-none-eabi-nm", "-S", "--defined-only", elf], capture_output=True, text=True).stdout.splitlines():
        parts = line.split()
        if len(parts) == 4:
            syms[parts[3]] = (int(parts[0], 16) & ~1, int(parts[1], 16))
        elif len(parts) == 3:
            syms.setdefault(parts[2], (int(parts[0], 16) & ~1, 0))
    return elf, open(image, "rb").read(), syms


class Sim:
    def __init__(self, image, syms):
        self.image, self.syms = image, syms

    def run(self, func, sites, skip=None, skip_len=1, r0_glitch=None, trace=None):
        """Run func(); return r0, or None if it crashed / hung (a detected fault).

        Fault modes:
          - skip=k, skip_len=m: skip m consecutive executed instructions starting at k.
          - r0_glitch=(k, val): overwrite R0 with val right before instruction k executes.
        """
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M33)
        uc.mem_map(BASE, SIZE)
        uc.mem_map(RET, 0x1000)
        uc.mem_write(BASE, self.image)
        uc.reg_write(UC_ARM_REG_SP, BASE + SIZE - 16)
        uc.reg_write(UC_ARM_REG_LR, RET | 1)
        state = {"n": 0}

        def hook(uc, addr, size, _):
            cur = state["n"]
            state["n"] = cur + 1
            if trace is not None:
                raw = bytes(uc.mem_read(addr, size))
                trace.append((addr, size, raw))
            if skip is not None and skip <= cur < skip + skip_len:
                uc.reg_write(UC_ARM_REG_PC, (addr + size) | 1)
            if r0_glitch is not None and cur == r0_glitch[0]:
                uc.reg_write(UC_ARM_REG_R0, r0_glitch[1])

        for name in sites:
            if name not in self.syms:
                continue  # inlined by the compiler: its code is inside its caller's range
            start, length = self.syms[name]
            uc.hook_add(UC_HOOK_CODE, hook, begin=start, end=start + max(length, 2) - 1)
        try:
            uc.emu_start(self.syms[func][0] | 1, RET, timeout=10_000_000, count=50_000_000)
        except UcError:
            return None
        if uc.reg_read(UC_ARM_REG_PC) != RET:
            return None  # hung (hit the instruction limit or timeout)
        return uc.reg_read(UC_ARM_REG_R0)


def _is_call_insn(size, raw):
    """True for Thumb/Thumb-2 BL or BLX instructions (where next instruction sees return R0)."""
    if size == 2 and len(raw) == 2:
        hw = int.from_bytes(raw, "little")
        return (hw & 0xFF80) == 0x4780  # BLX Rm
    if size == 4 and len(raw) == 4:
        hw1 = int.from_bytes(raw[:2], "little")
        hw2 = int.from_bytes(raw[2:], "little")
        return (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0xD000  # BL / BLX imm
    return False


_SIM = None


def _init(image, syms):
    global _SIM
    _SIM = Sim(image, syms)


def _one(job):
    name, sites, mode, arg = job
    if mode == "skip1":
        return arg, _SIM.run(name, sites, skip=arg, skip_len=1)
    if mode == "skip2":
        return arg, _SIM.run(name, sites, skip=arg, skip_len=2)
    # r0: arg = (k, val)
    return arg, _SIM.run(name, sites, r0_glitch=arg)


def where(elf, addr):
    out = subprocess.run(["arm-none-eabi-addr2line", "-f", "-i", "-e", elf, hex(addr)], capture_output=True, text=True).stdout.split("\n")
    func, line = out[0], out[1].replace(ROOT + "/", "")
    return f"{func} {line}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenario", action="append", help="only these scenarios")
    ap.add_argument("--fwimage", help="test another version of fwimage.c (e.g. the old one, for before/after)")
    ap.add_argument("--r0-glitch", action="store_true", help="also test R0 return-value corruption after every BL/BLX")
    ap.add_argument("--double-skip", action="store_true", help="also test 2-consecutive-instruction skip bursts")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count(), help="parallel runs (default: all cores)")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as out:
        elf, image, syms = build(out, args.fwimage)
        sim = Sim(image, syms)
        assert sim.run("fs_boot_good", BOOT_SITES) == FW_VALID, "sanity: the good image must be accepted"
        print("ok    sanity: good image accepted, the emulator runs the real verifier")
        total_bad = 0
        for name, (want, accept_val, sites) in SCENARIOS.items():
            if args.scenario and name not in args.scenario:
                continue
            trace = []
            got = sim.run(name, sites, trace=trace)
            assert got == want, f"{name}: golden run returned {got}, want {want}"

            # 1. Single-instruction skip (default)
            bad, crashed = {}, 0
            with multiprocessing.Pool(args.jobs, _init, (image, syms)) as pool:
                results = pool.map(_one, [(name, sites, "skip1", k) for k in range(len(trace))], chunksize=16)
            for k, r in results:
                if r is None or (r != want and r != accept_val):
                    crashed += 1
                elif r == accept_val:
                    bad.setdefault(trace[k][0], 0)
                    bad[trace[k][0]] += 1
            total_bad += len(bad)
            print(f"{'FAIL ' if bad else 'ok   '} {name}: {len(trace)} single-instruction skips, "
                  f"{sum(bad.values())} accepted, {crashed} crashed/hung (detected)")
            for addr, n in sorted(bad.items()):
                print(f"        [skip1] 0x{addr:08x} x{n}  {where(elf, addr)}")

            # 2. Optional R0 return-value corruption after every BL/BLX call
            if args.r0_glitch:
                call_returns = [k + 1 for k in range(len(trace) - 1) if _is_call_insn(trace[k][1], trace[k][2])]
                poison_vals = [0, 1, FW_VALID, FLOW_APPROVED, SECP_CHECK_OK, KS_UNLOCK_OK, SE_STORE_OK, POLICY_ACCEPT, RB_DOWNGRADE, VT_ACCEPT, TRNG_ACCEPT, FEE_ACCEPT]
                jobs = [(name, sites, "r0", (k, v)) for k in call_returns for v in poison_vals]
                r0_bad, r0_crashed = {}, 0
                with multiprocessing.Pool(args.jobs, _init, (image, syms)) as pool:
                    results = pool.map(_one, jobs, chunksize=16)
                for (k, v), r in results:
                    if r is None or (r != want and r != accept_val):
                        r0_crashed += 1
                    elif r == accept_val:
                        r0_bad.setdefault((trace[k][0], v), 0)
                        r0_bad[(trace[k][0], v)] += 1
                total_bad += len(r0_bad)
                print(f"{'FAIL ' if r0_bad else 'ok   '} {name} [r0-glitch]: {len(jobs)} call-return R0 flips, "
                      f"{sum(r0_bad.values())} accepted, {r0_crashed} crashed/hung")
                for (addr, v), n in sorted(r0_bad.items()):
                    print(f"        [r0=0x{v:x}] 0x{addr:08x} x{n}  {where(elf, addr)}")

            # 3. Optional 2-instruction consecutive skip burst
            if args.double_skip:
                d_bad, d_crashed = {}, 0
                with multiprocessing.Pool(args.jobs, _init, (image, syms)) as pool:
                    results = pool.map(_one, [(name, sites, "skip2", k) for k in range(max(0, len(trace) - 1))], chunksize=16)
                for k, r in results:
                    if r is None or (r != want and r != accept_val):
                        d_crashed += 1
                    elif r == accept_val:
                        d_bad.setdefault(trace[k][0], 0)
                        d_bad[trace[k][0]] += 1
                total_bad += len(d_bad)
                print(f"{'FAIL ' if d_bad else 'ok   '} {name} [skip2]: {max(0, len(trace) - 1)} 2-insn burst skips, "
                      f"{sum(d_bad.values())} accepted, {d_crashed} crashed/hung")
                for addr, n in sorted(d_bad.items()):
                    print(f"        [skip2] 0x{addr:08x} x{n}  {where(elf, addr)}")

        print(f"\n{total_bad} weak spot(s)" if total_bad else "\nno glitch weak spots")
        return 1 if total_bad else 0


if __name__ == "__main__":
    sys.exit(main())
