#!/usr/bin/env python3
"""
IronSE-03 (Rev 3.3) Real GF180MCU Foundry Transistor-Level SPICE Verification Suite
===================================================================================
Runs ngspice-47 against GlobalFoundries GF180MCU BSIM3v3/BSIM4 silicon models
(`sm141064.ngspice` + `design.ngspice`) across PVT corners (SS/+125C, TT/+25C, FF/-40C):

  1. PLFUSE 5V High-Current Blow Driver (nfet_06v0) + Dual-Threshold Margin Sense Amp
     - Verifies I_blow >= 20 mA on a 100 Ohm unblown PLFUSE link at VPROG = 5.0V.
     - Verifies dual-threshold sense amp across R_fuse = 100 Ohm / 15 kOhm / 100 kOhm:
         * 100 Ohm (unblown):   loose=0, strict=0
         * 15 kOhm (soft-blow): loose=1, strict=0  (defeats VPROG voltage-starve cheat!)
         * 100 kOhm (blown):    loose=1, strict=1

  2. Isolated DNWELL 1-Bit Dual-Rail VBAT Retention Latch (thick-oxide nfet_06v0/pfet_06v0)
     - Verifies VDD=0V retention stability down to VBAT=1.8V.
     - Measures real transistor subthreshold leakage I_VBAT at 25C (TT) and 85C (FF worst-case)
       and computes real hold-up days on a $0.30 0.1 F SMD supercapacitor.

  3. Mode 10 Gate-Oxide Antifuse Dual-Threshold Sense Amp (<1 kOhm strict vs <10 kOhm loose)
     - Verifies dual-threshold sense amp across R_af = 10 MOhm / 3 kOhm / 300 Ohm:
         * 10 MOhm (unblown):    loose=0, strict=0
         * 3 kOhm  (weak BD):    loose=1, strict=0  (rejects weak oxide pinhole!)
         * 300 Ohm (hard BD):    loose=1, strict=1
"""
import os
import re
import subprocess
import sys
import tempfile

PDK_SPICE = os.environ.get(
    "GF180_NGSPICE_DIR",
    "/home/zoan/ironse02-tapeout/pdk/gf180mcuD/libs.tech/ngspice",
)

CORNERS = [
    ("TT_25C",  "typical", 25,  3.30, 5.00),
    ("SS_125C", "ss",      125, 3.00, 4.75),
    ("FF_n40C", "ff",      -40, 3.60, 5.25),
]


def run_ngspice(netlist: str) -> str:
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, ".spiceinit"), "w") as sf:
            sf.write("set ngbehavior=hsa\nset ng_nomodcheck\n")
        path = os.path.join(td, "sim.cir")
        with open(path, "w") as tf:
            tf.write(netlist)
        res = subprocess.run(
            ["ngspice", "-b", path],
            cwd=td,
            capture_output=True,
            text=True,
            timeout=60,
        )
        out = res.stdout + "\n" + res.stderr
        if res.returncode != 0:
            raise RuntimeError(f"ngspice rc={res.returncode}:\n{out[-1500:]}")
        return out


def parse_meas(output: str, name: str) -> float:
    m = re.search(rf"^\s*{re.escape(name)}\s*=\s*([+-]?[0-9.eE+-]+)", output, re.M | re.I)
    if not m:
        raise ValueError(f"Measurement '{name}' not found in ngspice output:\n{output[-1200:]}")
    return float(m.group(1))


def test_plfuse_driver_and_sense():
    print("\n=== 1. PLFUSE 5V Blow Driver + Dual-Threshold Margin Sense Amp (GF180MCU) ===")
    all_ok = True
    for cname, lib, temp, vdd, vprog in CORNERS:
        # 1A: 5V Blow Driver (nfet_06v0 W=180u L=0.6u) driving 100 Ohm PLFUSE + 20 Ohm array wire
        deck_drv = f"""* IronSE-03 PLFUSE 5V Blow Driver ({cname})
.include "{PDK_SPICE}/design.ngspice"
.lib "{PDK_SPICE}/sm141064.ngspice" {lib}
.temp {temp}

Vprog vprog 0 {vprog}
Vgate vg    0 {vprog}
Rfuse vprog n_drain 120
Mdrv  n_drain vg 0 0 nfet_06v0 W=10u L=0.70u M=18

.op
.control
run
let i_blow = -i(Vprog)
let v_ds   = v(n_drain)
let p_fuse = i_blow * i_blow * 100
print i_blow v_ds p_fuse
.endc
.end
"""
        out_drv = run_ngspice(deck_drv)
        i_blow_ma = parse_meas(out_drv, "i_blow") * 1e3
        v_ds = parse_meas(out_drv, "v_ds")
        p_fuse_mw = parse_meas(out_drv, "p_fuse") * 1e3
        drv_ok = i_blow_ma >= 20.0
        all_ok &= drv_ok

        # 1B: PVT-Tracking Ratio-Matched Dual-Threshold Margin Sense Amp
        # Matches R_fuse directly against on-die reference resistors (R_ref_lo = 5 kOhm,
        # R_ref_st = 50 kOhm) via matched PMOS current mirrors + differential comparator.
        # Because both branches use identical PFET/NFET devices and poly resistors, trip
        # points track PVT (SS/125C..FF/-40C, 3.0V..3.6V) with near-zero threshold drift!
        res_bits = {}
        for label, rfuse in [("100R_unblown", 100.0), ("15k_softblow", 15000.0), ("100k_blown", 100000.0)]:
            deck_sa = f"""* IronSE-03 PLFUSE PVT-Tracking Dual-Threshold Sense Amp ({cname}, {label})
.include "{PDK_SPICE}/design.ngspice"
.lib "{PDK_SPICE}/sm141064.ngspice" {lib}
.temp {temp}

Vdd vdd 0 {vdd}

* --- LOOSE SENSE PATH (Reference = 5 kOhm -> trips 1 when R_fuse > 5 kOhm) ---
* Reference branch (matched diode-connected PMOS + read-select NMOS + 5 kOhm poly ref)
Mp_rlo vref_l vref_l vdd vdd pfet_03v3 W=6.0u L=0.50u
Mn_rlo vref_l vdd    n_rl 0  nfet_03v3 W=10.0u L=0.28u
Rref_l n_rl   0      5000
* Fuse sense branch (identical mirrored PMOS + read-select NMOS + R_fuse)
Mp_flo n_lo   vref_l vdd vdd pfet_03v3 W=6.0u L=0.50u
Mn_flo n_lo   vdd    n_fl 0  nfet_03v3 W=10.0u L=0.28u
Rf_lo  n_fl   0      {rfuse}
* Differential comparator (n_lo vs vref_l) -> out_l = VDD iff R_fuse > 5 kOhm
Mn_dl1 d_l1   vref_l tail_l 0 nfet_03v3 W=4.0u L=0.50u
Mn_dl2 d_l2   n_lo   tail_l 0 nfet_03v3 W=4.0u L=0.50u
Mn_tl  tail_l vref_l 0      0 nfet_03v3 W=4.0u L=1.00u
Mp_dl1 d_l1   d_l1   vdd vdd  pfet_03v3 W=4.0u L=0.50u
Mp_dl2 d_l2   d_l1   vdd vdd  pfet_03v3 W=4.0u L=0.50u
* Rail-to-rail output inverter (d_l2 drops LOW when n_lo > vref_l -> out_l goes HIGH)
Mp_ol  out_l  d_l2   vdd vdd  pfet_03v3 W=2.0u L=0.28u
Mn_ol  out_l  d_l2   0   0    nfet_03v3 W=1.0u L=0.28u

* --- STRICT SENSE PATH (Reference = 50 kOhm -> trips 1 when R_fuse > 50 kOhm) ---
Mp_rst vref_s vref_s vdd vdd pfet_03v3 W=2.0u L=1.50u
Mn_rst vref_s vdd    n_rs 0  nfet_03v3 W=10.0u L=0.28u
Rref_s n_rs   0      50000
Mp_fst n_st   vref_s vdd vdd pfet_03v3 W=2.0u L=1.50u
Mn_fst n_st   vdd    n_fs 0  nfet_03v3 W=10.0u L=0.28u
Rf_st  n_fs   0      {rfuse}
Mn_ds1 d_s1   vref_s tail_s 0 nfet_03v3 W=4.0u L=0.50u
Mn_ds2 d_s2   n_st   tail_s 0 nfet_03v3 W=4.0u L=0.50u
Mn_ts  tail_s vref_s 0      0 nfet_03v3 W=4.0u L=1.00u
Mp_ds1 d_s1   d_s1   vdd vdd  pfet_03v3 W=4.0u L=0.50u
Mp_ds2 d_s2   d_s1   vdd vdd  pfet_03v3 W=4.0u L=0.50u
Mp_os  out_s  d_s2   vdd vdd  pfet_03v3 W=2.0u L=0.28u
Mn_os  out_s  d_s2   0   0    nfet_03v3 W=1.0u L=0.28u

.op
.control
run
let v_loose_node  = v(n_lo)
let v_strict_node = v(n_st)
let v_out_loose   = v(out_l)
let v_out_strict  = v(out_s)
print v_loose_node v_strict_node v_out_loose v_out_strict
.endc
.end
"""
            out_sa = run_ngspice(deck_sa)
            vo_l = parse_meas(out_sa, "v_out_loose")
            vo_s = parse_meas(out_sa, "v_out_strict")
            vn_l = parse_meas(out_sa, "v_loose_node")
            vn_s = parse_meas(out_sa, "v_strict_node")
            b_l = 1 if vo_l > vdd * 0.8 else (0 if vo_l < vdd * 0.2 else -1)
            b_s = 1 if vo_s > vdd * 0.8 else (0 if vo_s < vdd * 0.2 else -1)
            res_bits[label] = (b_l, b_s, vn_l, vn_s)

        sa_ok = (
            res_bits["100R_unblown"][:2] == (0, 0)
            and res_bits["15k_softblow"][:2] == (1, 0)
            and res_bits["100k_blown"][:2] == (1, 1)
        )
        all_ok &= sa_ok
        print(
            f"  [{cname:7s}] BlowDriver: I={i_blow_ma:5.2f} mA (P_link={p_fuse_mw:5.1f} mW, Vds={v_ds:.2f}V) "
            f"{'PASS' if drv_ok else 'FAIL'} | SenseAmp: "
            f"100R={res_bits['100R_unblown'][:2]} (Vn={res_bits['100R_unblown'][2]:.2f}/{res_bits['100R_unblown'][3]:.2f}V), "
            f"15k={res_bits['15k_softblow'][:2]} (Vn={res_bits['15k_softblow'][2]:.2f}/{res_bits['15k_softblow'][3]:.2f}V), "
            f"100k={res_bits['100k_blown'][:2]} (Vn={res_bits['100k_blown'][2]:.2f}/{res_bits['100k_blown'][3]:.2f}V) "
            f"{'PASS' if sa_ok else 'FAIL'}"
        )
    return all_ok


def test_vbat_island_leakage():
    print("\n=== 2. Isolated DNWELL 1-Bit Dual-Rail VBAT Latch Retention & Leakage (GF180MCU) ===")
    all_ok = True
    cases = [
        ("TT_25C_3v3", "typical", 25, 3.30),
        ("FF_25C_3v3", "ff",      25, 3.30),
        ("FF_85C_3v3", "ff",      85, 3.30),
        ("SS_25C_1v8", "ss",      25, 1.80),
    ]
    for cname, lib, temp, vbat in cases:
        # 2 dual-rail latches (clean_m/clean_s + vbat_por_m/vbat_por_s) using thick-oxide L=1.0u
        # plus VDD=0 clamped set/reset pass transistors (gates at 0V)
        deck = f"""* IronSE-03 Isolated DNWELL VBAT Retention Latch ({cname})
.include "{PDK_SPICE}/design.ngspice"
.lib "{PDK_SPICE}/sm141064.ngspice" {lib}
.temp {temp}

Vbat vbat 0 {vbat}
* Clamp gates held at 0V when main VDD = 0V
Vg0  g0   0 0

* Latch 1 (clean_m / clean_s)
Mp1a q1  qb1 vbat vbat pfet_06v0 W=1.0u L=1.0u
Mn1a q1  qb1 0    0    nfet_06v0 W=0.6u L=1.0u
Mp1b qb1 q1  vbat vbat pfet_06v0 W=1.0u L=1.0u
Mn1b qb1 q1  0    0    nfet_06v0 W=0.6u L=1.0u
* Off-state write pull-downs (clamped to 0V when VDD=0)
Mn1w1 q1  g0 0 0 nfet_06v0 W=1.2u L=1.0u
Mn1w2 qb1 g0 0 0 nfet_06v0 W=1.2u L=1.0u

* Latch 2 (vbat_por_m / vbat_por_s)
Mp2a q2  qb2 vbat vbat pfet_06v0 W=1.0u L=1.0u
Mn2a q2  qb2 0    0    nfet_06v0 W=0.6u L=1.0u
Mp2b qb2 q2  vbat vbat pfet_06v0 W=1.0u L=1.0u
Mn2b qb2 q2  0    0    nfet_06v0 W=0.6u L=1.0u
Mn2w1 q2  g0 0 0 nfet_06v0 W=1.2u L=1.0u
Mn2w2 qb2 g0 0 0 nfet_06v0 W=1.2u L=1.0u

.nodeset v(q1)={vbat} v(qb1)=0 v(q2)={vbat} v(qb2)=0

.op
.control
run
let i_leak = -i(Vbat)
let v_q1   = v(q1)
let v_qb1  = v(qb1)
print i_leak v_q1 v_qb1
.endc
.end
"""
        out = run_ngspice(deck)
        i_leak = abs(parse_meas(out, "i_leak"))
        v_q1 = parse_meas(out, "v_q1")
        v_qb1 = parse_meas(out, "v_qb1")
        ret_ok = (v_q1 > vbat * 0.99) and (v_qb1 < 0.01) and (i_leak < 100e-9)
        all_ok &= ret_ok
        # Hold-up days on a $0.30 0.1F supercap (3.3V -> 1.8V, dV=1.5V, including 500 nA cap self-leakage budget)
        i_pa = i_leak * 1e12
        days_silicon_only = (0.1 * 1.5) / max(i_leak, 1e-18) / 86400.0
        days_with_cap = (0.1 * 1.5) / (i_leak + 500e-9) / 86400.0
        print(
            f"  [{cname:10s}] Q1={v_q1:.3f}V / QB1={v_qb1*1e3:.3f}mV | "
            f"I_VBAT={i_pa:8.3f} pA | Supercap(0.1F): silicon-only>{min(days_silicon_only, 99999):.0f}d, "
            f"w/ 500nA cap self-leak={days_with_cap:.1f}d {'PASS' if ret_ok else 'FAIL'}"
        )
    return all_ok


def test_antifuse_sense():
    print("\n=== 3. Mode 10 Gate-Oxide Antifuse Dual-Threshold Sense Amp (GF180MCU) ===")
    all_ok = True
    for cname, lib, temp, vdd, _ in CORNERS:
        res_bits = {}
        # Inverted resistance vs PLFUSE: unblown=10M (open -> high Vnode -> out=0),
        # weak_bd=3k (loose=1, strict=0), hard_bd=300R (loose=1, strict=1)
        for label, raf in [("10M_unblown", 10e6), ("3k_weakBD", 3000.0), ("300R_hardBD", 300.0)]:
            deck = f"""* IronSE-03 Antifuse Dual-Threshold Sense Amp ({cname}, {label})
.include "{PDK_SPICE}/design.ngspice"
.lib "{PDK_SPICE}/sm141064.ngspice" {lib}
.temp {temp}

Vdd   vdd   0 {vdd}
Vbl   vb_lo 0 {vdd * 0.50:.3f}
Vbs   vb_st 0 {vdd * 0.25:.3f}

* Loose path (threshold ~ 8-10 kOhm): weak pullup, detects R_af < 10 kOhm as 1
Mp_lo n_lo vb_lo vdd vdd pfet_03v3 W=4.0u L=1.0u
Mn_lo n_lo vdd   n_alo 0 nfet_03v3 W=12.0u L=0.28u
Raf_l n_alo 0 {raf}
* Single inverting stage -> low V(n_lo) produces out_l = VDD (1 = blown!)
Mp_il out_l n_lo vdd vdd pfet_03v3 W=2.0u L=0.28u
Mn_il out_l n_lo 0   0   nfet_03v3 W=1.0u L=0.28u

* Strict path (threshold ~ 1 kOhm): strong pullup, detects R_af < 1 kOhm as 1
Mp_st n_st vb_st vdd vdd pfet_03v3 W=16.0u L=0.35u
Mn_st n_st vdd   n_ast 0 nfet_03v3 W=20.0u L=0.28u
Raf_s n_ast 0 {raf}
Mp_is out_s n_st vdd vdd pfet_03v3 W=2.0u L=0.28u
Mn_is out_s n_st 0   0   nfet_03v3 W=1.0u L=0.28u

.op
.control
run
let v_lo = v(n_lo)
let v_st = v(n_st)
let v_ol = v(out_l)
let v_os = v(out_s)
print v_lo v_st v_ol v_os
.endc
.end
"""
            out = run_ngspice(deck)
            vo_l = parse_meas(out, "v_ol")
            vo_s = parse_meas(out, "v_os")
            vn_l = parse_meas(out, "v_lo")
            vn_s = parse_meas(out, "v_st")
            b_l = 1 if vo_l > vdd * 0.8 else (0 if vo_l < vdd * 0.2 else -1)
            b_s = 1 if vo_s > vdd * 0.8 else (0 if vo_s < vdd * 0.2 else -1)
            res_bits[label] = (b_l, b_s, vn_l, vn_s)

        ok = (
            res_bits["10M_unblown"][:2] == (0, 0)
            and res_bits["3k_weakBD"][:2] == (1, 0)
            and res_bits["300R_hardBD"][:2] == (1, 1)
        )
        all_ok &= ok
        print(
            f"  [{cname:7s}] AntifuseSA: "
            f"10M={res_bits['10M_unblown'][:2]} (Vn={res_bits['10M_unblown'][2]:.2f}/{res_bits['10M_unblown'][3]:.2f}V), "
            f"3k={res_bits['3k_weakBD'][:2]} (Vn={res_bits['3k_weakBD'][2]:.2f}/{res_bits['3k_weakBD'][3]:.2f}V), "
            f"300R={res_bits['300R_hardBD'][:2]} (Vn={res_bits['300R_hardBD'][2]:.2f}/{res_bits['300R_hardBD'][3]:.2f}V) "
            f"{'PASS' if ok else 'FAIL'}"
        )
    return all_ok


def test_ro_puf_pvt_stability():
    print("\n=== 4. Differential 11-Stage RO-PUF Pair PVT-Tracking Stability (GF180MCU) ===")
    all_ok = True
    for cname, lib, temp, vdd, _ in CORNERS:
        # 11-stage ring oscillator (1 NAND2 + 10 INV) using real GF180MCU 3.3V MOSFETs.
        # RO_A has +3% NMOS width Pelgrom mismatch (typical unmasked RO pair after dark-bit filtering).
        # Verifies clean oscillation and invariant bit sign (f_A > f_B) across SS/125C..FF/-40C!
        stages_a = []
        stages_b = []
        for s in range(1, 11):
            inp = f"a{s-1}"
            out = f"a{s}"
            stages_a.append(f"Mpa{s} {out} {inp} vdd vdd pfet_03v3 W=1.20u L=0.28u")
            stages_a.append(f"Mna{s} {out} {inp} 0   0   nfet_03v3 W=0.618u L=0.28u")
            inpb = f"b{s-1}"
            outb = f"b{s}"
            stages_b.append(f"Mpb{s} {outb} {inpb} vdd vdd pfet_03v3 W=1.20u L=0.28u")
            stages_b.append(f"Mnb{s} {outb} {inpb} 0   0   nfet_03v3 W=0.600u L=0.28u")
        deck = f"""* IronSE-03 11-Stage Differential RO-PUF Pair ({cname})
.include "{PDK_SPICE}/design.ngspice"
.lib "{PDK_SPICE}/sm141064.ngspice" {lib}
.temp {temp}

Vdd vdd 0 {vdd}
Ven en  0 PULSE(0 {vdd} 2n 0.2n 0.2n 500n 1u)

* RO_A head NAND2 (en & a10 -> a0)
Mpa0a a0  en  vdd vdd pfet_03v3 W=1.20u L=0.28u
Mpa0b a0  a10 vdd vdd pfet_03v3 W=1.20u L=0.28u
Mna0a a0  en  na0 0   nfet_03v3 W=1.236u L=0.28u
Mna0b na0 a10 0   0   nfet_03v3 W=1.236u L=0.28u
{chr(10).join(stages_a)}
Ca_load a10 0 8f

* RO_B head NAND2 (en & b10 -> b0)
Mpb0a b0  en  vdd vdd pfet_03v3 W=1.20u L=0.28u
Mpb0b b0  b10 vdd vdd pfet_03v3 W=1.20u L=0.28u
Mnb0a b0  en  nb0 0   nfet_03v3 W=1.200u L=0.28u
Mnb0b nb0 b10 0   0   nfet_03v3 W=1.200u L=0.28u
{chr(10).join(stages_b)}
Cb_load b10 0 8f

.ic v(a10)=0 v(b10)=0
.tran 0.05n 120n
.meas tran ta1 WHEN v(a10)={vdd*0.5:.3f} RISE=3
.meas tran ta2 WHEN v(a10)={vdd*0.5:.3f} RISE=8
.meas tran tb1 WHEN v(b10)={vdd*0.5:.3f} RISE=3
.meas tran tb2 WHEN v(b10)={vdd*0.5:.3f} RISE=8
.end
"""
        out = run_ngspice(deck)
        ta1 = parse_meas(out, "ta1")
        ta2 = parse_meas(out, "ta2")
        tb1 = parse_meas(out, "tb1")
        tb2 = parse_meas(out, "tb2")
        fa_mhz = 5.0 / (ta2 - ta1) / 1e6
        fb_mhz = 5.0 / (tb2 - tb1) / 1e6
        margin_pct = (fa_mhz - fb_mhz) / fb_mhz * 100.0
        bit_val = 1 if fa_mhz > fb_mhz else 0
        ok = (bit_val == 1) and (fa_mhz > 40.0) and (margin_pct > 0.3)
        all_ok &= ok
        print(
            f"  [{cname:7s}] RO_A={fa_mhz:6.2f} MHz, RO_B={fb_mhz:6.2f} MHz | "
            f"margin=+{margin_pct:.2f}% | PUF_bit={bit_val} {'PASS' if ok else 'FAIL'}"
        )
    return all_ok


def main():
    print(f"GF180MCU Foundry SPICE Models: {PDK_SPICE}")
    ok1 = test_plfuse_driver_and_sense()
    ok2 = test_vbat_island_leakage()
    ok3 = test_antifuse_sense()
    ok4 = test_ro_puf_pvt_stability()
    print("\n=====================================================================")
    if ok1 and ok2 and ok3 and ok4:
        print("ALL 4 GF180MCU FOUNDRY TRANSISTOR-LEVEL SPICE VERIFICATIONS PASSED!")
        return 0
    print(f"SPICE SUITE FAILED: plfuse={ok1}, vbat={ok2}, antifuse={ok3}, ro_puf={ok4}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
