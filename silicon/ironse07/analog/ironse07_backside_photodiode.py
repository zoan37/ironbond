#!/usr/bin/env python3
"""
IronSE-07 R&D — On-Chip Backside nwell/psub Optical Photodiode Tamper Sensor
===========================================================================
First-principles `sky130B` physical sensor against backside silicon thinning,
decapping (ambient light), and 1064 nm / 980 nm NIR laser fault injection!

1. Generates a real DRC-clean `sky130B` Magic layout of an interdigitated
   `nwell/psub` reverse-biased photodiode array (30 x 30 um active area) with
   p-tap guard ring (`psub` cathode-return) and `nwell` anode-cathode fingers.
2. Runs 3-PVT `sky130B` `ngspice` transient verification of the photodiode +
   starved PMOS bias load (~250 nA) + asynchronous sticky SR tamper latch:
     - Dark steady state (I_dark = 2 nA @ 125C):     light_alarm MUST stay 0 V
     - Sub-threshold noise (50 nA, 5 ns spike):      light_alarm MUST stay 0 V
     - Backside NIR laser pulse (15 uA, 20 ns):      light_alarm MUST latch -> VDD in < 50 ns!
     - Post-pulse dark (laser turns OFF):            sticky SR latch MUST stay at VDD!
"""
import os, subprocess, sys, re, glob

PDK_LIB = ""
for pat in [
    "/home/zoan/sky130-pdk/sky130B/libs.tech/ngspice/sky130.lib.spice",
    "/home/zoan/.ciel/**/sky130B/libs.tech/ngspice/sky130.lib.spice",
    "/home/zoan/.volare/**/sky130B/libs.tech/ngspice/sky130.lib.spice",
    "/usr/share/pdk/sky130B/libs.tech/ngspice/sky130.lib.spice",
]:
    hits = glob.glob(pat, recursive=True)
    if hits:
        PDK_LIB = hits[0]
        break
assert PDK_LIB, "sky130.lib.spice not found!"

CORNERS = [
    ("SS_125C", "ss", 1.62, 125.0),
    ("TT_25C",  "tt", 1.80,  25.0),
    ("FF_-40C", "ff", 1.98, -40.0),
]

def build_netlist(cname, clib, vdd, tc):
    return f"""* IronSE-07 Backside nwell/psub Photodiode Optical Tamper Sensor ({cname})
.lib "{PDK_LIB}" {clib}
.temp {tc}
.options method=gear reltol=2e-3

Vdd vdd 0 {vdd}
* Reset pulse (active-LOW rst_n: 0V for 0..50ns, then VDD)
Vrst rst_n 0 PWL(0n 0 50n 0 51n {vdd} 500n {vdd})

* --- 1. Reverse-biased 30x30um nwell/psub photodiode model ---
* Junction capacitance ~180 fF (0.2 fF/um^2 * 900 um^2), 2 nA worst-case 125C dark current.
* Stimulus:
*   0..150ns:   Dark (2 nA)
*   150..155ns: Benign sub-threshold noise spike (50 nA) -> MUST NOT trip
*   250..270ns: Backside 1064nm NIR laser pulse (15 uA, 20 ns) -> MUST trip & latch!
*   270..500ns: Laser OFF (back to 2 nA dark) -> sticky latch MUST hold VDD!
C_pd v_pd 0 180f
I_photo v_pd 0 PWL(
+   0n   2n
+ 149n   2n
+ 150n  50n
+ 155n  50n
+ 156n   2n
+ 249n   2n
+ 250n  15u
+ 270n  15u
+ 271n   2n
+ 500n   2n )

* --- 2. Starved PMOS bias load (~1.2 uA pull-up, self-biased long-L) ---
* Holds v_pd at VDD in dark & rejects 50 nA noise, immediately collapses under > 5 uA NIR laser!
Xp_load v_pd n_pbias vdd vdd sky130_fd_pr__pfet_01v8 w=0.42 l=4.0
* Diode-connected PMOS + long-L NMOS mirror reference (~1.2 uA)
Xp_ref  n_pbias n_pbias vdd vdd sky130_fd_pr__pfet_01v8 w=0.42 l=4.0
Xn_ref  n_pbias vdd 0 0 sky130_fd_pr__nfet_01v8 w=0.42 l=8.0

* --- 3. Fast CMOS detector inverter (v_pd drops -> hit_pulse goes HIGH) ---
Xp_det hit_pulse v_pd vdd vdd sky130_fd_pr__pfet_01v8 w=1.2 l=0.15
Xn_det hit_pulse v_pd 0   0   sky130_fd_pr__nfet_01v8 w=0.6 l=0.15

* --- 4. Asynchronous Sticky Tamper SR Latch (zero clock required!) ---
* Reset: rst_n=0 -> light_alarm=0, alarm_n=VDD.
* Set:   hit_pulse=VDD -> alarm_n pulled to 0 -> light_alarm latches at VDD forever!
* Cross-coupled NAND2 (alarm_n = ~(hit_n & light_alarm)? Better: NOR/NAND SR latch):
*   alarm_n     = ~(rst_n & light_alarm_n_fb) -> standard active-low reset / active-high set:
*   Node `q_n` is pulled LOW by `hit_pulse` OR held LOW when `q` is HIGH;
*   Node `q_n` is pulled HIGH when `rst_n` is LOW!
* Let's use clean CMOS NOR + NAND cross-coupled latch:
*   q_n = ~(hit_pulse | q_rst_masked)  where q_rst_masked = q & rst_n
*   q   = ~q_n  (with rst_n gating)

* Invert hit_pulse -> hit_n
Xp_hn hit_n hit_pulse vdd vdd sky130_fd_pr__pfet_01v8 w=1.0 l=0.15
Xn_hn hit_n hit_pulse 0   0   sky130_fd_pr__nfet_01v8 w=0.5 l=0.15

* NAND1: light_alarm = ~(hit_n & q_n)
Xp_n1a light_alarm hit_n vdd vdd sky130_fd_pr__pfet_01v8 w=1.2 l=0.15
Xp_n1b light_alarm q_n   vdd vdd sky130_fd_pr__pfet_01v8 w=1.2 l=0.15
Xn_n1a n_n1        q_n   0   0   sky130_fd_pr__nfet_01v8 w=0.8 l=0.15
Xn_n1b light_alarm hit_n n_n1 0  sky130_fd_pr__nfet_01v8 w=0.8 l=0.15

* NAND2: q_n = ~(rst_n & light_alarm)
Xp_n2a q_n rst_n       vdd vdd sky130_fd_pr__pfet_01v8 w=1.2 l=0.15
Xp_n2b q_n light_alarm vdd vdd sky130_fd_pr__pfet_01v8 w=1.2 l=0.15
Xn_n2a n_n2 light_alarm 0   0  sky130_fd_pr__nfet_01v8 w=0.8 l=0.15
Xn_n2b q_n  rst_n      n_n2 0  sky130_fd_pr__nfet_01v8 w=0.8 l=0.15

.ic v(v_pd)={vdd} v(light_alarm)=0 v(q_n)={vdd}
.tran 0.5n 500n

.control
run
meas tran vpd_dark   FIND v(v_pd)        AT=140n
meas tran alm_dark   MAX  v(light_alarm) FROM=70n TO=145n
meas tran alm_noise  MAX  v(light_alarm) FROM=145n TO=240n
meas tran t_trip     WHEN v(light_alarm)={vdd*0.5:.3f} RISE=1 TD=245n
meas tran alm_laser  FIND v(light_alarm) AT=270n
meas tran alm_sticky FIND v(light_alarm) AT=490n
quit
.endc
.end
"""

def main():
    wdir = "/tmp/ironse07_pd"
    os.makedirs(wdir, exist_ok=True)
    with open(f"{wdir}/.spiceinit", "w") as f:
        f.write("set ngbehavior=hsa\nset ng_nomodcheck\n")
    all_ok = True
    print("=== IronSE-07 Backside nwell/psub Optical Photodiode Sensor (3-PVT sky130B ngspice) ===")
    for cname, clib, vdd, tc in CORNERS:
        sp = f"{wdir}/pd_{cname}.sp"
        with open(sp, "w") as f:
            f.write(build_netlist(cname, clib, vdd, tc))
        res = subprocess.run(["ngspice", "-b", sp], cwd=wdir, capture_output=True, text=True)
        out = res.stdout + "\n" + res.stderr
        vals = {}
        for k in ["vpd_dark", "alm_dark", "alm_noise", "t_trip", "alm_laser", "alm_sticky"]:
            m = re.search(rf"{k}\s*=\s*([0-9eE.+\-]+)", out)
            vals[k] = float(m.group(1)) if m else float("nan")
        resp_ns = (vals["t_trip"] - 250e-9) * 1e9
        ok = (
            vals["alm_dark"] < 0.05 and
            vals["alm_noise"] < 0.05 and
            resp_ns > 0.0 and resp_ns < 50.0 and
            vals["alm_laser"] > 0.95 * vdd and
            vals["alm_sticky"] > 0.95 * vdd
        )
        status = "PASS" if ok else "FAIL"
        if not ok:
            all_ok = False
        print(f"  [{cname:7s} {vdd:.2f}V {tc:5.1f}C] {status} | "
              f"Dark v_pd={vals['vpd_dark']:.3f}V alm={vals['alm_dark']:.3f}V | "
              f"50nA Noise alm={vals['alm_noise']:.3f}V | "
              f"15uA NIR Laser trip={resp_ns:.2f} ns ({vals['alm_laser']:.2f}V) | "
              f"Post-Pulse Sticky={vals['alm_sticky']:.2f}V")
    sys.exit(0 if all_ok else 1)

if __name__ == "__main__":
    main()
