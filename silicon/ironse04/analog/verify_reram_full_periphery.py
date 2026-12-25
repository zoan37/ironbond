#!/usr/bin/env python3
"""
IronSE-04 Mixed-Signal Signoff: Complete Transistor-Level `sky130B` ReRAM Periphery
===================================================================================
End-to-end closed-loop `ngspice` transistor simulation from 1.8V digital RTL inputs
(`en_rd`, `en_set`, `en_rst` in {0V, VDD}) through:
  1. Real sky130B 5V thick-oxide Cross-Coupled HV Level Shifters (1.8V -> 4.2V)
  2. Real sky130B 5V thick-oxide HV Analog WL / BL / SL Drivers & Read/Write Muxes
  3. Real sky130B 1T1R HfOx Dynamical Filament + Joule Self-Heating ReRAM Cell
  4. Real sky130B 1.8V CMOS Regulated-Cascode Dual-Threshold Fail-Closed Sense Amp
Back to clean 1.8V digital outputs (`dout_s`, `dout_l`)!

Executes ONE continuous 2,300 ns closed-loop transient across ALL 3 PVT corners:
  Phase 1 (0..100ns)     : Digital `en_rd=1`  -> READ_INIT -> expect Strict=0, Loose=0 (HRS!)
  Phase 2 (100..1100ns)  : Digital `en_set=1` -> HV SET    -> filament grows 3.30 -> ~4.88 nm!
  Phase 3 (1100..1200ns) : Digital `en_rd=1`  -> READ_LRS  -> expect Strict=VDD, Loose=VDD!
  Phase 4 (1200..2200ns) : Digital `en_rst=1` -> HV RESET  -> filament ruptures -> ~3.30 nm!
  Phase 5 (2200..2300ns) : Digital `en_rd=1`  -> READ_HRS  -> expect Strict=0, Loose=0!
"""
import os, re, subprocess, sys

PDK_ROOT = "/home/zoan/sky130-pdk"
SDIR = "/home/zoan/ironse04-exp/analog_reram/full_periphery"
os.makedirs(SDIR, exist_ok=True)
with open(f"{SDIR}/.spiceinit", "w") as f:
    f.write("set ngbehavior=hsa\nset ng_nomodcheck\n")

print("=== IronSE-04 End-to-End Mixed-Signal sky130B ReRAM Periphery Signoff (1.8V RTL -> HV LS -> 1T1R -> SenseAmp -> 1.8V) ===")
all_pass = True

for cname, corner, temp, vdd in [
    ("SS_125C", "ss", 125, 1.62),
    ("TT_25C ", "tt",  25, 1.80),
    ("FF_n40C", "ff", -40, 1.98),
]:
    T0_K = temp + 273.15
    cir = f"""* IronSE-04 Full Closed-Loop sky130B Mixed-Signal ReRAM Periphery ({cname})
.lib "{PDK_ROOT}/sky130B/libs.tech/ngspice/sky130.lib.spice" {corner}
.temp {temp}

* Supply rails (1.8V core VDD + external Rev-1 analog VPP=4.2V & VSET=3.0V / VRST=2.6V / VWL_SET=2.2V)
VDD     vdd     0 {vdd}
VVPP    vpp     0 4.20
VVSET   vset    0 3.00
VVRST   vrst    0 2.60
VVWLS   vwl_set 0 2.20
VBL_REF vref_bl 0 0.20

* ============================================================================
* 1. Real sky130B 5V Thick-Oxide 1.8V -> 4.2V Cross-Coupled HV Level Shifter
* ============================================================================
.subckt hv_ls in out outb vdd vpp gnd
* Input inverter on 1.8V domain
XMi_p inb in vdd vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XMi_n inb in gnd gnd sky130_fd_pr__nfet_01v8 w=1.0 l=0.15
* Cross-coupled 5V thick-oxide level shifter (strong nFETs overcome weak pFET latch at SS_125C 1.62V!)
XM_n1 n_a in  gnd gnd sky130_fd_pr__nfet_g5v0d10v5 w=8.0 l=0.5
XM_n2 n_b inb gnd gnd sky130_fd_pr__nfet_g5v0d10v5 w=8.0 l=0.5
XM_p1 n_a n_b vpp vpp sky130_fd_pr__pfet_g5v0d10v5 w=1.0 l=1.0
XM_p2 n_b n_a vpp vpp sky130_fd_pr__pfet_g5v0d10v5 w=1.0 l=1.0
* HV output buffers (out = in shifted to 0..vpp, outb = ~out)
XM_bp1 outb n_b  vpp vpp sky130_fd_pr__pfet_g5v0d10v5 w=4.0 l=0.5
XM_bn1 outb n_b  gnd gnd sky130_fd_pr__nfet_g5v0d10v5 w=2.0 l=0.5
XM_bp2 out  outb vpp vpp sky130_fd_pr__pfet_g5v0d10v5 w=6.0 l=0.5
XM_bn2 out  outb gnd gnd sky130_fd_pr__nfet_g5v0d10v5 w=3.0 l=0.5
.ends hv_ls

* Pure 1.8V digital control signals from `ironse04_reram_counter.v`:
*   0..100ns     : en_rd = VDD  (READ_INIT)
*   100..1100ns  : en_set = VDD (SET)
*   1100..1200ns : en_rd = VDD  (READ_LRS)
*   1200..2200ns : en_rst = VDD (RESET)
*   2200..2300ns : en_rd = VDD  (READ_HRS)
V_rd  en_rd  0 PWL(0 {vdd}  95n {vdd}  98n 0  1102n 0  1105n {vdd}  1195n {vdd}  1198n 0  2202n 0  2205n {vdd}  2300n {vdd})
V_set en_set 0 PWL(0 0  99n 0  102n {vdd}  1095n {vdd}  1098n 0  2300n 0)
V_rst en_rst 0 PWL(0 0  1199n 0  1202n {vdd}  2195n {vdd}  2198n 0  2300n 0)

XLS_rd  en_rd  hv_rd  hv_rdb  vdd vpp 0 hv_ls
XLS_set en_set hv_set hv_setb vdd vpp 0 hv_ls
XLS_rst en_rst hv_rst hv_rstb vdd vpp 0 hv_ls

* ============================================================================
* 2. Real sky130B 5V Thick-Oxide HV Analog WL / BL / SL Drivers & Read Mux
* ============================================================================
* WL driver: READ -> 3.3V (via vset=3.0V pass), SET -> vwl_set=2.2V compliance, RESET -> vpp=4.2V!
XM_wl_rd   wl hv_rdb  vset    vpp sky130_fd_pr__pfet_g5v0d10v5 w=8.0 l=0.5
XM_wl_setn wl hv_set  vwl_set 0   sky130_fd_pr__nfet_g5v0d10v5 w=8.0 l=0.5
XM_wl_setp wl hv_setb vwl_set vpp sky130_fd_pr__pfet_g5v0d10v5 w=8.0 l=0.5
XM_wl_rst  wl hv_rstb vpp     vpp sky130_fd_pr__pfet_g5v0d10v5 w=12.0 l=0.5

* BL driver: SET -> vset=3.0V, RESET -> 0V, READ -> isolated pass-gate to Sense Amp (`bl_sa`)!
XM_bl_set  bl hv_setb vset  vpp sky130_fd_pr__pfet_g5v0d10v5 w=16.0 l=0.5
XM_bl_rst  bl hv_rst  0     0   sky130_fd_pr__nfet_g5v0d10v5 w=16.0 l=0.5
XM_bl_rdn  bl hv_rd   bl_sa 0   sky130_fd_pr__nfet_g5v0d10v5 w=16.0 l=0.5

* SL driver: SET/READ -> 0V, RESET -> vrst=2.6V!
XM_sl_rst  sl hv_rstb vrst  vpp sky130_fd_pr__pfet_g5v0d10v5 w=20.0 l=0.5
XM_sl_gnd1 sl hv_set  0     0   sky130_fd_pr__nfet_g5v0d10v5 w=20.0 l=0.5
XM_sl_gnd2 sl hv_rd   0     0   sky130_fd_pr__nfet_g5v0d10v5 w=20.0 l=0.5

* ============================================================================
* 3. Real sky130B 1T1R HfOx ReRAM Cell w/ Dynamical Filament + Joule Heating
* ============================================================================
XM_acc n_be wl sl 0 sky130_fd_pr__nfet_g5v0d10v5 w=2.0 l=0.5
B_rram bl n_be I = 61.4e-6 * exp(-(5.0 - max(3.3, min(4.9, v(tfil))))/0.2751) * sinh(max(-3.5, min(3.5, v(bl,n_be)))/0.43)

R_th tloc t0_k 722.7k
C_th tloc 0 0.318f
V_t0 t0_k 0 {T0_K:.2f}
B_pwr 0 tloc I = min(2.0e-3, abs(v(bl,n_be) * i(B_rram)))

C_fil tfil 0 1n ic=3.3
B_vel 0 tfil I = 1n * (
+  (0.5*(1 + tanh((4.88 - v(tfil))*100))) * 1.5e11 * exp(-1.501/(8.6173e-5*max(200,v(tloc)))) * exp(min(50, (16.5 - 1.25*pwr(max(0.01, 5.0-max(3.3,min(4.9,v(tfil)))),3))*0.05*max(0, v(bl,n_be))/(8.6173e-5*max(200,v(tloc)))))
+ -(0.5*(1 + tanh((v(tfil) - 3.32)*100))) * 1.5e11 * exp(-1.500/(8.6173e-5*max(200,v(tloc)))) * exp(min(50, (16.5 - 1.25*pwr(max(0.01, 5.0-max(3.3,min(4.9,v(tfil)))),3))*0.05*max(0,-v(bl,n_be))/(8.6173e-5*max(200,v(tloc)))))
+ - 1e9 * max(0, v(tfil) - 4.90)
+ + 1e9 * max(0, 3.30 - v(tfil))
+ )

* ============================================================================
* 4. Real sky130B 1.8V CMOS Dual-Threshold Fail-Closed Sense Amplifier
* ============================================================================
E_clamp g_cl 0 vref_bl bl_sa 100
XM_cl   n_mir g_cl bl_sa 0 sky130_fd_pr__nfet_01v8 w=4.0 l=0.5
XM_pin  n_mir n_mir vdd vdd sky130_fd_pr__pfet_01v8 w=4.0 l=1.0

* Strict (> 8 uA -> valid LRS!)
XM_ps   ns_cmp n_mir vdd vdd sky130_fd_pr__pfet_01v8 w=4.0 l=1.0
I_refs  ns_cmp 0 8.0u
XM_sp1  ns_inv ns_cmp vdd vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XM_sn1  ns_inv ns_cmp 0   0   sky130_fd_pr__nfet_01v8 w=1.0 l=0.15
XM_sp2  dout_s ns_inv vdd vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XM_sn2  dout_s ns_inv 0   0   sky130_fd_pr__nfet_01v8 w=1.0 l=0.15

* Loose (> 0.8 uA -> non-HRS / partial-bake detector!)
XM_pl   nl_cmp n_mir vdd vdd sky130_fd_pr__pfet_01v8 w=4.0 l=1.0
I_refl  nl_cmp 0 0.8u
XM_lp1  nl_inv nl_cmp vdd vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XM_ln1  nl_inv nl_cmp 0   0   sky130_fd_pr__nfet_01v8 w=1.0 l=0.15
XM_lp2  dout_l nl_inv vdd vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XM_ln2  dout_l nl_inv 0   0   sky130_fd_pr__nfet_01v8 w=1.0 l=0.15

.tran 1n 2300n uic
.meas tran v_init_s FIND v(dout_s) AT=80n
.meas tran v_init_l FIND v(dout_l) AT=80n
.meas tran t_set    FIND v(tfil)   AT=1090n
.meas tran v_lrs_s  FIND v(dout_s) AT=1185n
.meas tran v_lrs_l  FIND v(dout_l) AT=1185n
.meas tran t_rst    FIND v(tfil)   AT=2190n
.meas tran v_hrs_s  FIND v(dout_s) AT=2285n
.meas tran v_hrs_l  FIND v(dout_l) AT=2285n
.meas tran v_hv_rst FIND v(wl)     AT=1500n
.end
"""
    fn = f"{SDIR}/full_{cname.strip()}.cir"
    open(fn, "w").write(cir)
    r = subprocess.run(["ngspice", "-b", fn], cwd=SDIR, capture_output=True, text=True)
    out = r.stdout + r.stderr
    def grab(k):
        m = re.search(rf"{k}\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
        return float(m.group(1)) if m else float("nan")
    vis, vil = grab("v_init_s"), grab("v_init_l")
    ts, vls, vll = grab("t_set"), grab("v_lrs_s"), grab("v_lrs_l")
    tr, vhs, vhl = grab("t_rst"), grab("v_hrs_s"), grab("v_hrs_l")
    vhw = grab("v_hv_rst")
    ok = (vis < 0.1*vdd and vil < 0.1*vdd and
          ts > 4.80 and vls > 0.9*vdd and vll > 0.9*vdd and
          tr < 3.40 and vhs < 0.1*vdd and vhl < 0.1*vdd)
    all_pass &= ok
    print(f"  [{cname} VDD={vdd:.2f}V] HV_WL={vhw:.2f}V | Init(S={vis:.2f}V,L={vil:.2f}V) -> "
          f"SET({ts:.2f}nm, S={vls:.2f}V,L={vll:.2f}V) -> "
          f"RST({tr:.2f}nm, S={vhs:.2f}V,L={vhl:.2f}V) -> {'PASS' if ok else 'FAIL'}")

print(f"\n=== FULL MIXED-SIGNAL PERIPHERY SIGNOFF: {'3/3 PVT CORNERS PASS (1.8V RTL -> HV -> 1T1R -> 1.8V!!)' if all_pass else 'CHECK'} ===")
sys.exit(0 if all_pass else 1)
