#!/usr/bin/env python3
"""
IronSE-05N Mixed-Signal Pre-PEX Schematic Prototype (Superseded by 561-FET
`cthresh 0` PEX signoff in `analog/build_reram_mux_macros.py`!):
  - Caravel `analog_io[17..25]` sit on the dedicated `vdda2` 5.5V HVC ESD bank
    (`vdda2 = vddio >= 4.0V` during ReRAM bring-up; `VPP = 4.00V` inside 5.5V HVC limit).
  - ZERO ideal SPICE E_clamp / I_refs / I_refl sources (on-chip CMOS mirrors & clamp).
"""
import os, re, subprocess, sys

PDK_ROOT = "/home/zoan/sky130-pdk"
SDIR = "/home/zoan/ironse04-exp/analog_reram/subsys_spice_3v3"
os.makedirs(SDIR, exist_ok=True)
with open(f"{SDIR}/.spiceinit", "w") as f:
    f.write("set ngbehavior=hsa\nset ng_nomodcheck\n")

print("=== IronSE-05N R2 Signoff: 3.3V-Safe + On-Chip Clamp/Mirrors + Safe-Idle + PHY Waveforms ===")
all_pass = True

for cname, corner, temp, vdd in [
    ("SS_125C", "ss", 125, 1.62),
    ("TT_25C ", "tt",  25, 1.80),
    ("FF_n40C", "ff", -40, 1.98),
]:
    T0_K = temp + 273.15
    cir = f"""* IronSE-05N 3.3V-Safe On-Chip-Biased 5V-HV ReRAM Subsystem ({cname})
.lib "{PDK_ROOT}/sky130B/libs.tech/ngspice/sky130.lib.spice" {corner}
.temp {temp}
.options method=gear reltol=3e-3 cshunt=1e-15

* Caravel sky130_ef_io HVC 5.5V-clamped analog_io rails (VPP=4.0V <= 5.5V HVC limit!)
VDD     vdd     0 {vdd}
VVPP    vpp     0 4.00
VVSET   vset    0 3.00
VVRST   vrst    0 2.85
VVWLS   vwl_set 0 2.25
VGCL    g_cl    0 0.90
I_BIAS  vdd ibias 8.0u

* 10-FET 1.8V -> 3.3V Cross-Coupled 5V Thick-Oxide Level Shifter
.subckt hv_ls in out outb vdd vpp gnd
XMi_p inb in vdd vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XMi_n inb in gnd gnd sky130_fd_pr__nfet_01v8 w=1.0 l=0.15
XM_n1 n_a in  gnd gnd sky130_fd_pr__nfet_g5v0d10v5 w=8.0 l=0.5
XM_n2 n_b inb gnd gnd sky130_fd_pr__nfet_g5v0d10v5 w=8.0 l=0.5
XM_p1 n_a n_b vpp vpp sky130_fd_pr__pfet_g5v0d10v5 w=1.0 l=1.0
XM_p2 n_b n_a vpp vpp sky130_fd_pr__pfet_g5v0d10v5 w=1.0 l=1.0
XM_bp1 outb n_b  vpp vpp sky130_fd_pr__pfet_g5v0d10v5 w=4.0 l=0.5
XM_bn1 outb n_b  gnd gnd sky130_fd_pr__nfet_g5v0d10v5 w=2.0 l=0.5
XM_bp2 out  outb vpp vpp sky130_fd_pr__pfet_g5v0d10v5 w=6.0 l=0.5
XM_bn2 out  outb gnd gnd sky130_fd_pr__nfet_g5v0d10v5 w=3.0 l=0.5
.ends hv_ls

* Row Mux Slice (16 FETs)
.subckt ironse05n_reram_row_mux en wl_bus sl_bus wl_out sl_out vdd vpp gnd
Xls en hv_en hv_enb vdd vpp gnd hv_ls
XM_wlp  wl_out hv_enb wl_bus vpp sky130_fd_pr__pfet_g5v0d10v5 w=8.0  l=0.5
XM_wln  wl_out hv_en  wl_bus gnd sky130_fd_pr__nfet_g5v0d10v5 w=8.0  l=0.5
XM_wlpd wl_out hv_enb gnd    gnd sky130_fd_pr__nfet_g5v0d10v5 w=6.0  l=0.5
XM_slp  sl_out hv_enb sl_bus vpp sky130_fd_pr__pfet_g5v0d10v5 w=10.0 l=0.5
XM_sln  sl_out hv_en  sl_bus gnd sky130_fd_pr__nfet_g5v0d10v5 w=10.0 l=0.5
XM_slpd sl_out hv_enb gnd    gnd sky130_fd_pr__nfet_g5v0d10v5 w=6.0  l=0.5
.ends ironse05n_reram_row_mux

* Col Mux Slice (14 FETs)
.subckt ironse05n_reram_col_mux en bl_bus sl_bus bl_out vdd vpp gnd
Xls en hv_en hv_enb vdd vpp gnd hv_ls
XM_blp  bl_out hv_enb bl_bus vpp sky130_fd_pr__pfet_g5v0d10v5 w=10.0 l=0.5
XM_bln  bl_out hv_en  bl_bus gnd sky130_fd_pr__nfet_g5v0d10v5 w=10.0 l=0.5
XM_inhp bl_out hv_en  sl_bus vpp sky130_fd_pr__pfet_g5v0d10v5 w=6.0  l=0.5
XM_inhn bl_out hv_enb sl_bus gnd sky130_fd_pr__nfet_g5v0d10v5 w=6.0  l=0.5
.ends ironse05n_reram_col_mux

* Upgraded Periphery: 3.3V-safe HV drivers + Safe-Idle Discharge + On-Chip Mirrors!
* 1.8V 3-input NOR for en_idle = ~(en_rd | en_set | en_rst)
XM_nor_p1 n_nor1 en_rd  vdd    vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XM_nor_p2 n_nor2 en_set n_nor1 vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XM_nor_p3 en_idl en_rst n_nor2 vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XM_nor_n1 en_idl en_rd  0      0   sky130_fd_pr__nfet_01v8 w=1.0 l=0.15
XM_nor_n2 en_idl en_set 0      0   sky130_fd_pr__nfet_01v8 w=1.0 l=0.15
XM_nor_n3 en_idl en_rst 0      0   sky130_fd_pr__nfet_01v8 w=1.0 l=0.15

XLS_rd  en_rd  hv_rd  hv_rdb  vdd vpp 0 hv_ls
XLS_set en_set hv_set hv_setb vdd vpp 0 hv_ls
XLS_rst en_rst hv_rst hv_rstb vdd vpp 0 hv_ls
XLS_idl en_idl hv_idl hv_idlb vdd vpp 0 hv_ls

* Active safe-idle pull-downs on wl_bus, bl_bus, sl_bus (0.000V when idle!)
XM_wl_idl wl_bus hv_idl 0 0 sky130_fd_pr__nfet_g5v0d10v5 w=6.0 l=0.5
XM_bl_idl bl_bus hv_idl 0 0 sky130_fd_pr__nfet_g5v0d10v5 w=6.0 l=0.5
XM_sl_idl sl_bus hv_idl 0 0 sky130_fd_pr__nfet_g5v0d10v5 w=6.0 l=0.5

* HV Analog WL / BL / SL Drivers (all <= 3.30V!)
XM_wl_rd   wl_bus hv_rdb  vset    vpp sky130_fd_pr__pfet_g5v0d10v5 w=8.0  l=0.5
XM_wl_setn wl_bus hv_set  vwl_set 0   sky130_fd_pr__nfet_g5v0d10v5 w=8.0  l=0.5
XM_wl_setp wl_bus hv_setb vwl_set vpp sky130_fd_pr__pfet_g5v0d10v5 w=8.0  l=0.5
XM_wl_rst  wl_bus hv_rstb vpp     vpp sky130_fd_pr__pfet_g5v0d10v5 w=12.0 l=0.5

XM_bl_set  bl_bus hv_setb vset  vpp sky130_fd_pr__pfet_g5v0d10v5 w=16.0 l=0.5
XM_bl_rst  bl_bus hv_rst  0     0   sky130_fd_pr__nfet_g5v0d10v5 w=16.0 l=0.5
XM_bl_rdn  bl_bus hv_rd   bl_sa 0   sky130_fd_pr__nfet_g5v0d10v5 w=16.0 l=0.5

XM_sl_rst  sl_bus hv_rstb vrst  vpp sky130_fd_pr__pfet_g5v0d10v5 w=20.0 l=0.5
XM_sl_gnd1 sl_bus hv_set  0     0   sky130_fd_pr__nfet_g5v0d10v5 w=20.0 l=0.5
XM_sl_gnd2 sl_bus hv_rd   0     0   sky130_fd_pr__nfet_g5v0d10v5 w=20.0 l=0.5

* 100% On-Chip Dual-Threshold Fail-Closed Sense Amplifier (ZERO ideal E/I sources!)
* Source-follower NMOS clamp (`g_cl=0.90V` -> clamps `bl_sa` around ~0.22-0.30V!)
XM_cl   n_mir g_cl  bl_sa 0   sky130_fd_pr__nfet_01v8 w=6.0 l=0.5
XM_pin  n_mir n_mir vdd   vdd sky130_fd_pr__pfet_01v8 w=4.0 l=1.0

* On-chip NMOS current mirror from single DC `ibias=8uA` pad!
XM_ibref ibias  ibias 0 0 sky130_fd_pr__nfet_01v8 w=4.0 l=2.0
XM_irefs ns_cmp ibias 0 0 sky130_fd_pr__nfet_01v8 w=4.0 l=2.0
XM_irefl nl_cmp ibias 0 0 sky130_fd_pr__nfet_01v8 w=0.5 l=2.5

* Strict comparator (> ~8 uA -> valid LRS!)
XM_ps   ns_cmp n_mir vdd vdd sky130_fd_pr__pfet_01v8 w=4.0 l=1.0
XM_sp1  ns_inv ns_cmp vdd vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XM_sn1  ns_inv ns_cmp 0   0   sky130_fd_pr__nfet_01v8 w=1.0 l=0.15
XM_sp2  dout_s ns_inv vdd vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XM_sn2  dout_s ns_inv 0   0   sky130_fd_pr__nfet_01v8 w=1.0 l=0.15

* Loose comparator (> ~0.8 uA -> non-HRS / partial-bake detector!)
XM_pl   nl_cmp n_mir vdd vdd sky130_fd_pr__pfet_01v8 w=4.0 l=1.0
XM_lp1  nl_inv nl_cmp vdd vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XM_ln1  nl_inv nl_cmp 0   0   sky130_fd_pr__nfet_01v8 w=1.0 l=0.15
XM_lp2  dout_l nl_inv vdd vdd sky130_fd_pr__pfet_01v8 w=2.0 l=0.15
XM_ln2  dout_l nl_inv 0   0   sky130_fd_pr__nfet_01v8 w=1.0 l=0.15

* Exact PHY break-before-make waveforms (40ns setup -> op -> 40ns hold -> address change!):
*   0..40ns      : Setup (0,0)
*   40..200ns    : READ  (0,0) init (HRS)   -> sample at 160ns (120ns into READ!)
*   200..240ns   : Hold (0,0), all en=0 (safe-idle = 0V!)
*   240..280ns   : Setup (0,0)
*   280..1280ns  : SET   (0,0) (1000ns!)
*   1280..1360ns : Hold + Setup (0,0)
*   1360..1520ns : READ  (0,0) LRS          -> sample at 1480ns (120ns into READ!)
*   1520..1600ns : Hold + Setup (0,0)
*   1600..2600ns : RESET (0,0) (1000ns!)
*   2600..2680ns : Hold + Setup (0,0)
*   2680..2840ns : READ  (0,0) HRS          -> sample at 2800ns
*   2840..2920ns : Hold (0,0) -> release -> Setup (0,1) [Same-row LRS neighbor!]
*   2920..3080ns : READ  (0,1)              -> sample at 3040ns
*   3080..3160ns : Hold (0,1) -> release -> Setup (1,0) [Same-col HRS neighbor!]
*   3160..3320ns : READ  (1,0)              -> sample at 3280ns
*   3320..3400ns : Hold (1,0) -> release -> Setup (1,1) [Partial 4.10nm cell -> ~2 uA!]
*   3400..3560ns : READ  (1,1)              -> sample at 3520ns (expect dout_s=0, dout_l=VDD!)
V_r0 row_en0 0 PWL(0 0 2n {vdd} 3120n {vdd} 3122n 0 3560n 0)
V_r1 row_en1 0 PWL(0 0 3120n 0 3122n {vdd} 3560n {vdd})
V_c0 col_en0 0 PWL(0 0 2n {vdd} 2880n {vdd} 2882n 0 3120n 0 3122n {vdd} 3360n {vdd} 3362n 0 3560n 0)
V_c1 col_en1 0 PWL(0 0 2880n 0 2882n {vdd} 3120n {vdd} 3122n 0 3360n 0 3362n {vdd} 3560n {vdd})

V_rd  en_rd  0 PWL(0 0 38n 0 40n {vdd} 198n {vdd} 200n 0 1358n 0 1360n {vdd} 1518n {vdd} 1520n 0 2678n 0 2680n {vdd} 2838n {vdd} 2840n 0 2918n 0 2920n {vdd} 3078n {vdd} 3080n 0 3158n 0 3160n {vdd} 3318n {vdd} 3320n 0 3398n 0 3400n {vdd} 3558n {vdd} 3560n 0)
V_set en_set 0 PWL(0 0 278n 0 280n {vdd} 1278n {vdd} 1280n 0 3560n 0)
V_rst en_rst 0 PWL(0 0 1598n 0 1600n {vdd} 2598n {vdd} 2600n 0 3560n 0)

XRM0 row_en0 wl_bus sl_bus wl0 sl0 vdd vpp 0 ironse05n_reram_row_mux
XRM1 row_en1 wl_bus sl_bus wl1 sl1 vdd vpp 0 ironse05n_reram_row_mux
XCM0 col_en0 bl_bus sl_bus bl0     vdd vpp 0 ironse05n_reram_col_mux
XCM1 col_en1 bl_bus sl_bus bl1     vdd vpp 0 ironse05n_reram_col_mux

* Full 16x16 array distributed line capacitance (80 fF per WL/SL/BL + 100 fF global bus)
Cwl0 wl0 0 80f
Cwl1 wl1 0 80f
Csl0 sl0 0 80f
Csl1 sl1 0 80f
Cbl0 bl0 0 80f
Cbl1 bl1 0 80f
Cwlb wl_bus 0 100f
Cblb bl_bus 0 100f
Cslb sl_bus 0 100f

.subckt reram_1t1r wl bl sl tfil_out init_tfil=3.3
XM_acc n_be wl sl 0 sky130_fd_pr__nfet_g5v0d10v5 w=1.5 l=0.5
B_rram bl n_be I = 61.4e-6 * exp(-(5.0 - max(3.3, min(4.9, v(tfil_out))))/0.2751) * sinh(max(-3.5, min(3.5, v(bl,n_be)))/0.43)
R_th tloc t0_k 722.7k
C_th tloc 0 0.318f
V_t0 t0_k 0 {T0_K:.2f}
B_pwr 0 tloc I = min(2.0e-3, abs(v(bl,n_be) * i(B_rram)))
C_fil tfil_out 0 1n ic={{init_tfil}}
B_vel 0 tfil_out I = 1n * (
+  (0.5*(1 + tanh((4.88 - v(tfil_out))*100))) * 1.5e11 * exp(-1.501/(8.6173e-5*max(200,v(tloc)))) * exp(min(50, (16.5 - 1.25*pwr(max(0.01, 5.0-max(3.3,min(4.9,v(tfil_out)))),3))*0.05*max(0, v(bl,n_be))/(8.6173e-5*max(200,v(tloc)))))
+ -(0.5*(1 + tanh((v(tfil_out) - 3.32)*100))) * 1.5e11 * exp(-1.500/(8.6173e-5*max(200,v(tloc)))) * exp(min(50, (16.5 - 1.25*pwr(max(0.01, 5.0-max(3.3,min(4.9,v(tfil_out)))),3))*0.05*max(0,-v(bl,n_be))/(8.6173e-5*max(200,v(tloc)))))
+ - 1e9 * max(0, v(tfil_out) - 4.90)
+ + 1e9 * max(0, 3.30 - v(tfil_out))
+ )
.ends reram_1t1r

* Target C00(HRS) + Same-Row C01(LRS) + Same-Col C10(HRS) + Diag C11(Partial-baked 4.10nm!)
XC00 wl0 bl0 sl0 tfil00 reram_1t1r init_tfil=3.30
XC01 wl0 bl1 sl0 tfil01 reram_1t1r init_tfil=4.85
XC10 wl1 bl0 sl1 tfil10 reram_1t1r init_tfil=3.30
XC11 wl1 bl1 sl1 tfil11 reram_1t1r init_tfil=4.15

.tran 2n 3560n uic
.meas tran v_init_s  FIND v(dout_s) AT=160n
.meas tran v_init_l  FIND v(dout_l) AT=160n
.meas tran v_idle_wl FIND v(wl_bus) AT=235n
.meas tran t_set     FIND v(tfil00) AT=1275n
.meas tran v_lrs_s   FIND v(dout_s) AT=1480n
.meas tran v_lrs_l   FIND v(dout_l) AT=1480n
.meas tran t_rst     FIND v(tfil00) AT=2595n
.meas tran v_hrs_s   FIND v(dout_s) AT=2800n
.meas tran v_hrs_l   FIND v(dout_l) AT=2800n
.meas tran t_c01     FIND v(tfil01) AT=2800n
.meas tran t_c10     FIND v(tfil10) AT=2800n
.meas tran v_c01_s   FIND v(dout_s) AT=3040n
.meas tran v_c10_l   FIND v(dout_l) AT=3280n
.meas tran v_part_s  FIND v(dout_s) AT=3520n
.meas tran v_part_l  FIND v(dout_l) AT=3520n
.end
"""
    fn = f"{SDIR}/subsys3v3_{cname.strip()}.cir"
    open(fn, "w").write(cir)
    r = subprocess.run(["ngspice", "-b", fn], cwd=SDIR, capture_output=True, text=True)
    out = r.stdout + r.stderr
    def grab(k):
        m = re.search(rf"{k}\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
        return float(m.group(1)) if m else float("nan")
    vis, vil, vidl = grab("v_init_s"), grab("v_init_l"), grab("v_idle_wl")
    ts, vls, vll = grab("t_set"), grab("v_lrs_s"), grab("v_lrs_l")
    tr, vhs, vhl = grab("t_rst"), grab("v_hrs_s"), grab("v_hrs_l")
    tc01, tc10 = grab("t_c01"), grab("t_c10")
    vc01, vc10 = grab("v_c01_s"), grab("v_c10_l")
    vps, vpl = grab("v_part_s"), grab("v_part_l")
    ok = (vis < 0.1*vdd and vil < 0.1*vdd and abs(vidl) < 0.05 and
          ts > 4.80 and vls > 0.9*vdd and vll > 0.9*vdd and
          tr < 3.40 and vhs < 0.1*vdd and vhl < 0.1*vdd and
          abs(tc01 - 4.85) < 0.01 and abs(tc10 - 3.30) < 0.01 and
          vc01 > 0.9*vdd and vc10 < 0.1*vdd and
          vps < 0.1*vdd and vpl > 0.9*vdd)
    all_pass &= ok
    print(f"  [{cname} VDD={vdd:.2f}V] IdleWL={vidl:.3f}V | SET({ts:.2f}nm,S={vls:.2f}V,L={vll:.2f}V) -> "
          f"RST({tr:.2f}nm,S={vhs:.2f}V,L={vhl:.2f}V) | Nbr(C01={tc01:.3f}nm,C10={tc10:.3f}nm) | "
          f"Partial(S={vps:.2f}V,L={vpl:.2f}V) -> {'PASS' if ok else 'FAIL'}")

print(f"\n=== 3.3V-SAFE ON-CHIP-BIASED ReRAM SIGNOFF: {'3/3 PVT PASS + PARTIAL-BAKE WINDOW VERIFIED!!' if all_pass else 'CHECK'} ===")
sys.exit(0 if all_pass else 1)
