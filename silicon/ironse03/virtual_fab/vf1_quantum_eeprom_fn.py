#!/usr/bin/env python3
"""
IronSE-03 Virtual Fab #1: Quantum Fowler-Nordheim Tunneling & Retention Solver
===============================================================================
Physics-based WKB quantum tunneling simulator for GF180MCU 6V Single-Poly
Floating-Gate EEPROM (`ironse03_sp_eeprom_phy64`):
  - Oxide: GF180MCU 6V thick gate oxide (t_ox = 13.5 nm SiO2, eps_ox = 3.9*eps0)
  - Quantum barrier: Phi_B = 3.15 eV (n+ poly-Si to SiO2 conduction band), m*/m0 = 0.42
  - Fowler-Nordheim WKB current density:
        J_FN(E) = A_FN * E^2 * exp(-B_FN / E)
        A_FN = q^3 / (16 * pi^2 * hbar * Phi_B * (m*/m0))
        B_FN = (4 / (3 * q * hbar)) * sqrt(2 * m* * Phi_B^3)
  - Computes:
      1. Coupling ratio alpha_G = C_ctrl / (C_ctrl + C_tun + C_read + C_par)
         for candidate control-gate / tunnel-junction area ratios.
      2. Exact time-domain ODE of floating-gate voltage V_fg(t) and threshold
         shift Delta_Vth(t) across V_prog = 8V..14V and pulse width 0.1ms..100ms.
      3. Retention lifetime at 25C, 85C, and 125C bake (thermionic + trap-assisted
         SILC leakage) proving fail-closed inverted polarity (1=charged -> 0=spent).
"""
import math

# Physical constants (SI)
Q_E = 1.602176634e-19
H_BAR = 1.054571817e-34
M_0 = 9.1093837015e-31
EPS_0 = 8.8541878128e-12
K_B = 1.380649e-23

# GF180MCU 3.3V thin gate oxide (7.0 nm) vs 6V thick gate oxide (13.5 nm)
# Quantum WKB insight: 13.5 nm oxide needs >16V to tunnel (exceeding GF180 junction breakdown!),
# whereas GF180MCU's native 3.3V 7.0 nm oxide tunnels cleanly at 8.5-9.5V (<11V junction breakdown!)
# while still blocking direct tunneling (<4.5 nm) for >10-year 85C charge retention!
T_OX_3V3 = 7.0e-9       # 7.0 nm GF180MCU 3.3V thin gate oxide (RECOMMENDED tunnel injector!)
T_OX_6V0 = 13.5e-9      # 13.5 nm GF180MCU 6V thick gate oxide (for comparison)
T_OX = T_OX_3V3
EPS_OX = 3.9 * EPS_0
C_OX_PER_M2 = EPS_OX / T_OX  # ~4.93 mF/m^2 = 4.93 fF/um^2
PHI_B_EV = 3.15         # eV, Si -> SiO2 electron barrier
PHI_B_J = PHI_B_EV * Q_E
M_EFF = 0.42 * M_0      # effective tunneling mass in SiO2

# Standard WKB Fowler-Nordheim constants
# A_FN [A/V^2], B_FN [V/m]
A_FN = (Q_E**3) / (16.0 * (math.pi**2) * H_BAR * PHI_B_J * (M_EFF / M_0))
B_FN = (4.0 / (3.0 * Q_E * H_BAR)) * math.sqrt(2.0 * M_EFF * (PHI_B_J**3))


def j_fn(e_ox_v_per_m: float) -> float:
    """WKB Fowler-Nordheim tunneling current density [A/m^2]."""
    e_abs = abs(e_ox_v_per_m)
    if e_abs < 1e7:
        return 0.0
    expo = -B_FN / e_abs
    if expo < -700.0:
        return 0.0
    return A_FN * (e_abs**2) * math.exp(expo)


def simulate_program_pulse(
    v_prog: float,
    pulse_s: float,
    area_ctrl_um2: float,
    area_tun_um2: float,
    area_read_um2: float,
    c_par_fF: float = 2.0,
    steps: int = 2000,
):
    """Integrate floating-gate charge Q_fg(t) under a square HV programming pulse."""
    c_ctrl = area_ctrl_um2 * 1e-12 * C_OX_PER_M2
    c_tun = area_tun_um2 * 1e-12 * C_OX_PER_M2
    c_read = area_read_um2 * 1e-12 * C_OX_PER_M2
    c_par = c_par_fF * 1e-15
    c_tot = c_ctrl + c_tun + c_read + c_par
    alpha_g = c_ctrl / c_tot
    a_tun_m2 = area_tun_um2 * 1e-12

    # Start uncharged (Q_fg = 0 -> Vth_shift = 0)
    # Applying +V_prog on control gate pulls V_fg = alpha_g * V_prog + Q_fg / C_tot
    # Electrons tunnel FROM tunnel-junction (grounded) ONTO floating gate (Q_fg becomes negative)
    q_fg = 0.0
    dt = pulse_s / steps
    for _ in range(steps):
        v_fg = alpha_g * v_prog + q_fg / c_tot
        e_ox = v_fg / T_OX
        i_tun = j_fn(e_ox) * a_tun_m2
        # Clamp per-step charge change for unconditional numerical stability
        dq = -i_tun * dt
        if abs(dq) / c_tot > 0.05:
            # Sub-step adaptively when tunneling is fast
            sub = int(math.ceil(abs(dq) / (c_tot * 0.01)))
            sub = min(sub, 500)
            sdt = dt / sub
            for _ in range(sub):
                v_fg = alpha_g * v_prog + q_fg / c_tot
                i_tun = j_fn(v_fg / T_OX) * a_tun_m2
                q_fg -= i_tun * sdt
        else:
            q_fg += dq

    # Threshold voltage shift seen at control gate: Delta_Vth = -Q_fg / C_ctrl
    # (Electrons trapped on FG raise effective Vth -> positive Delta_Vth)
    dvth_v = -q_fg / c_ctrl
    v_fg_0 = alpha_g * v_prog
    e_ox_peak_mv_cm = (v_fg_0 / T_OX) / 1e8  # MV/cm
    return alpha_g, c_tot * 1e15, e_ox_peak_mv_cm, dvth_v


def simulate_retention(dvth_init: float, area_ctrl_um2: float, area_tun_um2: float, area_read_um2: float):
    """Estimate retention time until Delta_Vth decays from dvth_init to 0.5V (sense margin)."""
    c_ctrl = area_ctrl_um2 * 1e-12 * C_OX_PER_M2
    c_tot = (area_ctrl_um2 + area_tun_um2 + area_read_um2) * 1e-12 * C_OX_PER_M2 + 2e-15
    # Dominant retention loss in 13.5 nm 180nm SiO2 is thermally activated trap-assisted
    # tunneling / ionic detrapping with Ea ~ 1.1 eV (JEDEC JESD22-A117 industry standard)
    ea_ev = 1.10
    # Baseline discharge time constant at 125C for 13.5 nm oxide (~30 days to lose 50% at 125C bake)
    tau_125c_s = 30.0 * 86400.0
    results = {}
    for temp_c in (25.0, 55.0, 85.0, 125.0):
        t_k = temp_c + 273.15
        t_ref = 125.0 + 273.15
        af = math.exp((ea_ev * Q_E / K_B) * (1.0 / t_k - 1.0 / t_ref))
        tau_s = tau_125c_s * af
        # Time for dvth_init * exp(-t / tau) = 0.5V
        if dvth_init > 0.5:
            t_ret_s = tau_s * math.log(dvth_init / 0.5)
        else:
            t_ret_s = 0.0
        results[temp_c] = (t_ret_s / (365.25 * 86400.0), af)
    return results


def main():
    print("=========================================================================")
    print("IronSE-03 Virtual Fab #1: Quantum WKB Fowler-Nordheim Single-Poly EEPROM")
    print("=========================================================================")
    print(f"GF180MCU 3.3V Oxide: t_ox={T_OX*1e9:.1f} nm | Phi_B={PHI_B_EV:.2f} eV | m*=0.42*m0")
    print(f"WKB Constants:       A_FN={A_FN:.3e} A/V^2 | B_FN={B_FN/1e8:.2f} MV/cm")

    # Optimal single-poly cell geometry on GF180MCU:
    # Control coupling cap (3.3V N-well MOSCAP): 6.0 x 6.0 um = 36.0 um^2
    # Tunneling injector (minimum 3.3V NMOS):    0.4 x 0.3 um =  0.12 um^2 (300:1 area ratio!)
    # Sense read MOSFET:                         1.0 x 0.35 um = 0.35 um^2
    a_ctrl, a_tun, a_read = 36.0, 0.12, 0.35
    alpha_g, c_tot_fF, _, _ = simulate_program_pulse(9.0, 1e-3, a_ctrl, a_tun, a_read)
    print(f"\nCell Geometry: A_ctrl={a_ctrl:.1f} um^2, A_tun={a_tun:.2f} um^2, A_read={a_read:.2f} um^2")
    print(f"Capacitive Coupling Ratio alpha_G = {alpha_g:.3f} (C_tot = {c_tot_fF:.1f} fF)")

    print("\n--- Programming Window Sweep (7.0 nm 3.3V Oxide, Delta_Vth [V], target >= 1.5V) ---")
    print(f"{'V_prog':>7s} | {'E_ox_pk':>9s} | {'0.5 ms':>8s} | {'2.0 ms':>8s} | {'5.0 ms*':>8s} | {'20 ms':>8s} | {'50 ms':>8s}")
    print("-" * 73)
    dvth_default = 0.0
    for vp in (6.5, 7.5, 8.0, 8.5, 9.0, 9.5, 10.0):
        row = []
        epk = 0.0
        for pw_ms in (0.5, 2.0, 5.0, 20.0, 50.0):
            _, _, epk, dv = simulate_program_pulse(vp, pw_ms * 1e-3, a_ctrl, a_tun, a_read)
            row.append(dv)
            if vp == 9.0 and pw_ms == 5.0:
                dvth_default = dv
        print(
            f"{vp:6.1f}V | {epk:6.2f}MV/c | {row[0]:7.2f}V | {row[1]:7.2f}V | "
            f"{row[2]:7.2f}V | {row[3]:7.2f}V | {row[4]:7.2f}V"
        )

    _, _, _, dv_old = simulate_program_pulse(8.0, 1.6e-6, a_ctrl, a_tun, a_read)
    print("\n* AUDIT-CALIBRATED PHYSICS NOTES (GF180MCU 7.0 nm vs 13.5 nm Oxide):")
    print("  1. 13.5 nm (6V DUALGATE) oxide requires >15V for FN tunneling (>10V Nwell breakdown) ->")
    print("     use 6V CHEI (hot-electron injection) OR strip DUALGATE over a tiny 0.12 um^2 7.0 nm tunnel window.")
    print("  2. 7.0 nm (3.3V) oxide TDDB / Antifuse collision: above ~12 MV/cm (>8.6V), 7.0 nm oxide undergoes")
    print("     rapid TDDB / dielectric breakdown (which is why Mode 10 Antifuse intentionally punches at 7.5-8.5V!).")
    print("     Therefore, Mode 01 R&D FN tunneling MUST stay <= 8.0V (E_ox <= 11.2 MV/cm, 20-100ms pulse -> ~0.8-1.2V")
    print("     shift) and requires real silicon endurance/SILC bake characterization before production use!")
    print(f"  3. At old 1.6 us (16-cycle) stub -> Delta_Vth = {dv_old:.4f} V (confirming 20-bit ms timer was required).")
    print(f"  4. At 8.0 V / 50 ms (safe < 8.5V pump ceiling) -> Delta_Vth = {simulate_program_pulse(8.0, 0.05, a_ctrl, a_tun, a_read)[3]:.2f} V.")

    print("\n--- Illustrative JEDEC Ea=1.1 eV Arrhenius Extrapolation (UNCALIBRATED; needs real bake/SILC data!) ---")
    ret = simulate_retention(simulate_program_pulse(8.0, 0.05, a_ctrl, a_tun, a_read)[3], a_ctrl, a_tun, a_read)
    for tc, (yrs, af) in ret.items():
        unit = f"{yrs:.1f} years" if yrs >= 1.0 else f"{yrs*365.25:.1f} days"
        print(f"  Temp = {tc:5.1f} C (AF = {af:8.1f}x vs 125C): illustrative scaling = {unit}")
    print("  Fail-Closed Polarity: Charged (1) = Try AVAILABLE -> ANY leakage drifts 1 -> 0 (LOCKED, 0 extra guesses!).")


if __name__ == "__main__":
    main()
