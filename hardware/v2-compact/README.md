# Ironbond v2 — Compact Custom Carrier PCB & 3D-Printed Enclosure

A pocketable, zero-jumper hardware build (`59.2 × 121.2 × 21.2 mm` outer case, `54.0 × 116.0 × 1.6 mm` 2-layer carrier PCB) that uses the **exact spare modules** already proven on Ironbond v1.

- **100% firmware-binary compatible** with Ironbond v1 (`firmware/ports/stm32u585/hw_stm32.c`): signed `v0.2.8+` images run unmodified with zero pin changes.
- **Inspectable tamper-evident build:** translucent SLA resin enclosure (`JLC3DP 8001 Resin`) reveals the STM32U585 MCU and all 3 secure elements (TROPIC01 + OPTIGA Trust M + ATECC608B) through the back shell.
- **Keep v1 untouched:** builds on your spare WeAct STM32U585, spare Secure Tropic Click (snapped), spare OPTIGA Trust M, spare ATECC608B, and spare AITRIP 2.0" ST7789V LCD.

## Files

| Path | Purpose |
|---|---|
| [`generate_v2.py`](generate_v2.py) | Parametric PCB layout, KiCad exporter, RS-274X Gerber/Excellon generator, and automated DRC verifier (clearance, mechanical overlap, 100% net connectivity). |
| [`ironbond-v2.kicad_pro`](ironbond-v2.kicad_pro), [`.kicad_sch`](ironbond-v2.kicad_sch), [`.kicad_pcb`](ironbond-v2.kicad_pcb) | KiCad 8/9/10 project & PCB (note: `.kicad_sch` is a graphical net/pin-list reference; `generate_v2.py` is the source of truth for the PCB netlist). |
| [`gerbers/ironbond-v2-jlcpcb.zip`](gerbers/ironbond-v2-jlcpcb.zip) | Ready-to-upload JLCPCB Gerber + Excellon drill bundle (2-layer, `54 × 116 mm`). |
| [`preview-front.png`](preview-front.png) / [`preview-back.png`](preview-back.png) | High-resolution front & back copper/silkscreen renders. |
| [`../../case/v2/ironbond_v2.scad`](../../case/v2/ironbond_v2.scad) | Parametric OpenSCAD enclosure model (`front_shell`, `back_shell`, `button_caps`). |
| [`../../case/v2/out/`](../../case/v2/out/) | Manifold STL files ready for JLC3DP + isometric & exploded renders. |

## Pre-Order Verification Checklist (3 minutes with calipers + multimeter!)

Before uploading `gerbers/ironbond-v2-jlcpcb.zip` to JLCPCB and the STLs to JLC3DP, verify these **3 physical measurements** on your actual spare modules (if anything differs by > 0.2 mm, edit the constants at the top of `generate_v2.py` & `case/v2/ironbond_v2.scad` and re-run both scripts!):

1. **TROPIC01 Click Snap (`MIKROE-6559`) Pin 1 vs Pin 2 (`GND` vs `NC`) & holes:**
   - With your multimeter in continuity beep mode, touch one probe to mikroBUS `GND` and probe **Click Snap Pin 1** and **Pin 2** (along the 1.5 mm 8-pin bridge).
   - Default assumes **Pin 1 = `GND`**, **Pin 2 = `NC`** (with solder jumper `JP1` next to Pin 2 as backup). If Pin 2 beeps `GND` instead of Pin 1, set `TR01_PIN1_IS_GND = False` in `generate_v2.py` and re-run!
   - Verify Pins 3–8 beep to: `3=CS`, `4=SCK`, `5=SDO (MISO)`, `6=SDI (MOSI)`, `7=+3.3V`, `8=GPO`.
   - Measure the 4 Click Snap corner holes (`TR01_HOLE_DX ≈ 13.46 mm`, `TR01_HOLE_DY ≈ 7.11 mm`) and distance from the 8-pin row to the lower hole pair.
2. **AITRIP 2.0" ST7789V (`GMT020-02-8P VER 1.21`) LCD outline, header & active area:**
   - Measure exact outer PCB width × height (`LCD_W ≈ 36.3 mm`, `LCD_H ≈ 61.7 mm`).
   - Measure distance from bottom edge of LCD PCB to the 8-pin header center (`LCD_HDR_FROM_BOT ≈ 2.54 mm`).
   - Measure the 4 corner M2 mounting hole center-to-center spacing (`LCD_HOLE_DX ≈ 31.0 mm`, `LCD_HOLE_DY ≈ 56.4 mm`).
   - Measure from the bottom edge of the LCD PCB to the **vertical center of the visible display active area** (`lcd_aa_cy - lcd_y0 ≈ 30.5 mm` in `ironbond_v2.scad`) so the front bezel window frames the screen symmetrically!
3. **Tactile button height (Hilitchi `6×6 mm` kit):**
   - The 4-in-a-row buttons (`< > X OK` at `Y = 44 mm`, `10 mm` pitch) use your existing **Hilitchi `6×6×5.0 mm`** through-hole switches under the wide `Ø6.0 mm` 3D-printed floating button caps (`ironbond-v2-button-caps.stl`, `+0.9 mm` proud). You can swap in the `4.3 mm` or `6.0 mm` switches from the same kit to tune cap height, or drop in the **`10.0 mm`** switches directly with no printed caps (`+1.4 mm` proud).

## Bill of Materials

### Already in Your Spare Parts Bin
- `1×` WeAct STM32U585CIU6 core board V3.1 (bare, headers unsoldered)
- `1×` Mikroe Secure Tropic Click (`MIKROE-6559`) — snap off the `17.0 × 13.7 mm` Click Snap section
- `1×` Adafruit OPTIGA Trust M breakout (`4351`)
- `1×` Adafruit ATECC608B breakout (`4314`)
- `1×` AITRIP 2.0" ST7789V 240×320 IPS display (`GMT020-02-8P`)
- `4×` `6 × 6 × 5.0 mm` tactile switches (Hilitchi 200-pc kit)
- `2.54 mm` straight male pin header strips (snap **2× 15-pin** strips for WeAct Pins 1–15, plus 5-pin OPTIGA & 4-pin ATECC) + Kapton tape + 8 short solid-core wire stubs for TROPIC01 Click Snap

### To Order
- **PCB (JLCPCB, ~$5 for 5 pcs + shipping):**
  - Upload `hardware/v2/gerbers/ironbond-v2-jlcpcb.zip` *(optional: if you want solid copper GND pours in addition to the `0.50 mm` GND backbone traces, open `ironbond-v2.kicad_pcb` in KiCad, press `B` to fill zones, and plot Gerbers from KiCad)*
  - 2 Layers · `54 × 116 mm` · `1.6 mm` FR4 · **Matte Black** soldermask · White silkscreen · Lead-Free HASL (or ENIG)
  - *Tip:* Print `preview-front.svg` and `preview-back.svg` at 1:1 scale on paper and lay your physical WeAct, LCD, TROPIC01, OPTIGA, and ATECC boards directly on top before clicking Order!
- **Enclosure (JLC3DP, ~$8–$15 total + shipping):**
  - `ironbond-v2-front-shell.stl` + `ironbond-v2-back-shell.stl`: **8001 Translucent Resin** (clear/frosted inspectable look) or **PA12-MJF Black** (matte everyday carry)
  - `ironbond-v2-button-caps.stl`: **Black Resin** or **PA12-MJF Black** (for sleek dark contrast buttons against the clear shell!)
- **Fasteners (Amazon / DigiKey, ~$10):**
  - `4×` `M2.5 × 14 mm` **pan-head** (DIN 7985, head Ø`5.0 mm`, height `<= 2.0 mm`) screws (case assembly — sits flush inside the `Ø5.5 × 2.2 mm` counterbore, tip lands at `Z = 16.2 mm` inside the `18.1 mm` front-boss pilot hole)
  - `4×` `M2 × 8 mm` screws + nuts + `2.5 mm` nylon spacers (LCD mounting; solder the LCD directly onto a standard `1×8` straight male header — do **not** use a tall `8.5 mm` female socket, as the front cavity leaves `2.5 mm` beneath the LCD PCB)

## Assembly Order (Zero Soldering Traps!)

1. **Front first:** Solder the `4×` tactile switches (`SW1..SW4`, `< > X OK` in a row) on the **Front** (solder on Back, clip leads completely flush, and place a small strip of Kapton tape over the clipped leads on the Back where the top end of the WeAct board overhangs `2.54 mm` above). Solder the `1×8` straight male LCD header on the **Front** (clip flush on Back).
2. **Back modules next (before mounting the LCD!):**
   - Solder the **WeAct STM32U585** onto the **Back** using **2× 15-pin** `2.54 mm` male headers (Pins `1..15` from the USB-C end; Pins `16..20` are unused and left unpopulated so they never touch the 4-in-a-row switches!). Mount **components facing OUT** toward the back shell, USB-C flush with the bottom edge, verifying **`5V` (left) and `B12` (right)** match the back silkscreen, and solder cleanly from the open Front side!
   - Snap off the **TROPIC01 Click Snap** and mount on the **Back** (`components facing OUT`, 8-pin `1.5 mm` row toward bottom, Pin 1 on left looking at the back / matching silkscreen `1..8`; solder jumper `JP1` sits outside the module outline if Pin 2 ever needs grounding). Drop short clipped component leads (or `24 AWG` solid wire) through the aligned holes and solder both sides.
   - Solder **OPTIGA Trust M** (`5` pins, right half looking at the back) and **ATECC608B** (`4` pins, left half looking at the back) onto the **Back** (`components facing OUT`, headers along bottom edge matching `VCC GND SCL SDA`).
3. **Continuity & Smoke Check:** Before plugging in USB-C, beep `+3V3` to `GND` on your multimeter to confirm **no short**.
4. **Mount LCD:** Seat the AITRIP 2.0" ST7789V display onto the Front `1×8` male header with `2.5 mm` nylon spacers underneath (verifying `GND..BL` matches the PCB silkscreen!), secure with `4×` `M2 × 8 mm` screws + nuts, and solder the 8 pins on the front of the LCD PCB.
5. **Bring-up & Provision:** Attach DAPLink to the WeAct's exposed back SWD header, flash `ironbond-boot` + signed `v0.2.9+` app, verify all 3 SEs + LCD + 4 buttons on a throwaway seed, enable **RDP Level 1**, unplug DAPLink forever.
6. **Final Enclosure:** Drop the `4×` printed button caps into the front shell, seat the assembled PCB onto the back shell's corner bosses, snap the front shell over the alignment lip, and drive the `4×` `M2.5 × 14 mm` screws through the back!

## Regenerating Outputs

```sh
python3 hardware/v2/generate_v2.py   # Regenerates KiCad files, Gerbers, PNGs + runs full DRC
tools/export_case_v2.sh              # Regenerates STLs + 3D preview renders
```
