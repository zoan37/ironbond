# Ironbond v2 — Roomy Zero-Calipers Carrier PCB & 3D-Printed Enclosure

A forgiving, zero-jumper hardware build (`71.2 × 135.2 × 28.2 mm` outer case, `64.0 × 128.0 × 1.6 mm` 2-layer carrier PCB) that uses the **exact spare modules** already proven on Ironbond v1 — **without snapping the TROPIC01 Click board, without `1.5 mm` fine-pitch soldering, and without caliper measurements**.

*(The earlier ultra-compact `59.2 × 121.2 × 21.2 mm` Click-Snap design is preserved in [`../v2-compact/`](../v2-compact/) and [`../../case/v2-compact/`](../../case/v2-compact/).)*

- **100% firmware-binary compatible** with Ironbond v1 (`firmware/ports/stm32u585/hw_stm32.c`): signed `v0.2.8+` images run unmodified with zero pin changes.
- **100% standard `2.54 mm` headers everywhere:** WeAct STM32U585, **full unsnapped** Mikroe Secure TROPIC Click (`MIKROE-6559`, standard `2×8` mikroBUS), Adafruit OPTIGA Trust M (`4351`), Adafruit ATECC608B (`4314`), and AITRIP 2.0" ST7789V LCD all use standard `0.1"` headers — photo-verified against [`docs/ironbond-v1-breadboard.jpg`](../../docs/ironbond-v1-breadboard.jpg).
- **Zero-calipers mechanical margins:** deep `8.6 mm` front cavity + oversized `34.0 × 45.4 mm` display window (photo-centered at `27.0 mm` above the header row, no LCD M2 holes needed), deep `12.8 mm` back cavity (clears unclipped `2.54 mm` pins), huge `16.0 × 8.6 mm` rounded-rect USB-C cutout, `3.0 mm` walls (`1.40 mm` lip & skirt), gusseted corner piers, **captive M2.5 steel hex nut pockets** (works identically in translucent 8001 SLA resin and PA12-MJF nylon — zero tapping!), and **sprue-linked support-free anti-rattle button caps**.

## Files

| Path | Purpose |
|---|---|
| [`generate_v2.py`](generate_v2.py) | Parametric PCB layout, KiCad exporter, RS-274X Gerber/Excellon generator, and strict automated DRC (`0` errors, `0.275 mm` min Cu clearance, `0.790 mm` actual Matte Black soldermask dam, `4.52 mm` corner-boss keepout, `>= 1.0 mm` silkscreen with `0` pad overlaps, Dijkstra GND return-length check). |
| [`ironbond-v2.kicad_pro`](ironbond-v2.kicad_pro), [`.kicad_sch`](ironbond-v2.kicad_sch), [`.kicad_pcb`](ironbond-v2.kicad_pcb) | KiCad 8/9/10 project & PCB (`generate_v2.py` is the netlist source of truth; `.kicad_sch` is a net/pin-list reference). |
| [`gerbers/ironbond-v2-jlcpcb.zip`](gerbers/ironbond-v2-jlcpcb.zip) | Ready-to-upload JLCPCB Gerber + Excellon drill bundle (2-layer, `64 × 128 mm`). |
| [`preview-front.png`](preview-front.png) / [`preview-back.png`](preview-back.png) | High-resolution front & back copper/silkscreen renders (print the `.svg` files at 100% scale to test-fit your boards on paper). |
| [`../../case/v2/ironbond_v2.scad`](../../case/v2/ironbond_v2.scad) | Parametric OpenSCAD enclosure model (`front_shell`, `back_shell`, sprue-linked `button_caps`). |
| [`../../case/v2/out/`](../../case/v2/out/) | Single-shell manifold STL files (`0` non-manifold edges, `0` degenerate triangles) ready for JLC3DP + isometric & exploded renders. |
| [`../../case/v2/preview.html`](../../case/v2/preview.html) | Interactive 3D browser preview (exploded view, finish switcher, live screen demo). |

## 5-Second Visual Check Before Ordering (No Calipers or Multimeter Needed!)

1. **Spare AITRIP 2.0" ST7789V LCD:** Look at the **front** with the 8-pin header at the bottom — confirm the printed silkscreen reads **`GND VCC SCL SDA RST DC CS BL`** left-to-right (same as v1).
2. **Spare WeAct STM32U585 V3.1:** Confirm it is the same board revision as v1 (optional SPI flash footprint on the back is **unpopulated**, since it would share `PA4/PA5/PA6/PA7` with the LCD).
3. **Spare Mikroe Secure TROPIC Click (`MIKROE-6559`):** Keep it **whole / unsnapped** — do not snap off the Click Snap end!

## Bill of Materials

### Already in Your Spare Parts Bin
- `1×` WeAct STM32U585CIU6 core board V3.1 (bare, headers unsoldered)
- `1×` Mikroe Secure Tropic Click (`MIKROE-6559`) — **full unsnapped board**
- `1×` Adafruit OPTIGA Trust M breakout (`4351`)
- `1×` Adafruit ATECC608B breakout (`4314`)
- `1×` AITRIP 2.0" ST7789V 240×320 IPS display (`GMT020-02-8P`)
- `4×` `6 × 6 × 5.0 mm` tactile switches (Hilitchi 200-pc kit — use the `5.0 mm` switches with the printed caps)
- `2.54 mm` straight male pin header strips (`2×` 15-pin for WeAct Pins `1..15`, `1×` 8-pin for LCD, `1×` 5-pin for OPTIGA, `1×` 4-pin for ATECC; `MIKROE-6559` already has `2×8` mikroBUS pins) + Kapton tape + small strip of `~2–3 mm` double-sided foam tape for supporting the top edge of the LCD
- *Optional (recommended for extra power-rail margin):* `1×` `10 µF` 0805 ceramic capacitor (`C1`) + `1×` `100 nF` 0805 ceramic capacitor (`C2`)

### To Order
- **PCB (JLCPCB, ~$5 for 5 pcs + shipping):**
  - Upload [`gerbers/ironbond-v2-jlcpcb.zip`](gerbers/ironbond-v2-jlcpcb.zip)
  - 2 Layers · `64 × 128 mm` · `1.6 mm` FR4 · **Matte Black** soldermask · White silkscreen · Lead-Free HASL (or ENIG)
  - *Notes:* All copper clearances are `>= 0.275 mm` and actual Matte Black soldermask dams are `>= 0.790 mm` (more than 3× JLCPCB's `0.254 mm` minimum). Wide `0.80 mm` explicit GND return backbones are included directly in the Gerber ZIP.
- **Enclosure (JLC3DP, ~$10–$18 total + shipping):**
  - `ironbond-v2-front-shell.stl` + `ironbond-v2-back-shell.stl`: **8001 Translucent Resin** (clear/frosted inspectable look) or **PA12-MJF Black** (matte everyday carry)
  - `ironbond-v2-button-caps.stl`: **Black Resin** or **PA12-MJF Black** *(all 4 caps are joined by a snip-off sprue runner so JLC3DP prints them as 1 single part, with 45° self-supporting underside bevels)*
- **Fasteners (Amazon / DigiKey, ~$8):**
  - `4×` **`M2.5 × 20 mm` pan-head** (`DIN 7985`, head `Ø5.0 mm`, height `<= 2.0 mm`) screws — sits flush inside the `Ø5.6 × 2.2 mm` back counterbore with `3.2 mm` spare tip headroom inside the front bore (avoid `DIN 912` tall `2.5 mm` socket-cap heads if you want completely flush screws).
  - `4×` standard **`M2.5` steel hex nuts** (`DIN 934`, `5.0 mm` across flats, `2.0 mm` thick) — slide directly into the 4 captive side-entry slots in the front shell!

## Assembly Order (Zero Soldering Traps!)

1. **Pre-flash WeAct first (recommended):** Before soldering WeAct onto the carrier PCB, hold a temporary 4-pin header/pogo jig on WeAct's SWD pads and flash `ironbond-boot` + signed `v0.2.9+` firmware. Do **not** solder a right-angle SWD header (it would collide with `TROPIC01`), and keep the SWD pads unpopulated for clean back-shell clearance.
2. **Front switches & LCD header first:**
   - Solder the `4×` `6 × 6 × 5.0 mm` tactile switches (`SW1..SW4`, `< > X OK`) on the **Front** (solder on Back, **clip leads completely flush**).
   - **Mandatory Kapton insulation:** Place a strip of **Kapton tape** over the clipped `SW2`/`SW3` leads on the Back *and* over WeAct's unpopulated pins `16–20` on the underside of WeAct (specifically `P2.18 5V` sits directly over `SW2.1 GND`!).
   - Solder the `1×8` straight male LCD header onto `J_LCD` on the **Front** (clip flush on Back).
3. **Back modules next (before mounting the LCD!):**
   - Solder **WeAct STM32U585** onto the **Back** using **2× 15-pin** `2.54 mm` headers (`Pins 1..15` from the USB-C end; `Pins 16..20` stay unpopulated so they never touch `SW1..SW4`). Mount **components facing OUT** toward the back shell, USB-C flush with the bottom edge, verifying **`5V` (Back-left) and `B12` (Back-right)** match the silkscreen.
   - Drop the **full unsnapped `MIKROE-6559` Secure TROPIC Click** onto the **Back** (`components facing OUT`, `SNAP` section on Back-left, `PWR` LED on Back-right, bottom row matching `CS SCK SDO SDI 3V3 GND`) and solder from the open Front side.
   - Solder **OPTIGA Trust M** (`5` pins, Back-right) and **ATECC608B** (`4` pins, Back-left) onto the **Back** (`components facing OUT`, headers along bottom edge matching `VCC GND SCL SDA`).
   - **Important:** Clip all `MIKROE-6559`, `OPTIGA`, and `ATECC` through-hole leads **completely flush on the Front side**, and lay a strip of **Kapton tape** across those clipped front solder joints where the back of the LCD PCB sits above them!
4. **Continuity & Smoke Check:** Before plugging in USB-C, beep `+3V3` to `GND` on your multimeter to confirm **no short**.
5. **Mount LCD:** Seat the AITRIP 2.0" ST7789V LCD onto the Front `1×8` male header (verifying `GND..BL` matches the PCB silkscreen!), support the top edge of the LCD PCB with a small strip of `~2.5–3 mm` double-sided foam tape onto the Kapton-taped carrier PCB, solder the 8 pins on the front of the LCD, and clip those 8 pin tips flush (`< 1.5 mm` above the LCD PCB).
6. **Verify & Lock:** Power via USB-C, confirm all 3 SEs (`TR01:ok | OPTG:ok | 608B:ok`) + LCD + all 4 buttons work on a throwaway seed, and ensure **RDP Level 1** is enabled.
7. **Final Enclosure:**
   - Snip the 4 printed button caps cleanly off their sprue runner with flush cutters and drop them into the front shell.
   - Slide the `4×` **`M2.5` steel hex nuts** sideways into the 4 captive corner slots inside the front shell.
   - Seat the assembled PCB onto the back shell's corner piers, snap the front shell over the `1.4 mm` perimeter lip, and tighten the `4×` **`M2.5 × 20 mm`** screws from the back!

## Regenerating Outputs

```sh
python3 hardware/v2/generate_v2.py   # Regenerates KiCad files, Gerbers, PNGs + runs strict DRC
tools/export_case_v2.sh              # Regenerates single-shell manifold STLs + 3D preview renders
```
