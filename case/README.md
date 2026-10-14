# Case

> **2026-10-14: not building a case for now.** Development happens on an open breadboard.
> The next real case is the compact one, once the wiring is final (see `docs/plan.md`).
> `roomy.scad` is kept as an option.

Two designs:

- **`roomy.scad`**: the real parametric model of the breadboard dev case (current pick).
  Laser-cut 3 mm clear acrylic, **88.4 × 102.9 × 36 mm**.
- **`preview.html`**: the interactive three.js mockup comparing the roomy and compact layouts
  and three finishes (published privately: https://claude.ai/artifact/Y2ChiMU45RxyZG7qLDTMAH).
  It's an illustration only; `roomy.scad` is what gets cut.

```sh
tools/export_case.sh     # case/out/: one DXF + SVG per panel, and preview PNGs
```

Open `roomy.scad` in the OpenSCAD app to rotate it, and set `explode`, `show_lid` or
`show_parts` at the top of the file.

## How it goes together

- **Panels:** floor and lid, plus four walls with tabs that drop into notches in the floor and
  lid (box joints). Four M3 × 30 mm hex standoffs in the corners clamp it all together with
  screws through the floor and lid.
- **Floor:** four ELEGOO 170-point mini breadboards (adhesive backs) in a 2 × 2 grid, pushed
  against the front wall.
  - **Blue pair:** the U585, pin 1 in the first row, so its USB-C lines up with the
    13.5 × 8 mm hole in the front wall. That hole is big enough for the cable's plastic
    overmold. The port sits about 1 mm behind the inside of the wall.
  - **Red:** TROPIC01 Click.
  - **Green:** ATECC608 and the button wires.
- **Lid underside:**
  - **Screen:** on four M2 spacers (2.5 mm), glass right under the clear lid. Its header is
    bent 90° (or a right-angle header), so the Dupont plugs lie flat toward the back wall.
  - **Button strip:** a 3 × 7 cm perfboard from the ELEGOO kit on four M3 × 8 mm standoffs,
    with four 13 mm tactile switches whose stems poke about 2 mm through the lid.
- **USB-C is off-center** (about 17 mm left), on purpose. Centering it means straddling the U585
  across two breadboards, which makes the case about 92 × 111 mm. The compact/PCB version will
  center it.
- **Wiring note:** keep tall Dupont plugs out from under the button strip (front half of the
  floor). Use flat pre-cut jumpers there.

## Cut list (SendCutSend: clear acrylic, 0.118" / 3 mm)

| File | Qty |
|---|---|
| `out/floor.dxf` | 1 |
| `out/lid.dxf` | 1 |
| `out/front.dxf` (USB-C hole) | 1 |
| `out/back.dxf` | 1 |
| `out/side.dxf` | 2 |

## Hardware

| Item | Qty | For |
|---|---|---|
| M3 × 30 mm female-female hex standoff (brass) | 4 | corner posts |
| M3 × 6 mm screw | 8 | through the floor and lid into the posts |
| M3 × 8 mm female-female standoff | 4 | button strip |
| M3 × 5–6 mm screw | 8 | button strip |
| M2 × 8 mm screw + nut | 4 | screen |
| M2 spacer, 2.5 mm (or a stack of nuts/washers) | 4 | screen |
| 6 × 6 × 13 mm tactile switch (Hilitchi kit) | 4 | buttons |
| 8-pin right-angle header (or bend the included one) | 1 | screen |

An M2/M3 brass standoff assortment covers most of this. M3 × 30 standoffs are often sold
separately.

## Measure before ordering

These values in `roomy.scad` are marked `MEASURE` and are estimates:

- [ ] Screen module outline (estimated 36.3 × 61.7 mm) and its 4 mounting holes
      (`scr_hole_from_side`, `scr_hole_from_end`).
- [ ] Button strip (3 × 7 cm perfboard) corner hole positions (`strip_hole_inset`).
- [ ] Acrylic thickness, if the service lists something other than 3.0 mm (`t`).
- [ ] Optional: print `out/lid.svg` at 100% scale and lay the screen and strip on it to check
      the holes line up.

Part dimensions and sources: `docs/parts-dimensions.md`.
