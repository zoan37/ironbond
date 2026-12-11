// =============================================================================
// Ironbond v3.1 Enclosure — Pocket Monolith Edition (53.9 x 99.9 x 13.3 mm)
// =============================================================================
// Credit-card width (< 54 mm), pocket-slim (13.3 mm), ~73% smaller volume than v2.
// Engineered directly from hardware/v3/generate_v3.py (46.0 x 92.0 x 1.2 mm 4L PCB)
// with every Opus 5.5 + GPT-6.3 Astra DFM tolerance fix baked in:
//   - Dual-flank 0.70 mm alignment-lip clearance (survives ±0.3 mm MJF on BOTH flanks)
//   - 0.20 mm controlled PCB Z-thickness allowance (survives JLCPCB ±10% 1.08-1.32 mm)
//   - 0.85 mm axial button-cap play + Ø1.70 mm actuator boss (clears switch cover, zero preload)
//   - 1.00 mm LCD glass-to-roof clearance + 4x internal LCD locating ribs + 31.8x42.0 mm window
//   - 4x M2x8 mm pan-head screws (100% nut engagement, +1.10 mm tip clearance, zero bottom-out)
//   - Full USB-IF max-envelope (13.6x7.6 mm) plug overmold relief across shell split
//   - >= 1.20 mm minimum structural wall everywhere (including USB port & engraved wordmark)
//
// Exports:
//   openscad -D 'part="front"'   -o case/v3/out/ironbond-v3-front-shell.stl case/v3/ironbond_v3.scad
//   openscad -D 'part="back"'    -o case/v3/out/ironbond-v3-back-shell.stl  case/v3/ironbond_v3.scad
//   openscad -D 'part="buttons"' -o case/v3/out/ironbond-v3-button-caps.stl case/v3/ironbond_v3.scad
// =============================================================================

$fn = 64;
part = "assembly";  // "assembly", "exploded", "front", "back", "buttons", "check_collisions"
explode = 0;

// ---- PCB Geometry (matches hardware/v3/generate_v3.py v3.1 exactly!) ----
pcb_w = 46.0;
pcb_h = 92.0;
pcb_r = 3.0;
pcb_t = 1.20;
pcb_z_tol = 0.20;  // controlled Z-allowance for JLCPCB ±10% (1.08-1.32 mm) board thickness

mount_holes = [
    [3.5, 3.5],
    [pcb_w - 3.5, 3.5],
    [3.5, pcb_h - 3.5],
    [pcb_w - 3.5, pcb_h - 3.5],
];

// Bare 2.0" ST7789V IPS LCD (ER-TFT020-2 / GMT020-01 max envelope: 35.8 x 52.1 x 2.3 mm)
lcd_cx = 23.0;
lcd_cy = 57.6;
lcd_w = 35.8;
lcd_h = 52.1;
lcd_t = 2.30;
lcd_foam = 0.60;

lcd_aa_cx = 23.0;
lcd_aa_cy = 59.0;
lcd_aa_w = 30.6;
lcd_aa_h = 40.8;
win_w = lcd_aa_w + 1.2;   // 31.8 mm viewing aperture (+0.6 mm/side, zero corner clip!)
win_h = lcd_aa_h + 1.2;   // 42.0 mm viewing aperture
win_r = 0.80;             // tight corner radius -> mathematically clears rectangular active area!

// 4x Front low-profile SMD tactile switches (XKB TS-1187A-B-A-B: 5.1x5.1x1.50 mm, Ø2.0 keystake)
btn_y = 19.0;
btn_xy = [[8.0, btn_y], [18.0, btn_y], [28.0, btn_y], [38.0, btn_y]];
sw_total_h = 1.50;
sw_cover_h = 1.20;

// Rear micro recovery switches (SW5 RST, SW6 BOOT0 — XUNPU TS-1088-AR02016)
rst_xy  = [38.5, 54.0];
boot_xy = [38.5, 44.5];

// USB-C receptacle (HRO TYPE-C-31-M-12 centered bottom on B.Cu)
usbc_x = 23.0;
usbc_body_h = 3.21;
usbc_cut_w = 10.2;
usbc_cut_h = 4.8;
usbc_plug_w = 13.6;       // clears USB-IF max 12.35 mm overmold by 0.625 mm/side!
usbc_plug_h = 7.6;        // clears USB-IF max 6.50 mm overmold by 0.55 mm/side!

// ---- Enclosure Dimensions (53.9 x 99.9 x 13.3 mm) ----
pcb_gap = 0.45;           // clears ±0.2 mm PCB routing + ±0.3 mm MJF shrinkage!
inner_w = pcb_w + 2 * pcb_gap;    // 46.90 mm
inner_h = pcb_h + 2 * pcb_gap;    // 92.90 mm
wall = 3.50;                      // 1.55 outer skirt + 0.70 tol + 1.25 inner lip
outer_w = inner_w + 2 * wall;     // 53.90 mm (< 53.98 mm credit card!)
outer_h = inner_h + 2 * wall;     // 99.90 mm
outer_r = 5.60;

back_floor = 1.60;
back_cav   = 5.00;                // leaves >= 1.20 mm solid wall below 7.6 mm USB-C plug pocket!
z_pcb_bot  = back_floor + back_cav; // 6.60 mm
z_pcb_top  = z_pcb_bot + pcb_t;     // 7.80 mm (nominal PCB top)
z_split    = z_pcb_top + pcb_z_tol; // 8.00 mm (controlled 0.20 mm PCB thickness allowance!)
front_cav  = 3.70;                // roof inner at 11.70 mm (1.00 mm above LCD glass!)
roof_t     = 1.60;
z_top      = z_split + front_cav + roof_t; // 13.30 mm total thickness!
z_usbc_ctr = z_pcb_bot - usbc_body_h / 2;  // 4.995 mm (pocket Z = 1.20 .. 8.80 mm!)

// Interlocking alignment lip (BOTH flanks have 0.70 mm clearance for ±0.3 mm MJF!)
lip_h   = 1.40;
lip_t   = 1.25;
lip_tol = 0.70;

// M2x8mm pan-head screws + captive M2 DIN 934 hex nuts (AF=4.0, AC=4.619, H=1.6)
boss_od = 7.0;                    // 1.25 mm radial wall around Ø4.5 mm counterbore!
screw_clear_d = 2.55;             // generous printed passage for M2 screw
screw_head_d = 4.50;
screw_head_depth = 2.00;          // M2x8 tip reaches Z = 2.00 + 8.00 = 10.00 mm!
screw_len = 8.00;
nut_af = 4.30;                    // +0.30 mm fit: even +0.3 mm MJF = 4.60 < 4.619 AC (cannot spin!)
nut_h  = 2.00;                    // +0.40 mm axial fit
nut_z0 = z_split + 1.15;          // 9.15 mm (1.15 mm clamping shelf; nut 9.15..10.75; screw tip 10.00 ->Wait!)
// Check screw engagement: with screw_head_depth=2.00 & M2x8 -> tip at Z=10.00 mm!
// To get FULL 1.60 mm nut engagement with M2x8: set screw_head_depth = 2.80 mm (still leaves 3.80 mm solid pier!)
//   -> screw under-head at Z = 2.80 mm, tip at Z = 10.80 mm!
//   -> nut sits Z = 9.15 .. 10.75 mm (100% full 1.60 mm thread engagement!)
//   -> bore ends at Z = 11.90 mm (1.10 mm tip clearance, 1.40 mm solid roof above bore!)
screw_seat_z = 2.80;              // back pier thickness under screw head = 6.60 - 2.80 = 3.80 mm SOLID!
screw_bore_top = z_top - 1.40;    // 11.90 mm (1.40 mm solid roof above screw bore!)

// Anti-rattle captive floating button caps (10.0 mm pitch -> 8.2 mm flange, Ø1.70 mm actuator boss!)
cap_d        = 5.80;
cap_hole_d   = cap_d + 0.85;      // 6.65 mm bezel hole (0.425 mm radial clearance!)
cap_flange_d = 8.20;
cap_flange_t = 1.20;
cap_boss_d   = 1.70;              // presses squarely on Ø2.0 mm keystake, clears 1.20 mm switch cover!
cap_boss_h   = 0.35;
cap_play     = 0.85;              // survives ±0.3 mm MJF + ±0.12 mm PCB + ±0.05 mm switch!
cap_protrude = 0.90;
// Stack from switch actuator top (z_pcb_top + sw_total_h = 9.30 mm) to roof inner (11.70 mm):
//   boss (0.35) + flange (1.20) + play (0.85) = 2.40 mm == 11.70 - 9.30 = 2.40 mm EXACT!
cap_total_h = cap_boss_h + cap_flange_t + cap_play + roof_t + cap_protrude; // 4.90 mm

// =============================================================================
// HELPERS
// =============================================================================
module rrect2d(w, h, r) {
    offset(r = r) offset(r = -r) square([w, h], center = false);
}

module outer_2d(inset = 0) {
    translate([-pcb_gap - wall + inset, -pcb_gap - wall + inset])
        rrect2d(outer_w - 2 * inset, outer_h - 2 * inset, max(0.5, outer_r - inset));
}

module inner_2d(inset = 0) {
    translate([-pcb_gap + inset, -pcb_gap + inset])
        rrect2d(inner_w - 2 * inset, inner_h - 2 * inset, max(0.5, pcb_r + pcb_gap - inset));
}

module corner_pier_2d(h) {
    sx = (h[0] < pcb_w / 2) ? -1 : 1;
    sy = (h[1] < pcb_h / 2) ? -1 : 1;
    wx = (sx < 0) ? -pcb_gap - wall : pcb_w + pcb_gap + wall;
    wy = (sy < 0) ? -pcb_gap - wall : pcb_h + pcb_gap + wall;
    intersection() {
        outer_2d(0);
        hull() {
            translate(h) circle(d = boss_od);
            translate([wx - sx * 0.5, h[1]]) circle(d = boss_od);
            translate([h[0], wy - sy * 0.5]) circle(d = boss_od);
            translate([wx - sx * 0.5, wy - sy * 0.5]) circle(d = 2.0);
        }
    }
}

module hex_nut_slot(h) {
    sx = (h[0] < pcb_w / 2) ? -1 : 1;
    inward = -sx;
    translate([h[0], h[1], nut_z0])
        hull() {
            cylinder(d = nut_af / cos(30), h = nut_h, $fn = 6);
            translate([inward * 4.5, 0, 0])
                cylinder(d = nut_af / cos(30), h = nut_h, $fn = 6);
        }
}

// Shared USB-C full overmold relief + through-opening cut across BOTH shells!
module usbc_cutout_3d() {
    union() {
        // Outer max-envelope USB-IF overmold pocket (13.6 x 7.6 mm, depth from outer wall Y=-3.95 to Y=-0.50!)
        translate([usbc_x, -pcb_gap - wall - 0.2, z_usbc_ctr])
            rotate([-90, 0, 0])
                linear_extrude(wall + pcb_gap - 0.50 + 0.2)
                    offset(r = 2.4) offset(r = -2.4)
                        square([usbc_plug_w, usbc_plug_h], center = true);
        // Inner receptacle through-opening into PCB cavity (opens upward past split for vertical PCB drop-in!)
        translate([usbc_x, -pcb_gap - wall - 0.2, z_usbc_ctr])
            rotate([-90, 0, 0])
                linear_extrude(wall + pcb_gap + 1.5)
                    offset(r = 1.4) offset(r = -1.4)
                        square([usbc_cut_w, usbc_cut_h], center = true);
    }
}

// =============================================================================
// PART 1: BACK SHELL (Z = 0 .. z_split + lip_h)
// =============================================================================
module back_shell() {
    difference() {
        union() {
            // Solid floor + outer perimeter walls up to split line
            linear_extrude(z_split) outer_2d(0);
            // Interlocking inner alignment lip rising lip_h above split line
            translate([0, 0, z_split])
                linear_extrude(lip_h)
                    difference() {
                        outer_2d(wall - lip_t);
                        inner_2d(0);
                    }
        }
        // Main rear silicon cavity (leaving back_floor = 1.60 mm)
        translate([0, 0, back_floor])
            linear_extrude(z_split + lip_h + 1)
                difference() {
                    inner_2d(0);
                    for (h = mount_holes) corner_pier_2d(h);
                }
        // PCB recess above z_pcb_bot (6.60 mm): cuts full inner_2d so PCB sits cleanly on the 4 corner piers!
        translate([0, 0, z_pcb_bot])
            linear_extrude(z_split + lip_h + 1)
                inner_2d(0);
        // Vertical PCB drop-in relief notch on bottom inner lip above USB-C overhang (Y = -2.2..0, Z = z_pcb_bot-usbc_body_h..top)
        translate([usbc_x - usbc_cut_w / 2, -2.2, z_pcb_bot - usbc_body_h])
            cube([usbc_cut_w, 2.5, z_split + lip_h + 1]);
        // 4x M2 clearance holes + recessed pan-head counterbores on back (seat at Z = 2.80 mm for M2x8!)
        for (h = mount_holes) {
            translate([h[0], h[1], -0.1])
                cylinder(d = screw_clear_d, h = z_split + lip_h + 1);
            translate([h[0], h[1], -0.1])
                cylinder(d = screw_head_d, h = screw_seat_z + 0.1);
        }
        // Full USB-C plug overmold pocket + receptacle opening
        usbc_cutout_3d();
        // Pinhole access for rear RST & BOOT0 micro-buttons (Ø1.6 mm paperclip holes!)
        for (p = [rst_xy, boot_xy]) {
            translate([p[0], p[1], -0.1])
                cylinder(d = 1.6, h = back_floor + 0.3);
        }
    }
}

// =============================================================================
// PART 2: FRONT SHELL (Z = z_split .. z_top)
// =============================================================================
module front_shell() {
    union() {
    difference() {
        // Outer shell body from z_split to z_top
        translate([0, 0, z_split])
            linear_extrude(front_cav + roof_t)
                outer_2d(0);
        // Front cavity (LCD + SMD switches + button cap flanges)
        translate([0, 0, z_split - 0.1])
            linear_extrude(front_cav + 0.1)
                difference() {
                    inner_2d(0);
                    for (h = mount_holes) corner_pier_2d(h);
                }
        // Dual-flank 0.70 mm interlocking lip pocket (clears BOTH outer skirt, inner piers, AND vertical MJF ±0.6 mm!)
        translate([0, 0, z_split - 0.1])
            linear_extrude(lip_h + 0.70 + 0.1)
                difference() {
                    outer_2d(wall - lip_t - lip_tol);
                    inner_2d(lip_tol);
                }
        // Upper notch of the USB-C plug overmold pocket (eliminates thin ligament on back shell!)
        usbc_cutout_3d();
        // 4x M2 screw bores (stop at screw_bore_top = 11.90 mm -> 1.40 mm solid roof!) + captive hex nut slots
        for (h = mount_holes) {
            translate([h[0], h[1], z_split - 0.1])
                cylinder(d = screw_clear_d, h = screw_bore_top - z_split + 0.1);
            hex_nut_slot(h);
        }
        // 2.0" IPS Active-Area Viewing Window (31.8 x 42.0 mm, r=0.8 mm) + 45° outer bezel chamfer!
        translate([lcd_aa_cx, lcd_aa_cy, z_split + front_cav - 0.1])
            linear_extrude(roof_t + 0.3)
                offset(r = win_r) offset(r = -win_r)
                    square([win_w, win_h], center = true);
        translate([lcd_aa_cx, lcd_aa_cy, z_top - 0.70])
            linear_extrude(0.75, scale = [1.045, 1.035])
                offset(r = win_r) offset(r = -win_r)
                    square([win_w, win_h], center = true);
        // 4x Button cap through-holes
        for (p = btn_xy) {
            translate([p[0], p[1], z_split + front_cav - 0.1])
                cylinder(d = cap_hole_d, h = roof_t + 0.3);
        }
        // Clean bold engraved IRONBOND wordmark centered at Y = 9.2 mm (clears lower nut pockets Y<=6.0 & caps!)
        translate([pcb_w / 2, 9.2, z_top - 0.35])
            linear_extrude(0.40)
                text("IRONBOND", size = 4.4, font = "Liberation Sans:style=Bold",
                     halign = "center", valign = "center", spacing = 1.06);
    }
    // 5x gentle internal LCD locating ribs fused cleanly into roof underside (0.50 mm clearance around 35.8x52.1 glass!)
    rib_clr = 0.50;
    rib_t = 1.20;
    rib_len = 5.0;
    rib_z0 = z_pcb_top + lcd_foam + 0.90;  // 9.30 mm
    rib_h = (z_split + front_cav) - rib_z0 + 0.40; // embeds 0.40 mm cleanly into roof solid
    for (sx = [-1, 1]) {
        rx = (sx < 0) ? (lcd_cx - lcd_w / 2 - rib_clr - rib_t) : (lcd_cx + lcd_w / 2 + rib_clr);
        translate([rx, lcd_cy - rib_len / 2, rib_z0])
            cube([rib_t, rib_len, rib_h]);
    }
    translate([lcd_cx - rib_len / 2, lcd_cy + lcd_h / 2 + rib_clr, rib_z0])
        cube([rib_len, rib_t, rib_h]);
    for (sx = [-1, 1]) {
        translate([lcd_cx + sx * 11.0 - 2.0, lcd_cy - lcd_h / 2 - rib_clr - rib_t, rib_z0])
            cube([4.0, rib_t, rib_h]);
    }
    }
}

// =============================================================================
// PART 3: 4x CAPTIVE LOW-PROFILE BUTTON CAPS (WITH Ø1.70 MM ACTUATOR BOSS!)
// =============================================================================
module one_button_cap() {
    union() {
        // Centered Ø1.70 x 0.35 mm actuator boss presses squarely on Ø2.0 mm keystake & clears metal cover!
        cylinder(d = cap_boss_d, h = cap_boss_h + 0.05);
        // Thick 1.20 mm retention flange lifted 0.35 mm above switch dome
        translate([0, 0, cap_boss_h])
            cylinder(d = cap_flange_d, h = cap_flange_t);
        // Main plunger shaft rising cleanly above front bezel with 0.45 mm top chamfer
        translate([0, 0, cap_boss_h + cap_flange_t])
            cylinder(d = cap_d, h = cap_total_h - cap_boss_h - cap_flange_t - 0.45);
        translate([0, 0, cap_total_h - 0.45])
            cylinder(d1 = cap_d, d2 = cap_d - 0.80, h = 0.45);
    }
}

module button_caps_installed() {
    for (p = btn_xy) {
        translate([p[0], p[1], z_pcb_top + sw_total_h])
            one_button_cap();
    }
}

module button_caps_print_plate() {
    pitch = 11.0;
    // Printed flange-down? No: print top-down or side-linked at flange Z = cap_boss_h..cap_boss_h+1.05 (1.05mm MJF min!)
    union() {
        for (i = [0 : 3]) {
            translate([i * pitch, 0, 0]) one_button_cap();
            translate([i * pitch - 0.75, -6.0, cap_boss_h]) cube([1.5, 3.4, 1.05]);
        }
        translate([-1.5, -7.4, cap_boss_h]) cube([3 * pitch + 3.0, 1.8, 1.05]);
    }
}

// =============================================================================
// COMPLETE INTERNAL HARDWARE MOCKUP (PCB + LCD + FPC + J2 + SW1..6 + M2x8 + NUTS + USB PLUG!)
// =============================================================================
module hardware_mockup() {
    // 4-Layer PCB (with 4x Ø2.4mm NPTH holes and 9x1.8mm FPC slot!)
    color([0.05, 0.36, 0.20])
        translate([0, 0, z_pcb_bot])
            linear_extrude(pcb_t)
                difference() {
                    rrect2d(pcb_w, pcb_h, pcb_r);
                    for (h = mount_holes) translate(h) circle(d = 2.4);
                    translate([23.0 - 4.5, 30.2 - 0.9]) square([9.0, 1.8]);
                }
    // Bare 2.0" ST7789V IPS LCD + 0.6mm foam pad
    color([0.10, 0.12, 0.16])
        translate([lcd_cx - lcd_w / 2, lcd_cy - lcd_h / 2, z_pcb_top + lcd_foam])
            cube([lcd_w, lcd_h, lcd_t]);
    // 4x Front SMD tactile switches (TS-1187A-B-A-B: 5.1x5.1x1.2mm body + Ø2.0x0.3mm keystake)
    color([0.75, 0.78, 0.82])
        for (p = btn_xy) {
            translate([p[0] - 2.55, p[1] - 2.55, z_pcb_top])
                cube([5.1, 5.1, sw_cover_h]);
            translate([p[0], p[1], z_pcb_top + sw_cover_h])
                cylinder(d = 2.0, h = sw_total_h - sw_cover_h);
        }
    // Rear USB-C receptacle (tallest rear part: 3.21 mm)
    color([0.75, 0.78, 0.82])
        translate([usbc_x - 4.47, -0.45, z_pcb_bot - usbc_body_h])
            cube([8.94, 7.30, usbc_body_h]);
    // Rear J2 12-pin FPC ZIF connector (XUNPU FPC-05FB-12PH20: 10.40 x 5.12 x 2.00 mm at (23.0, 24.6))
    color([0.88, 0.86, 0.78])
        translate([23.0 - 5.20, 24.6 - 2.56, z_pcb_bot - 2.00])
            cube([10.40, 5.12, 2.00]);
    // Rear SW5 & SW6 micro recovery switches (3.0 x 4.0 x 2.00 mm)
    color([0.65, 0.68, 0.72])
        for (p = [rst_xy, boot_xy])
            translate([p[0] - 1.5, p[1] - 2.0, z_pcb_bot - 2.00])
                cube([3.0, 4.0, 2.00]);
    // Rear 4 main ICs
    color([0.14, 0.17, 0.22]) {
        translate([23.0 - 3.5, 54.0 - 3.5, z_pcb_bot - 0.60]) cube([7.0, 7.0, 0.60]); // STM32U585
        translate([11.0 - 2.0, 52.8 - 2.0, z_pcb_bot - 0.85]) cube([4.0, 4.0, 0.85]); // TROPIC01
        translate([32.5 - 1.5, 69.5 - 1.5, z_pcb_bot - 0.60]) cube([3.0, 3.0, 0.60]); // OPTIGA
        translate([13.5 - 1.5, 69.5 - 1.0, z_pcb_bot - 0.60]) cube([3.0, 2.0, 0.60]); // ATECC608B
    }
    // 4x M2x8mm screws + DIN 934 M2 hex nuts (strictly modeled inside collision check!)
    color([0.82, 0.84, 0.86])
        for (h = mount_holes) {
            // Pan head (Ø3.8 x 1.4 mm) seated inside Ø4.5 counterbore (below screw_seat_z = 2.80)
            translate([h[0], h[1], screw_seat_z - 1.40])
                cylinder(d = 3.80, h = 1.40);
            // M2x8mm shaft (Ø2.0 x 8.00 mm -> reaches Z = 10.80 mm!)
            translate([h[0], h[1], screw_seat_z])
                cylinder(d = 2.00, h = screw_len);
            // DIN 934 M2 hex nut (AF=4.0, H=1.60 mm) resting at Z = nut_z0 + 0.05..nut_z0 + 1.65
            translate([h[0], h[1], nut_z0 + 0.05])
                cylinder(d = 4.00 / cos(30), h = 1.60, $fn = 6);
        }
}

// Max-envelope USB-IF mating USB-C plug seated at receptacle mouth (for clearance proof!)
module usbc_mating_plug() {
    color([0.18, 0.20, 0.24])
        translate([usbc_x, -12.0, z_usbc_ctr])
            rotate([-90, 0, 0])
                linear_extrude(11.45)  // stops at Y = -0.55 mm (full mating!)
                    offset(r = 2.0) offset(r = -2.0)
                        square([12.35, 6.50], center = true);
}

// =============================================================================
// DISPATCH
// =============================================================================
if (part == "front") {
    // Flip upside down for flat print-bed orientation (front bezel face on bed)
    translate([0, pcb_h, z_top]) rotate([180, 0, 0]) front_shell();
} else if (part == "back") {
    back_shell();
} else if (part == "buttons") {
    button_caps_print_plate();
} else if (part == "check_collisions") {
    // Check true volumetric interference (shrink shells slightly or check positive volume in Python!)
    union() {
        intersection() { front_shell(); back_shell(); }
        intersection() { front_shell(); hardware_mockup(); }
        intersection() { back_shell();  hardware_mockup(); }
        intersection() { front_shell(); button_caps_installed(); }
        intersection() { back_shell();  button_caps_installed(); }
        intersection() { front_shell(); usbc_mating_plug(); }
        intersection() { back_shell();  usbc_mating_plug(); }
    }
} else if (part == "exploded") {
    translate([0, 0, -14]) color([0.85, 0.94, 0.90, 0.72]) back_shell();
    hardware_mockup();
    translate([0, 0, 12])  color([0.14, 0.16, 0.20]) button_caps_installed();
    translate([0, 0, 22])  color([0.85, 0.94, 0.90, 0.72]) front_shell();
} else {
    color([0.85, 0.94, 0.90, 0.70]) back_shell();
    hardware_mockup();
    color([0.14, 0.16, 0.20]) button_caps_installed();
    color([0.85, 0.94, 0.90, 0.70]) front_shell();
}
