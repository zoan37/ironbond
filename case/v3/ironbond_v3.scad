// =============================================================================
// Ironbond v3.2 Enclosure — Pocket Monolith Edition (53.9 x 99.9 x 13.85 mm)
// =============================================================================
// Credit-card width (< 54 mm), pocket-slim (13.85 mm), ~70% smaller volume than v2.
// Engineered directly from hardware/v3/generate_v3.py v3.2 (46.0 x 92.0 x 1.2 mm 4L PCB)
// and EastRising ER-TFT020-3 (34.60 x 47.80 x 2.00 mm, 14-pin 0.50 mm ZIF bare 2.0" IPS):
//   - Zero thin USB membranes: full 13.8 x 7.8 mm USB-IF plug relief straight into cavity
//   - Zero nut-to-lip overlap: rotated hex nut pockets start at Z=10.05 above lip pocket
//   - 0.45 mm controlled PCB Z-step (for 0.5 mm Poron corner pads; absorbs ±10% PCB & MJF)
//   - 1.10 mm axial button-cap play + Ø1.90 mm actuator boss (support-free inverted plate)
//   - Exact ER-TFT020-3 locating ribs (0.30 mm clearance) + 32.0 x 42.2 mm viewing window
//   - 4x M2x8 mm pan-head screws (100% nut engagement + 0.75 mm tip clearance)
//   - >= 1.20 mm minimum structural wall everywhere
// =============================================================================

$fn = 64;
part = "assembly";  // "assembly", "exploded", "front", "back", "buttons", "check_collisions"
explode = 0;

// ---- PCB Geometry (matches hardware/v3/generate_v3.py v3.2 exactly!) ----
pcb_w = 46.0;
pcb_h = 92.0;
pcb_r = 3.0;
pcb_t = 1.20;
pcb_z_tol = 0.45;  // controlled Z-step for 0.5mm Poron corner pads (absorbs 1.08-1.32mm PCB + MJF!)

mount_holes = [
    [3.5, 3.5],
    [pcb_w - 3.5, 3.5],
    [3.5, pcb_h - 3.5],
    [pcb_w - 3.5, pcb_h - 3.5],
];

// Bare 2.0" ST7789V IPS LCD — EastRising ER-TFT020-3 (exact 34.60 x 47.80 x 2.00 mm, 14-pin 0.50mm ZIF!)
lcd_cx = 23.0;
lcd_cy = 57.2;
lcd_w = 34.60;
lcd_h = 47.80;
lcd_t = 2.00;
lcd_foam = 0.60;

lcd_aa_cx = 23.0;
lcd_aa_cy = 58.6;
lcd_aa_w = 30.60;
lcd_aa_h = 40.80;
win_w = lcd_aa_w + 1.40;  // 32.00 mm viewing aperture (+0.70 mm/side!)
win_h = lcd_aa_h + 1.40;  // 42.20 mm viewing aperture
win_r = 0.60;             // tight corner radius -> +0.56 mm diagonal corner margin!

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
usbc_plug_w = 13.8;       // clears USB-IF max 12.35 mm overmold by 0.725 mm/side!
usbc_plug_h = 7.8;        // clears USB-IF max 6.50 mm overmold by 0.650 mm/side!

// ---- Enclosure Dimensions (53.9 x 99.9 x 13.85 mm) ----
pcb_gap = 0.45;
inner_w = pcb_w + 2 * pcb_gap;    // 46.90 mm
inner_h = pcb_h + 2 * pcb_gap;    // 92.90 mm
wall = 3.50;                      // 1.55 outer skirt + 0.70 tol + 1.25 inner lip
outer_w = inner_w + 2 * wall;     // 53.90 mm (< 53.98 mm credit card!)
outer_h = inner_h + 2 * wall;     // 99.90 mm
outer_r = 5.60;

back_floor = 1.60;
back_cav   = 5.20;                // USB-C center at 5.195 mm -> 1.295 mm solid floor below 7.8 mm pocket!
z_pcb_bot  = back_floor + back_cav; // 6.80 mm
z_pcb_top  = z_pcb_bot + pcb_t;     // 8.00 mm (nominal PCB top)
z_split    = z_pcb_top + pcb_z_tol; // 8.45 mm
front_cav  = 3.70;                // roof inner at 12.15 mm (1.55 mm above ER-TFT020-3 glass!)
roof_t     = 1.70;                // >= 1.25 mm solid roof above screw bore & wordmark!
z_top      = z_split + front_cav + roof_t; // 13.85 mm total thickness!
z_usbc_ctr = z_pcb_bot - usbc_body_h / 2;  // 5.195 mm (pocket Z = 1.295 .. 9.095 mm!)

// Interlocking alignment lip (0.70 mm radial clearance on BOTH flanks; ends at Z=10.05 below nut pockets!)
lip_h   = 1.00;
lip_t   = 1.25;
lip_tol = 0.70;
lip_pkt_h = lip_h + 0.60;         // 1.60 mm -> pocket ends at Z = 8.45 + 1.60 = 10.05 mm!

// M2x8mm pan-head screws + rotated captive M2 DIN 934 hex nuts (AF=3.82-4.00, AC>=4.32, H=1.35-1.60)
boss_od = 7.0;
screw_clear_d = 2.55;
screw_head_d = 4.50;
screw_len = 8.00;
screw_seat_z = 3.85;              // M2x8 tip reaches Z = 11.85 mm; 2.95 mm solid pier under PCB!
nut_af = 4.18;                    // tight anti-spin pocket (rot 30 deg so flat faces outer wall!)
nut_h  = 2.00;
nut_z0 = z_split + lip_pkt_h;     // 10.05 mm (1.60 mm solid shelf below nut; ZERO Z-overlap with lip!)
screw_bore_top = z_top - 1.25;    // 12.60 mm (1.25 mm solid roof above bore; +0.75 mm tip clearance!)

// Anti-rattle captive floating button caps (10.0 mm pitch -> 8.2 mm flange, Ø1.90 mm actuator boss!)
cap_d        = 5.80;
cap_hole_d   = cap_d + 0.85;      // 6.65 mm bezel hole
cap_flange_d = 8.20;
cap_flange_t = 1.20;
cap_boss_d   = 1.90;              // presses squarely on Ø2.0 mm keystake, clears 1.20 mm switch cover!
cap_boss_h   = 0.35;
cap_play     = 1.10;              // 0.35 + 1.20 + 1.10 = 2.65 mm == 12.15 - 9.50 (positive even at 3x MJF!)
cap_protrude = 0.90;
cap_total_h  = cap_boss_h + cap_flange_t + cap_play + roof_t + cap_protrude; // 5.25 mm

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
    // Rotate hex 30 deg so flat faces outer wall -> maximum wall strength + positive anti-spin!
    translate([h[0], h[1], nut_z0])
        hull() {
            rotate([0, 0, 30]) cylinder(d = nut_af / cos(30), h = nut_h, $fn = 6);
            translate([inward * 4.5, 0, 0])
                rotate([0, 0, 30]) cylinder(d = nut_af / cos(30), h = nut_h, $fn = 6);
        }
}

// Clean full-depth USB-C plug overmold opening (cuts ALL THE WAY into cavity -> 0.000 mm membrane!)
module usbc_cutout_3d() {
    translate([usbc_x, -pcb_gap - wall - 0.5, z_usbc_ctr])
        rotate([-90, 0, 0])
            linear_extrude(wall + pcb_gap + 2.0)
                offset(r = 2.4) offset(r = -2.4)
                    square([usbc_plug_w, usbc_plug_h], center = true);
}

// =============================================================================
// PART 1: BACK SHELL (Z = 0 .. z_split + lip_h)
// =============================================================================
module back_shell() {
    difference() {
        union() {
            linear_extrude(z_split) outer_2d(0);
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
        // PCB recess above z_pcb_bot (6.80 mm)
        translate([0, 0, z_pcb_bot])
            linear_extrude(z_split + lip_h + 1)
                inner_2d(0);
        // Clean full-width vertical USB-C drop-in notch cutting out the lip above the port (zero thin ears!)
        translate([usbc_x - usbc_plug_w / 2, -pcb_gap - wall - 0.5, z_usbc_ctr])
            cube([usbc_plug_w, wall + pcb_gap + 2.0, z_split + lip_h + 2.0]);
        // 4x M2 clearance holes + recessed pan-head counterbores (seat at Z = 3.85 mm for M2x8!)
        for (h = mount_holes) {
            translate([h[0], h[1], -0.1])
                cylinder(d = screw_clear_d, h = z_split + lip_h + 1);
            translate([h[0], h[1], -0.1])
                cylinder(d = screw_head_d, h = screw_seat_z + 0.1);
        }
        // Full USB-C overmold cutout straight through to cavity (zero membrane!)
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
            // Dual-flank 0.70 mm interlocking lip pocket (stops cleanly at Z = 10.05 == nut_z0!)
            translate([0, 0, z_split - 0.1])
                linear_extrude(lip_pkt_h + 0.1)
                    difference() {
                        outer_2d(wall - lip_t - lip_tol);
                        inner_2d(lip_tol);
                    }
            // Upper arch of the USB-C plug overmold opening
            usbc_cutout_3d();
            // 4x M2 screw bores (stop at Z=12.60 -> 1.25 mm solid roof!) + rotated captive hex nut slots
            for (h = mount_holes) {
                translate([h[0], h[1], z_split - 0.1])
                    cylinder(d = screw_clear_d, h = screw_bore_top - z_split + 0.1);
                hex_nut_slot(h);
            }
            // 2.0" IPS Active-Area Viewing Window (32.0 x 42.2 mm, r=0.60 mm) + 45° outer bezel chamfer!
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
            // Bold engraved IRONBOND wordmark centered at Y = 9.2 mm (clears lower nut pockets & caps; 1.35 mm roof!)
            translate([pcb_w / 2, 9.2, z_top - 0.35])
                linear_extrude(0.40)
                    text("IRONBOND", size = 4.4, font = "Liberation Sans:style=Bold",
                         halign = "center", valign = "center", spacing = 1.06);
        }
        // 5x internal ER-TFT020-3 locating ribs (0.30 mm clearance around 34.60x47.80 glass -> zero AA clip!)
        rib_clr = 0.30;
        rib_t = 1.20;
        rib_len = 5.0;
        rib_z0 = z_pcb_top + lcd_foam + 0.80;  // 9.40 mm (well clear of PCB & FPC!)
        rib_h = (z_split + front_cav) - rib_z0 + 0.40;
        for (sx = [-1, 1]) {
            rx = (sx < 0) ? (lcd_cx - lcd_w / 2 - rib_clr - rib_t) : (lcd_cx + lcd_w / 2 + rib_clr);
            translate([rx, lcd_cy - rib_len / 2, rib_z0])
                cube([rib_t, rib_len, rib_h]);
        }
        translate([lcd_cx - rib_len / 2, lcd_cy + lcd_h / 2 + rib_clr, rib_z0])
            cube([rib_len, rib_t, rib_h]);
        for (sx = [-1, 1]) {
            translate([lcd_cx + sx * 10.5 - 2.0, lcd_cy - lcd_h / 2 - rib_clr - rib_t, rib_z0])
                cube([4.0, rib_t, rib_h]);
        }
    }
}

// =============================================================================
// PART 3: 4x CAPTIVE LOW-PROFILE BUTTON CAPS (INVERTED FOR ZERO-SUPPORT SLA/MJF!)
// =============================================================================
module one_button_cap() {
    union() {
        cylinder(d = cap_boss_d, h = cap_boss_h + 0.05);
        translate([0, 0, cap_boss_h])
            cylinder(d = cap_flange_d, h = cap_flange_t);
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
    // Flip upside down so flat Ø5.0mm cap tops rest squarely on Z=0 and Ø1.90mm bosses face up (zero SLA supports!)
    union() {
        for (i = [0 : 3]) {
            translate([i * pitch, 0, cap_total_h])
                rotate([180, 0, 0])
                    one_button_cap();
            // Sprue bar on Z=0 linking the inverted flanges cleanly
            translate([i * pitch - 0.75, -6.0, cap_total_h - cap_boss_h - cap_flange_t])
                cube([1.5, 3.4, 1.05]);
        }
        translate([-1.5, -7.4, cap_total_h - cap_boss_h - cap_flange_t])
            cube([3 * pitch + 3.0, 1.8, 1.05]);
    }
}

// =============================================================================
// COMPLETE INTERNAL HARDWARE MOCKUP (PCB + ER-TFT020-3 + J2 14P + SW1..6 + M2x8 + NUTS + USB PLUG!)
// =============================================================================
module hardware_mockup() {
    color([0.05, 0.36, 0.20])
        translate([0, 0, z_pcb_bot])
            linear_extrude(pcb_t)
                difference() {
                    rrect2d(pcb_w, pcb_h, pcb_r);
                    for (h = mount_holes) translate(h) circle(d = 2.4);
                    translate([23.0 - 5.0, 30.2 - 1.0]) rrect2d(10.0, 2.0, 0.8);
                }
    // Bare EastRising ER-TFT020-3 (34.60 x 47.80 x 2.00 mm) + 0.60 mm foam pad
    color([0.10, 0.12, 0.16])
        translate([lcd_cx - lcd_w / 2, lcd_cy - lcd_h / 2, z_pcb_top + lcd_foam])
            cube([lcd_w, lcd_h, lcd_t]);
    // 4x Front SMD tactile switches
    color([0.75, 0.78, 0.82])
        for (p = btn_xy) {
            translate([p[0] - 2.55, p[1] - 2.55, z_pcb_top])
                cube([5.1, 5.1, sw_cover_h]);
            translate([p[0], p[1], z_pcb_top + sw_cover_h])
                cylinder(d = 2.0, h = sw_total_h - sw_cover_h);
        }
    // Rear USB-C receptacle
    color([0.75, 0.78, 0.82])
        translate([usbc_x - 4.47, -0.45, z_pcb_bot - usbc_body_h])
            cube([8.94, 7.30, usbc_body_h]);
    // Rear J2 14-pin FPC ZIF connector (XUNPU FPC-05F-14PH20: 11.40 x 5.12 x 2.00 mm at (23.0, 24.6))
    color([0.88, 0.86, 0.78])
        translate([23.0 - 5.70, 24.6 - 2.56, z_pcb_bot - 2.00])
            cube([11.40, 5.12, 2.00]);
    // Rear SW5 & SW6 micro recovery switches
    color([0.65, 0.68, 0.72])
        for (p = [rst_xy, boot_xy])
            translate([p[0] - 1.5, p[1] - 2.0, z_pcb_bot - 2.00])
                cube([3.0, 4.0, 2.00]);
    // Rear 4 main ICs
    color([0.14, 0.17, 0.22]) {
        translate([23.0 - 3.5, 54.0 - 3.5, z_pcb_bot - 0.60]) cube([7.0, 7.0, 0.60]);
        translate([11.0 - 2.0, 52.8 - 2.0, z_pcb_bot - 0.85]) cube([4.0, 4.0, 0.85]);
        translate([32.5 - 1.5, 69.5 - 1.5, z_pcb_bot - 0.60]) cube([3.0, 3.0, 0.60]);
        translate([13.5 - 1.5, 69.5 - 1.0, z_pcb_bot - 0.60]) cube([3.0, 2.0, 0.60]);
    }
    // 4x M2x8mm screws + rotated DIN 934 M2 hex nuts
    color([0.82, 0.84, 0.86])
        for (h = mount_holes) {
            translate([h[0], h[1], screw_seat_z - 1.40])
                cylinder(d = 3.80, h = 1.40);
            translate([h[0], h[1], screw_seat_z])
                cylinder(d = 2.00, h = screw_len);
            translate([h[0], h[1], nut_z0 + 0.05])
                rotate([0, 0, 30]) cylinder(d = 4.00 / cos(30), h = 1.60, $fn = 6);
        }
}

// Max-envelope USB-IF mating plug seated all the way into receptacle (even +0.30 mm axial over-travel!)
module usbc_mating_plug() {
    color([0.18, 0.20, 0.24])
        translate([usbc_x, -12.0, z_usbc_ctr])
            rotate([-90, 0, 0])
                linear_extrude(11.80)  // reaches Y = -0.20 mm (+0.25mm past receptacle mouth — proves zero membrane!)
                    offset(r = 2.0) offset(r = -2.0)
                        square([12.35, 6.50], center = true);
}

// =============================================================================
// DISPATCH
// =============================================================================
if (part == "front") {
    translate([0, pcb_h, z_top]) rotate([180, 0, 0]) front_shell();
} else if (part == "back") {
    back_shell();
} else if (part == "buttons") {
    button_caps_print_plate();
} else if (part == "check_collisions") {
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
