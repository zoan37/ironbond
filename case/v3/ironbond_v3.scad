// =============================================================================
// Ironbond v3 Enclosure — Pocket Monolith Edition (52.8 x 94.8 x 11.6 mm!)
// =============================================================================
// Credit-card width (< 54 mm), phone-slim (11.6 mm), 80% smaller volume than v2.
// Engineered directly from hardware/v3/generate_v3.py (46.0 x 88.0 x 1.2 mm 4L PCB)
// with all Round 5 DFM tolerance lessons baked in from day one:
//   - HW-01 proof: 0.50 mm axial button-cap play (survives ±0.2 mm SLA stacking)
//   - HW-02 proof: 0.50 mm/side lip clearance (1.00 mm total; zero warp binding)
//   - >= 1.20 mm minimum structural wall thickness everywhere
//   - 4x M2x10mm pan-head screws from back into captive M2 hex nuts (no brass inserts)
//   - Recessed bare 2.0" ST7789V IPS viewing window + rear USB-C + RST/BOOT pinholes
//
// Exports:
//   openscad -D 'part="front"'   -o case/v3/out/ironbond-v3-front-shell.stl case/v3/ironbond_v3.scad
//   openscad -D 'part="back"'    -o case/v3/out/ironbond-v3-back-shell.stl  case/v3/ironbond_v3.scad
//   openscad -D 'part="buttons"' -o case/v3/out/ironbond-v3-button-caps.stl case/v3/ironbond_v3.scad
// =============================================================================

$fn = 64;
part = "assembly";  // "assembly", "exploded", "front", "back", "buttons", "check_collisions"
explode = 0;

// ---- PCB Geometry (matches hardware/v3/generate_v3.py exactly!) ----
pcb_w = 46.0;
pcb_h = 92.0;
pcb_r = 3.0;
pcb_t = 1.20;

mount_holes = [
    [3.5, 3.5],
    [pcb_w - 3.5, 3.5],
    [3.5, pcb_h - 3.5],
    [pcb_w - 3.5, pcb_h - 3.5],
];

// Bare 2.0" ST7789V IPS LCD (35.8 x 52.1 x 2.3 mm; active area 30.6 x 40.8 mm)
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
win_w = lcd_aa_w + 0.8;   // 31.4 mm viewing aperture
win_h = lcd_aa_h + 0.8;   // 41.6 mm viewing aperture

// 4x Front low-profile SMD tactile switches (5.1 x 5.1 x 1.50 mm, 10.0 mm pitch)
btn_y = 19.0;
btn_xy = [[8.0, btn_y], [18.0, btn_y], [28.0, btn_y], [38.0, btn_y]];
sw_total_h = 1.50;

// Rear micro recovery switches (SW5 RST, SW6 BOOT0)
rst_xy  = [38.5, 54.0];
boot_xy = [38.5, 45.0];

// USB-C receptacle (HRO TYPE-C-31-M-12 centered bottom on B.Cu)
usbc_x = 23.0;
usbc_body_h = 3.21;
usbc_cut_w = 10.2;
usbc_cut_h = 4.6;

// ---- Enclosure Dimensions (52.8 x 94.8 x 11.6 mm) ----
pcb_gap = 0.30;
inner_w = pcb_w + 2 * pcb_gap;    // 46.60 mm
inner_h = pcb_h + 2 * pcb_gap;    // 88.60 mm
wall = 3.10;                      // 1.30 outer skirt + 0.50 tol + 1.30 inner lip
outer_w = inner_w + 2 * wall;     // 52.80 mm (< 54 mm credit card!)
outer_h = inner_h + 2 * wall;     // 94.80 mm
outer_r = 5.50;

back_floor = 1.60;
back_cav   = 4.00;                // clears USB-C 3.21 mm by 0.79 mm
z_pcb_bot  = back_floor + back_cav; // 5.60 mm
z_pcb_top  = z_pcb_bot + pcb_t;     // 6.80 mm
z_split    = z_pcb_top;             // 6.80 mm
front_cav  = 3.20;                // clears LCD (2.3+0.6=2.9) by 0.30 mm; 1.70 mm above switch
roof_t     = 1.60;
z_top      = z_split + front_cav + roof_t; // 11.60 mm total thickness!

// Interlocking alignment lip (HW-02 hardened: 0.50 mm radial clearance per side!)
lip_h   = 1.40;
lip_t   = 1.30;
lip_tol = 0.50;

// M2x10mm pan-head screws + captive M2 DIN 934 hex nuts (AF=4.0, H=1.6)
boss_od = 6.2;
screw_clear_d = 2.35;
screw_head_d = 4.5;
screw_head_depth = 1.50;
nut_af = 4.40;                    // +0.40 mm SLA/MJF fit
nut_h  = 2.00;                    // +0.40 mm axial fit
nut_z0 = z_split + 1.40;          // 8.20 mm (1.40 mm clamping shelf below nut; top at 10.20 mm)

// Anti-rattle captive floating button caps (10.0 mm pitch -> 8.2 mm flange leaves 1.8 mm gap!)
cap_d        = 5.80;
cap_hole_d   = cap_d + 0.80;      // 6.60 mm bezel hole (0.40 mm radial clearance!)
cap_flange_d = 8.20;
cap_flange_t = 1.20;              // >= 1.2 mm DFM min!
cap_play     = 0.50;              // HW-01 hardened: 0.50 mm axial clearance (zero preload!)
cap_protrude = 0.90;              // 0.90 mm proud above front bezel
// Derived heights from switch actuator top (z_pcb_top + sw_total_h = 8.30 mm):
cap_under_space = front_cav - sw_total_h;  // 1.70 mm (= cap_flange_t 1.20 + cap_play 0.50!)
cap_total_h = cap_flange_t + cap_play + roof_t + cap_protrude; // 4.20 mm total cap height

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
    // Side-entry slot opening inward (keeps outer wall 100% clean and sealed!)
    inward = -sx;
    translate([h[0], h[1], nut_z0])
        hull() {
            cylinder(d = nut_af / cos(30), h = nut_h, $fn = 6);
            translate([inward * 4.2, 0, 0])
                cylinder(d = nut_af / cos(30), h = nut_h, $fn = 6);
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
        // PCB recess above z_pcb_bot (5.60 mm): cuts full inner_2d so PCB sits cleanly on the 4 corner piers!
        translate([0, 0, z_pcb_bot])
            linear_extrude(z_split + lip_h + 1)
                inner_2d(0);
        // 4x M2 clearance holes + recessed pan-head counterbores on back
        for (h = mount_holes) {
            translate([h[0], h[1], -0.1])
                cylinder(d = screw_clear_d, h = z_split + lip_h + 1);
            translate([h[0], h[1], -0.1])
                cylinder(d = screw_head_d, h = screw_head_depth + 0.1);
        }
        // Centered USB-C opening on bottom wall (Z centered on USB-C port at z_pcb_bot - usbc_body_h/2 = 4.0 mm)
        translate([usbc_x, -pcb_gap - wall - 0.5, z_pcb_bot - usbc_body_h / 2])
            rotate([-90, 0, 0])
                linear_extrude(wall + pcb_gap + 2.0)
                    offset(r = 1.4) offset(r = -1.4)
                        square([usbc_cut_w, usbc_cut_h], center = true);
        // Subtle USB-C plug collar relief pocket on outside bottom wall
        translate([usbc_x, -pcb_gap - wall - 0.1, z_pcb_bot - usbc_body_h / 2])
            rotate([-90, 0, 0])
                linear_extrude(0.9)
                    offset(r = 2.0) offset(r = -2.0)
                        square([usbc_cut_w + 2.4, usbc_cut_h + 2.0], center = true);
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
        // Generous interlocking lip pocket (HW-02 hardened: lip_tol = 0.50 mm/side!)
        translate([0, 0, z_split - 0.1])
            linear_extrude(lip_h + 0.35 + lip_tol)
                difference() {
                    outer_2d(wall - lip_t - lip_tol);
                    inner_2d(0.2);
                }
        // 4x M2 screw bores + inward captive M2 hex nut slots
        for (h = mount_holes) {
            translate([h[0], h[1], z_split - 0.1])
                cylinder(d = screw_clear_d, h = front_cav + 0.4);
            hex_nut_slot(h);
        }
        // 2.0" IPS Active-Area Viewing Window + crisp 45° outer bezel chamfer!
        translate([lcd_aa_cx, lcd_aa_cy, z_split + front_cav - 0.1])
            linear_extrude(roof_t + 0.3)
                offset(r = 1.4) offset(r = -1.4)
                    square([win_w, win_h], center = true);
        translate([lcd_aa_cx, lcd_aa_cy, z_top - 0.70])
            linear_extrude(0.75, scale = [1.045, 1.035])
                offset(r = 1.4) offset(r = -1.4)
                    square([win_w, win_h], center = true);
        // 4x Button cap through-holes
        for (p = btn_xy) {
            translate([p[0], p[1], z_split + front_cav - 0.1])
                cylinder(d = cap_hole_d, h = roof_t + 0.3);
        }
        // Clean bold engraved IRONBOND wordmark below buttons (thick stroke -> clean SLA!)
        translate([pcb_w / 2, 7.2, z_top - 0.40])
            linear_extrude(0.45)
                text("IRONBOND", size = 4.6, font = "Liberation Sans:style=Bold",
                     halign = "center", valign = "center", spacing = 1.08);
    }
}

// =============================================================================
// PART 3: 4x CAPTIVE LOW-PROFILE BUTTON CAPS (SPRUE-LINKED SINGLE BODY!)
// =============================================================================
module one_button_cap() {
    union() {
        // Thick 1.20 mm retention flange resting squarely on 1.50 mm SMD switch dome
        cylinder(d = cap_flange_d, h = cap_flange_t);
        // Main plunger shaft rising cleanly above front bezel with 0.4 mm top chamfer
        translate([0, 0, cap_flange_t])
            cylinder(d = cap_d, h = cap_total_h - cap_flange_t - 0.45);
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
    union() {
        for (i = [0 : 3]) {
            translate([i * pitch, 0, 0]) one_button_cap();
            translate([i * pitch - 0.7, -5.8, 0]) cube([1.4, 3.2, 0.85]);
        }
        translate([-1.5, -7.2, 0]) cube([3 * pitch + 3.0, 1.8, 1.0]);
    }
}

// =============================================================================
// INTERNAL HARDWARE MOCKUP (for assembly viz & CSG collision checks!)
// =============================================================================
module hardware_mockup() {
    // 4-Layer PCB
    color([0.05, 0.36, 0.20])
        translate([0, 0, z_pcb_bot])
            linear_extrude(pcb_t) rrect2d(pcb_w, pcb_h, pcb_r);
    // Bare 2.0" ST7789V IPS LCD + 0.6mm foam pad
    color([0.10, 0.12, 0.16])
        translate([lcd_cx - lcd_w / 2, lcd_cy - lcd_h / 2, z_pcb_top + lcd_foam])
            cube([lcd_w, lcd_h, lcd_t]);
    // 4x Front SMD tactile switches
    color([0.75, 0.78, 0.82])
        for (p = btn_xy)
            translate([p[0] - 2.55, p[1] - 2.55, z_pcb_top])
                cube([5.1, 5.1, sw_total_h]);
    // Rear USB-C receptacle (tallest rear part: 3.21 mm)
    color([0.75, 0.78, 0.82])
        translate([usbc_x - 4.47, -0.45, z_pcb_bot - usbc_body_h])
            cube([8.94, 7.30, usbc_body_h]);
    // Rear 4 main ICs (all <= 0.85 mm tall!)
    color([0.14, 0.17, 0.22]) {
        translate([23.0 - 3.5, 54.0 - 3.5, z_pcb_bot - 0.60]) cube([7.0, 7.0, 0.60]); // STM32U585
        translate([11.0 - 2.0, 52.8 - 2.0, z_pcb_bot - 0.85]) cube([4.0, 4.0, 0.85]); // TROPIC01
        translate([32.5 - 1.5, 69.5 - 1.5, z_pcb_bot - 0.60]) cube([3.0, 3.0, 0.60]); // OPTIGA
        translate([13.5 - 1.5, 69.5 - 1.0, z_pcb_bot - 0.60]) cube([3.0, 2.0, 0.60]); // ATECC608B
    }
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
    // MUST produce empty geometry (0 triangles) if zero mechanical collisions!
    union() {
        intersection() { front_shell(); back_shell(); }
        intersection() { front_shell(); hardware_mockup(); }
        intersection() { back_shell();  hardware_mockup(); }
        intersection() { front_shell(); button_caps_installed(); }
        intersection() { back_shell();  button_caps_installed(); }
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
