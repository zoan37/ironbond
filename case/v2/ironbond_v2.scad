// =============================================================================
// Ironbond v2 — Compact 3D-Printable Pocket Enclosure (Parametric OpenSCAD)
// =============================================================================
// Designed for JLC3DP 8001 Translucent Resin (SLA, inspectable tamper-evident
// internals!) or MJF PA12 Matte Nylon.
//
// Matches hardware/v2/generate_v2.py (54.0 x 116.0 x 1.6 mm Carrier PCB):
//   - Front (+Z): 2.0" ST7789V IPS LCD + 4x 6x6mm tactile buttons (4-in-a-row)
//                 with captive floating button caps (<, >, X, OK)
//   - Back  (-Z): WeAct STM32U585 (USB-C dead-center bottom), TROPIC01 Click Snap,
//                 Adafruit OPTIGA Trust M (4351), Adafruit ATECC608B (4314)
//   - Fasteners : 4x M2.5 x 14mm screws through the back shell & PCB into front bosses
//
// Usage:
//   openscad -D 'part="front"' -o front_shell.stl ironbond_v2.scad
//   openscad -D 'part="back"'  -o back_shell.stl  ironbond_v2.scad
//   openscad -D 'part="caps"'  -o button_caps.stl ironbond_v2.scad
//   openscad -D 'part="assembly"' --render ...   (for full preview)
// =============================================================================

$fn = 48;

// Select export part: "assembly" | "exploded" | "front" | "back" | "caps"
part = "assembly";
show_internals = true;

// ---------------- PCB & module dimensions (sync with hardware/v2/generate_v2.py) ----------------
pcb_w = 54.0;
pcb_h = 116.0;
pcb_t = 1.6;
pcb_r = 3.0;
hole_inset = 3.5;

// 4 corner M2.5 mounting holes (origin = PCB bottom-left corner)
mount_holes = [
    [hole_inset,          hole_inset],
    [pcb_w - hole_inset,  hole_inset],
    [hole_inset,          pcb_h - hole_inset],
    [pcb_w - hole_inset,  pcb_h - hole_inset],
];

// 2.0" ST7789V LCD module (MEASURE active area offset on your real AITRIP board before printing!)
lcd_w = 36.3;
lcd_h = 61.7;
lcd_hdr_y = 54.80;
lcd_y0 = lcd_hdr_y - 2.54;        // 52.26 mm
lcd_x0 = (pcb_w - lcd_w) / 2;     // 8.85 mm
lcd_aa_w = 30.60;                 // ST7789V 2.0" active area width
lcd_aa_h = 40.80;                 // ST7789V 2.0" active area height
lcd_aa_cx = pcb_w / 2;            // 27.0 mm
lcd_aa_cy = lcd_y0 + 30.5;        // Active area center Y (MEASURE from bottom edge of LCD PCB!)
lcd_win_w = lcd_aa_w + 1.6;       // 32.2 mm clear window
lcd_win_h = lcd_aa_h + 1.6;       // 42.4 mm clear window
lcd_spacer = 2.5;                 // M2 spacer height under LCD PCB
lcd_module_t = 4.05;              // LCD PCB (1.6) + IPS glass (2.45)

// 4x Tactile switches (Hilitchi 6x6x5.0 mm kit) in one-handed 4-in-a-row directly under < > X OK
btn_xy = [
    [12.0, 44.0],  // SW1: < LEFT
    [22.0, 44.0],  // SW2: > RIGHT
    [32.0, 44.0],  // SW3: X REJECT
    [42.0, 44.0],  // SW4: OK APPROVE
];
btn_labels = ["<", ">", "X", "OK"];
sw_total_h = 5.0;  // Hilitchi 6x6x5.0mm switch under printed caps (or use 10mm bare switch!)

// WeAct STM32U585 on Back of Carrier PCB (USB-C dead-center at Y=0)
weact_w = 20.78;
weact_h = 52.81;
weact_hdr_h = 2.54;               // Standard 2.54mm male header plastic spacer height
weact_pcb_t = 1.50;
usbc_w = 9.0;
usbc_h = 3.25;

// ---------------- Enclosure shell geometry ----------------
wall = 2.2;                       // Side wall thickness
floor_t = 2.2;                    // Back face thickness (clear in 8001 resin, >=1.2mm lip above bevel under USB-C!)
roof_t = 1.8;                     // Front bezel thickness
pcb_gap = 0.4;                    // Radial clearance around PCB

inner_w = pcb_w + 2 * pcb_gap;    // 54.8 mm
inner_h = pcb_h + 2 * pcb_gap;    // 116.8 mm
outer_w = inner_w + 2 * wall;     // 59.2 mm
outer_h = inner_h + 2 * wall;     // 121.2 mm
outer_r = 5.4;                    // Smooth pocketable corner radius
bevel = 0.7;                      // Crisp perimeter chamfer (leaves >=1.23mm solid vertical wall below USB-C!)

// Vertical Z stackup (Z=0 = exterior of back shell, Z=total_z = exterior of front bezel)
back_cav = 8.8;                   // Clears WeAct (2.54 + 1.50 + 3.25 = 7.29mm) + OPTIGA/ATECC
front_cav = 6.8;                  // Clears LCD (2.50 spacer + 4.05 module = 6.55mm)
z_pcb_bot = floor_t + back_cav;   // 11.0 mm
z_pcb_top = z_pcb_bot + pcb_t;    // 12.6 mm
z_split = z_pcb_top;              // Shell seam right at top surface of Carrier PCB (clamps PCB cleanly!)
total_z = z_pcb_top + front_cav + roof_t;  // 21.2 mm

// USB-C cutout center Z (hanging below z_pcb_bot)
usbc_cz = z_pcb_bot - weact_hdr_h - weact_pcb_t - usbc_h / 2;  // 5.335 mm
usbc_cut_w = 13.8;                // Fits chunky braided USB-C cable overmolds
usbc_cut_h = 6.8;                 // Bottom edge at Z=1.935mm -> 1.235mm solid wall ABOVE 0.7mm bottom bevel (>1.0mm DFM min!)

// Screw & boss geometry (M2.5 x 14mm PAN-HEAD screws from back; tip ends at Z=16.2mm inside 18.1mm pilot -> 3.6mm engagement)
boss_od = 6.4;
screw_clear_d = 2.8;              // Clearance hole in back shell
screw_head_d = 5.5;               // Counterbore for 5.0mm DIN 7985 M2.5 pan head (+0.25mm radial SLA clearance)
screw_head_depth = 2.2;           // Flush counterbore for M2.5 pan head (<=2.0mm tall; do not use 2.5mm socket cap)
screw_tap_d = 2.15;               // Direct-tap pilot for M2.5 in SLA resin / PA12 (or 3.5 for heat-set insert)

// Interlocking lip between front and back shells
lip_h = 1.2;
lip_t = 0.9;
lip_tol = 0.22;

// Floating captive button cap dimensions (10.0mm button pitch -> 8.0mm flange clears neighbors by 2.0mm!)
cap_d = 6.0;                      // Visible button cap diameter
cap_hole_d = cap_d + 0.5;         // 6.5 mm front bezel hole (0.25mm radial clearance for resin)
cap_flange_d = 8.0;               // Internal retention flange (cannot fall out; 2.0mm gap between caps!)
cap_flange_t = 1.0;
cap_protrude = 0.9;               // Sticks 0.9mm proud of front bezel for crisp tactile feel
cap_total_h = (front_cav - sw_total_h) + roof_t + cap_protrude;  // 1.8 + 1.8 + 0.9 = 4.5 mm

// =============================================================================
// GEOMETRY HELPERS (origin = PCB bottom-left [0,0] in XY)
// =============================================================================
module rrect2d(w, h, r) {
    offset(r = r) offset(r = -r)
        square([w, h], center = false);
}

// Centered on PCB coordinates [0..pcb_w, 0..pcb_h]
module outer_shell_2d(inset = 0) {
    translate([-pcb_gap - wall + inset, -pcb_gap - wall + inset])
        rrect2d(outer_w - 2 * inset, outer_h - 2 * inset, max(0.5, outer_r - inset));
}

module inner_cavity_2d(inset = 0) {
    translate([-pcb_gap + inset, -pcb_gap + inset])
        rrect2d(inner_w - 2 * inset, inner_h - 2 * inset, max(0.5, pcb_r + pcb_gap - inset));
}

// Extruded body with clean top or bottom chamfer (0.01mm overlap avoids coplanar union seams!)
module beveled_slab(z0, z1, bev_bot = 0, bev_top = 0) {
    h = z1 - z0;
    translate([0, 0, z0]) {
        if (bev_bot > 0 && bev_top > 0) {
            hull() {
                linear_extrude(0.01) outer_shell_2d(bev_bot);
                translate([0, 0, bev_bot]) linear_extrude(0.01) outer_shell_2d(0);
            }
            translate([0, 0, bev_bot - 0.01]) linear_extrude(h - bev_bot - bev_top + 0.02) outer_shell_2d(0);
            hull() {
                translate([0, 0, h - bev_top]) linear_extrude(0.01) outer_shell_2d(0);
                translate([0, 0, h - 0.01]) linear_extrude(0.01) outer_shell_2d(bev_top);
            }
        } else if (bev_bot > 0) {
            hull() {
                linear_extrude(0.01) outer_shell_2d(bev_bot);
                translate([0, 0, bev_bot]) linear_extrude(0.01) outer_shell_2d(0);
            }
            translate([0, 0, bev_bot - 0.01]) linear_extrude(h - bev_bot + 0.01) outer_shell_2d(0);
        } else if (bev_top > 0) {
            linear_extrude(h - bev_top + 0.01) outer_shell_2d(0);
            hull() {
                translate([0, 0, h - bev_top]) linear_extrude(0.01) outer_shell_2d(0);
                translate([0, 0, h - 0.01]) linear_extrude(0.01) outer_shell_2d(bev_top);
            }
        } else {
            linear_extrude(h) outer_shell_2d(0);
        }
    }
}

module stadium_x(w, h, depth) {
    r = h / 2;
    rotate([90, 0, 0])
        linear_extrude(depth, center = true)
            hull() {
                translate([-(w/2 - r), 0]) circle(r = r);
                translate([ (w/2 - r), 0]) circle(r = r);
            }
}

// =============================================================================
// PART 1: BACK SHELL (Z = 0 .. z_split + lip_h)
// =============================================================================
module back_shell() {
    difference() {
        union() {
            // Outer shell body from Z=0 to Z=z_split
            beveled_slab(0, z_split, bev_bot = bevel, bev_top = 0);
            // Raised inner alignment lip along perimeter
            translate([0, 0, z_split - 0.1])
                linear_extrude(lip_h + 0.1)
                    difference() {
                        outer_shell_2d(wall - lip_t);
                        inner_cavity_2d(0);
                    }
        }
        // Hollow interior cavity from floor_t upward
        translate([0, 0, floor_t])
            linear_extrude(z_split + lip_h + 1)
                inner_cavity_2d(0);

        // Centered USB-C cutout on bottom wall (Y = -pcb_gap - wall; >=1.7mm solid resin floor below)
        translate([pcb_w / 2, -pcb_gap - wall / 2, usbc_cz])
            stadium_x(usbc_cut_w, usbc_cut_h, wall + 6);
    }

    // 4x Corner PCB support standoffs (rest Carrier PCB cleanly at z_pcb_bot = 11.0mm)
    difference() {
        union() {
            for (h = mount_holes) {
                translate([h[0], h[1], floor_t - 0.1])
                    cylinder(d = boss_od, h = back_cav + 0.1);
            }
        }
        // M2.5 screw clearance + counterbore from back exterior
        for (h = mount_holes) {
            translate([h[0], h[1], -0.5])
                cylinder(d = screw_clear_d, h = z_pcb_bot + 2);
            translate([h[0], h[1], -0.2])
                cylinder(d = screw_head_d, h = screw_head_depth + 0.2);
        }
    }

    // Re-cut screw holes through floor (since difference above was on bosses only)
}

module back_shell_final() {
    difference() {
        back_shell();
        for (h = mount_holes) {
            translate([h[0], h[1], -0.5])
                cylinder(d = screw_clear_d, h = floor_t + 2);
            translate([h[0], h[1], -0.2])
                cylinder(d = screw_head_d, h = screw_head_depth + 0.2);
        }
    }
}

// =============================================================================
// PART 2: FRONT SHELL / BEZEL (Z = z_split .. total_z)
// =============================================================================
module front_shell() {
    difference() {
        union() {
            // Outer front body with chamfered top bezel edge
            beveled_slab(z_split, total_z, bev_bot = 0, bev_top = bevel);
        }

        // Main interior cavity (stops roof_t below top face)
        translate([0, 0, z_split - 0.5])
            linear_extrude(front_cav + 0.5)
                inner_cavity_2d(0);

        // Recessed perimeter groove to accept back shell alignment lip
        translate([0, 0, z_split - 0.2])
            linear_extrude(lip_h + 0.4)
                outer_shell_2d(wall - lip_t - lip_tol);

        // Display window (2.0" ST7789V active area) with crisp 45° outward bevel!
        translate([lcd_aa_cx - lcd_win_w / 2, lcd_aa_cy - lcd_win_h / 2, total_z - roof_t - 1])
            linear_extrude(roof_t + 2)
                rrect2d(lcd_win_w, lcd_win_h, 1.0);
        // Outward 45° chamfer on top face of display window
        hull() {
            translate([lcd_aa_cx - lcd_win_w / 2, lcd_aa_cy - lcd_win_h / 2, total_z - 0.9])
                linear_extrude(0.01) rrect2d(lcd_win_w, lcd_win_h, 1.0);
            translate([lcd_aa_cx - (lcd_win_w + 1.8) / 2, lcd_aa_cy - (lcd_win_h + 1.8) / 2, total_z + 0.05])
                linear_extrude(0.01) rrect2d(lcd_win_w + 1.8, lcd_win_h + 1.8, 1.5);
        }

        // 4x Button cap holes
        for (p = btn_xy) {
            translate([p[0], p[1], total_z - roof_t - 1])
                cylinder(d = cap_hole_d, h = roof_t + 2);
        }

        // Subtle engraved legends directly below each button + IRONBOND wordmark in the palm grip area
        for (i = [0 : 3]) {
            p = btn_xy[i];
            translate([p[0], p[1] - 6.2, total_z - 0.45])
                linear_extrude(0.6)
                    text(btn_labels[i], size = 2.9, font = "DejaVu Sans:style=Bold",
                         halign = "center", valign = "center");
        }
        translate([pcb_w / 2, 22.0, total_z - 0.45])
            linear_extrude(0.6)
                text("IRONBOND", size = 3.8, font = "DejaVu Sans:style=Bold",
                     halign = "center", valign = "center");
        translate([pcb_w / 2, 16.5, total_z - 0.45])
            linear_extrude(0.6)
                text("v2", size = 2.4, font = "DejaVu Sans",
                     halign = "center", valign = "center");
    }

    // 4x Corner screw-bosses extending down from roof to clamp PCB at z_pcb_top (z_split)
    for (h = mount_holes) {
        difference() {
            translate([h[0], h[1], z_split])
                cylinder(d = boss_od, h = front_cav + 0.2);
            translate([h[0], h[1], z_split - 0.5])
                cylinder(d = screw_tap_d, h = front_cav - 0.8);
        }
    }
}

// =============================================================================
// PART 3: 4x CAPTIVE FLOATING BUTTON CAPS
// =============================================================================
module one_button_cap() {
    // Bottom retention flange (sits inside front bezel, presses directly on 6x6x5.0mm switch stem)
    cylinder(d = cap_flange_d, h = cap_flange_t);
    // Main plunger shaft + subtly domed top
    cylinder(d = cap_d, h = cap_total_h - 0.5);
    translate([0, 0, cap_total_h - 0.5])
        cylinder(d1 = cap_d, d2 = cap_d - 0.9, h = 0.5);
}

module button_caps_installed() {
    for (p = btn_xy) {
        translate([p[0], p[1], z_pcb_top + sw_total_h])
            one_button_cap();
    }
}

module button_caps_print_plate() {
    for (i = [0 : 3]) {
        translate([i * 11.0, 0, 0])
            one_button_cap();
    }
}

// =============================================================================
// VISUAL MOCKUP OF INTERNAL PCB & MODULES (for assembly / exploded renders only)
// =============================================================================
module internals_mockup() {
    // Matte-black Carrier PCB
    color([0.10, 0.12, 0.16])
        translate([0, 0, z_pcb_bot])
            linear_extrude(pcb_t) rrect2d(pcb_w, pcb_h, pcb_r);

    // Front: 2.0" ST7789V LCD PCB + IPS glass
    color([0.08, 0.25, 0.55])
        translate([lcd_x0, lcd_y0, z_pcb_top + lcd_spacer])
            cube([lcd_w, lcd_h, 1.6]);
    color([0.05, 0.05, 0.08])
        translate([lcd_x0 + 0.5, lcd_y0 + 6.0, z_pcb_top + lcd_spacer + 1.6])
            cube([lcd_w - 1.0, 51.8, 2.45]);
    color([0.12, 0.35, 0.78])  // Active screen glow
        translate([lcd_aa_cx - lcd_aa_w / 2, lcd_aa_cy - lcd_aa_h / 2, z_pcb_top + lcd_spacer + 4.06])
            cube([lcd_aa_w, lcd_aa_h, 0.05]);

    // Front: 4x Tactile switches
    for (p = btn_xy) {
        color([0.22, 0.22, 0.25])
            translate([p[0] - 3, p[1] - 3, z_pcb_top]) cube([6, 6, 3.4]);
        color([0.1, 0.1, 0.1])
            translate([p[0], p[1], z_pcb_top + 3.4]) cylinder(d = 3.5, h = 1.6);
    }

    // Back: WeAct STM32U585 + USB-C port
    color([0.12, 0.12, 0.14])
        translate([(pcb_w - weact_w) / 2, 0, z_pcb_bot - weact_hdr_h - weact_pcb_t])
            cube([weact_w, weact_h, weact_pcb_t]);
    color([0.75, 0.78, 0.82])  // USB-C metal shell
        translate([pcb_w / 2 - usbc_w / 2, 0.15, z_pcb_bot - weact_hdr_h - weact_pcb_t - usbc_h])
            cube([usbc_w, 7.9, usbc_h]);
    color([0.18, 0.18, 0.20])  // STM32U585 QFN chip
        translate([pcb_w / 2 - 3.5, 24.0, z_pcb_bot - weact_hdr_h - weact_pcb_t - 0.8])
            cube([7.0, 7.0, 0.8]);

    // Back: TROPIC01 Click Snap (green PCB)
    color([0.10, 0.52, 0.22])
        translate([(pcb_w - 17.02) / 2, 61.0, z_pcb_bot - 1.6 - 1.6])
            cube([17.02, 13.72, 1.6]);

    // Back: Adafruit OPTIGA Trust M (left) + ATECC608B (right)
    color([0.10, 0.10, 0.12])
        translate([0.80, 84.0, z_pcb_bot - 2.54 - 1.6])
            cube([25.40, 17.78, 1.6]);
    color([0.10, 0.10, 0.12])
        translate([27.80, 84.0, z_pcb_bot - 2.54 - 1.6])
            cube([25.40, 17.78, 1.6]);
}

// =============================================================================
// TOP-LEVEL DISPATCH
// =============================================================================
if (part == "front") {
    // Flip upside-down so front face sits flat on SLA/SLS print bed
    translate([0, 0, total_z]) rotate([180, 0, 0]) front_shell();
} else if (part == "back") {
    back_shell_final();
} else if (part == "caps") {
    button_caps_print_plate();
} else if (part == "exploded") {
    color([0.82, 0.90, 0.96, 0.45]) translate([0, 0, -18]) back_shell_final();
    if (show_internals) internals_mockup();
    color([0.22, 0.25, 0.30]) translate([0, 0, 16]) button_caps_installed();
    color([0.82, 0.90, 0.96, 0.45]) translate([0, 0, 26]) front_shell();
} else {
    // Full assembled view (draw opaque internals FIRST so OpenSCAD alpha-blends translucent 8001 resin cleanly!)
    if (show_internals) internals_mockup();
    color([0.20, 0.24, 0.30]) button_caps_installed();
    color([0.82, 0.90, 0.96, 0.40]) back_shell_final();
    color([0.82, 0.90, 0.96, 0.40]) front_shell();
}
