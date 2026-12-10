// =============================================================================
// Ironbond v2.1 — Roomy Zero-Calipers 3D-Printable Enclosure (Parametric OpenSCAD)
// =============================================================================
// Designed for JLC3DP 8001 Translucent Resin (SLA, inspectable tamper-evident
// internals!) or MJF PA12 Matte Nylon — with generous tolerances, thick walls,
// gusseted corner bosses, captive M2.5 hex nut pockets (zero tapping!), and
// sprue-linked anti-rattle button caps.
//
// Matches hardware/v2/generate_v2.py (64.0 x 128.0 x 1.6 mm Carrier PCB):
//   - Front (+Z): 2.0" ST7789V IPS LCD (oversized zero-calipers window + deep
//                 8.6mm cavity) + 4x 6x6x5.0mm tactile buttons (12mm pitch)
//   - Back  (-Z): WeAct STM32U585 (USB-C dead-center bottom), FULL UNSNAPPED
//                 Mikroe Secure TROPIC Click (MIKROE-6559), Adafruit OPTIGA
//                 Trust M (4351), Adafruit ATECC608B (4314)
//   - Fasteners : 4x M2.5 x 20mm (or 22mm) pan-head screws from back into
//                 captive M2.5 steel hex nuts slid into front corner slots
//
// (The earlier ultra-compact 54x116 mm Click-Snap design is preserved in
// case/v2-compact/ and hardware/v2-compact/.)
//
// Usage:
//   openscad -D 'part="front"' -o ironbond-v2-front-shell.stl ironbond_v2.scad
//   openscad -D 'part="back"'  -o ironbond-v2-back-shell.stl  ironbond_v2.scad
//   openscad -D 'part="caps"'  -o ironbond-v2-button-caps.stl ironbond_v2.scad
// =============================================================================

$fn = 48;

// Select export part: "assembly" | "exploded" | "front" | "back" | "caps"
part = "assembly";
show_internals = true;

// ---------------- PCB & module dimensions (sync with hardware/v2/generate_v2.py) ----------------
pcb_w = 64.0;
pcb_h = 128.0;
pcb_t = 1.6;
pcb_r = 4.0;
hole_inset = 4.5;

// 4 corner M2.5 mounting holes (origin = PCB bottom-left corner; 55.0 x 119.0 mm pattern)
mount_holes = [
    [hole_inset,          hole_inset],
    [pcb_w - hole_inset,  hole_inset],
    [hole_inset,          pcb_h - hole_inset],
    [pcb_w - hole_inset,  pcb_h - hole_inset],
];

// 2.0" ST7789V LCD module (oversized window + deep front cavity -> zero caliper measurements needed!)
lcd_w = 36.3;
lcd_h = 61.7;
lcd_hdr_y = 56.00;
lcd_y0 = lcd_hdr_y - 2.54;        // 53.46 mm
lcd_x0 = (pcb_w - lcd_w) / 2;     // 13.85 mm
lcd_aa_w = 30.60;                 // ST7789V 2.0" active area width
lcd_aa_h = 40.80;                 // ST7789V 2.0" active area height
lcd_aa_cx = pcb_w / 2;            // 32.0 mm
lcd_aa_cy = lcd_hdr_y + 27.0;     // 83.0 mm (photo-verified ~26.9mm above header row!)
lcd_win_w = 34.0;                 // +1.7mm extra margin per side around active area
lcd_win_h = 45.4;                 // +2.3mm extra margin top & bottom around active area
lcd_spacer = 3.0;                 // Foam pad / 2.54-3.0mm header spacer under LCD PCB
lcd_module_t = 4.55;              // Worst-case LCD PCB (1.6) + foam tape (0.5) + IPS glass (2.45)

// 4x Tactile switches (Hilitchi 6x6x5.0 mm kit) in one-handed 4-in-a-row directly under < > X OK
btn_xy = [
    [14.0, 44.0],  // SW1: < LEFT
    [26.0, 44.0],  // SW2: > RIGHT
    [38.0, 44.0],  // SW3: X REJECT
    [50.0, 44.0],  // SW4: OK APPROVE
];
btn_labels = ["<", ">", "X", "OK"];
sw_total_h = 5.0;  // Hilitchi 6x6x5.0mm switch under printed caps

// WeAct STM32U585 on Back of Carrier PCB (USB-C dead-center at Y=0)
weact_w = 20.78;
weact_h = 52.81;
weact_hdr_h = 2.54;               // Standard 2.54mm male header plastic spacer height
weact_pcb_t = 1.50;
usbc_w = 9.0;
usbc_h = 3.25;

// ---------------- Enclosure shell geometry (chunky, JLC3DP-safe >= 1.4mm everywhere!) ----------------
wall = 3.0;                       // Thick rugged side walls (gives 1.4mm lip + 1.4mm outer skirt!)
floor_t = 3.0;                    // Solid back face thickness
roof_t = 2.2;                     // Rigid front bezel + longer button-cap guide bore
pcb_gap = 0.6;                    // Extra generous radial drop-in clearance around PCB

inner_w = pcb_w + 2 * pcb_gap;    // 65.2 mm
inner_h = pcb_h + 2 * pcb_gap;    // 129.2 mm
outer_w = inner_w + 2 * wall;     // 71.2 mm
outer_h = inner_h + 2 * wall;     // 135.2 mm
outer_r = 7.0;                    // Smooth ergonomic corner radius
bevel = 0.9;                      // Crisp perimeter chamfer

// Vertical Z stackup (Z=0 = exterior of back shell, Z=total_z = exterior of front bezel)
back_cav = 12.8;                  // Clears WeAct + unclipped pins + full MIKROE-6559 + even straight SWD header!
front_cav = 8.6;                  // Clears LCD (3.0 spacer + 4.55 module = 7.55mm -> >1.0mm air gap above glass!)
z_pcb_bot = floor_t + back_cav;   // 15.8 mm
z_pcb_top = z_pcb_bot + pcb_t;    // 17.4 mm
z_split = z_pcb_top;              // Shell seam right at top surface of Carrier PCB
total_z = z_pcb_top + front_cav + roof_t;  // 28.2 mm

// USB-C cutout center Z (hanging below z_pcb_bot; bottom edge = 5.835mm >> floor_t = 3.0mm!)
usbc_cz = z_pcb_bot - weact_hdr_h - weact_pcb_t - usbc_h / 2;  // 10.135 mm
usbc_cut_w = 16.0;                // Fits literally any chunky braided USB-C cable overmold
usbc_cut_h = 8.6;                 // Rounded-rect (r=2.2mm), clears interior floor by +2.835mm!
usbc_cut_r = 2.2;

// Screw, gusseted boss & captive M2.5 hex nut pocket geometry
// Standard M2.5 x 20mm pan-head (DIN 7985, head <=2.0mm) screw from back -> full engagement in steel M2.5 nut!
boss_od = 8.4;                    // Matches 4.2mm keepout radius on Carrier PCB; fused solid into corner walls!
screw_clear_d = 2.9;              // Generous M2.5 clearance hole through back & front bosses
screw_head_d = 5.6;               // Flush counterbore for DIN 7985 M2.5 pan-head (Ø5.0mm, height <=2.0mm)
screw_head_depth = 2.2;           // Flush counterbore; >13.6mm solid boss + wall gussets above it!
nut_af = 5.40;                    // M2.5 DIN 934 hex nut AF=5.0mm (+0.40mm SLA/MJF fit; AC=5.77mm locks rotation!)
nut_h = 2.40;                     // M2.5 nut height=2.0mm (+0.40mm axial fit)
nut_z0 = z_split + 2.2;           // 19.6mm (2.2mm solid clamping shelf below nut; 20mm screw tip reaches 22.2mm!)
screw_bore_top = z_split + 8.0;   // 25.4mm (2.8mm solid roof above; 3.2mm headroom for 20mm screw!)

// Interlocking lip between front and back shells (both lip & outer skirt = 1.40mm >= 1.2mm DFM min!)
lip_h = 1.6;
lip_t = 1.40;
lip_tol = 0.20;

// Anti-rattle captive floating button caps (12.0mm pitch -> 9.4mm flange clears neighbors by 2.6mm!)
cap_d = 6.6;                      // Comfortable visible button diameter
cap_hole_d = cap_d + 0.8;         // 7.4 mm front bezel hole (0.40mm radial clearance -> zero SLA/MJF binding!)
cap_flange_d = 9.4;               // Internal retention flange (cannot fall out; 2.6mm gap between caps!)
cap_flange_t = 1.50;              // Thick flange (>= 1.2mm DFM min!)
cap_play = 0.25;                  // Crisp 0.25mm axial clearance (no rattle, survives ±0.2mm print tolerance!)
cap_stem_collar_d = 6.4;          // Thick 1.275mm collar wall ((6.4 - 3.85)/2) >= 1.2mm DFM min!
cap_stem_pocket_d = 3.85;         // Centers cleanly over Ø3.5mm switch actuator stem
cap_stem_pocket_h = 0.50;         // Shallow centering recess
cap_protrude = 1.10;              // Sticks 1.1mm proud of front bezel for crisp thumb feel
// Derived heights (from switch stem top z_pcb_top + sw_total_h = 22.40mm):
cap_under_space = front_cav - sw_total_h;  // 3.60 mm
cap_collar_h = cap_under_space - cap_play - cap_flange_t;  // 1.85 mm (above stem top)
cap_shaft_top = cap_under_space + roof_t + cap_protrude;   // 6.90 mm above stem top
// In print-plate coordinates (Z=0 = bottom rim of stem centering collar):
cap_z_stem_top = cap_stem_pocket_h;                        // 0.50 mm
cap_print_total_h = cap_z_stem_top + cap_shaft_top;        // 7.40 mm

// =============================================================================
// GEOMETRY HELPERS (origin = PCB bottom-left [0,0] in XY)
// =============================================================================
module rrect2d(w, h, r) {
    offset(r = r) offset(r = -r)
        square([w, h], center = false);
}

module outer_shell_2d(inset = 0) {
    translate([-pcb_gap - wall + inset, -pcb_gap - wall + inset])
        rrect2d(outer_w - 2 * inset, outer_h - 2 * inset, max(0.5, outer_r - inset));
}

module inner_cavity_2d(inset = 0) {
    translate([-pcb_gap + inset, -pcb_gap + inset])
        rrect2d(inner_w - 2 * inset, inner_h - 2 * inset, max(0.5, pcb_r + pcb_gap - inset));
}

// 2D gusseted corner pier fusing each Ø8.4mm corner boss solidly into BOTH adjacent side walls,
// with a squared inward face so the side-entry M2.5 nut slot keeps uniform >=1.5mm walls (no feather-edge!).
module corner_pier_2d(h) {
    sx = (h[0] < pcb_w / 2) ? -1 : 1;
    sy = (h[1] < pcb_h / 2) ? -1 : 1;
    inward = -sx;
    wx = (sx < 0) ? (-pcb_gap - wall / 2) : (pcb_w + pcb_gap + wall / 2);
    wy = (sy < 0) ? (-pcb_gap - wall / 2) : (pcb_h + pcb_gap + wall / 2);
    u_w = nut_af + 3.2;  // 8.60mm -> >=1.60mm uniform wall on both sides of 5.40mm nut slot!
    intersection() {
        outer_shell_2d(0.4);
        hull() {
            translate([h[0], h[1]]) circle(d = boss_od);
            translate([h[0] + (inward > 0 ? 0 : -4.2), h[1] - u_w / 2]) square([4.2, u_w]);
            translate([wx, h[1]]) circle(d = boss_od * 0.85);
            translate([h[0], wy]) circle(d = boss_od * 0.85);
            translate([wx, wy]) circle(r = 1.5);
        }
    }
}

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

// Rounded-rectangle USB-C cutout through bottom wall (preserves full corners for thick cable overmolds!)
module usbc_cutout_3d(w, h, r, depth) {
    rotate([90, 0, 0])
        linear_extrude(depth, center = true)
            translate([-w / 2, -h / 2])
                rrect2d(w, h, r);
}

// =============================================================================
// PART 1: BACK SHELL (Z = 0 .. z_split + lip_h)
// =============================================================================
module back_shell_final() {
    difference() {
        union() {
            // Outer shell body (hollowed interior from floor_t upward)
            difference() {
                union() {
                    beveled_slab(0, z_split, bev_bot = bevel, bev_top = 0);
                    // Thick 1.40mm perimeter alignment lip (interior hollowed cleanly below)
                    translate([0, 0, z_split - 0.1])
                        linear_extrude(lip_h + 0.1)
                            outer_shell_2d(wall - lip_t);
                }
                translate([0, 0, floor_t])
                    linear_extrude(z_split + lip_h + 1)
                        inner_cavity_2d(0);
            }

            // 4x Indestructible gusseted corner PCB support piers (fused solid from inside floor_t to z_pcb_bot!)
            for (h = mount_holes) {
                translate([0, 0, bevel + 0.2])
                    linear_extrude(z_pcb_bot - bevel - 0.2)
                        corner_pier_2d(h);
            }
        }

        // Generous rounded-rect USB-C cutout on bottom wall (Z = 5.835..14.435, +2.835mm above floor!)
        translate([pcb_w / 2, -pcb_gap - wall / 2, usbc_cz])
            usbc_cutout_3d(usbc_cut_w, usbc_cut_h, usbc_cut_r, wall + 1.2);

        // 4x M2.5 screw clearance holes & recessed pan-head counterbores (>13.6mm solid resin above!)
        for (h = mount_holes) {
            translate([h[0], h[1], -0.5])
                cylinder(d = screw_clear_d, h = z_pcb_bot + 2);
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
            // Outer front shell body (hollowed interior)
            difference() {
                beveled_slab(z_split, total_z, bev_bot = 0, bev_top = bevel);
                translate([0, 0, z_split - 0.5])
                    linear_extrude(front_cav + 0.5)
                        inner_cavity_2d(0);
            }

            // 4x Gusseted corner piers extending down from roof to clamp PCB at z_split (17.4mm)
            for (h = mount_holes) {
                translate([0, 0, z_split])
                    linear_extrude(front_cav + 0.2)
                        corner_pier_2d(h);
            }
        }

        // Recessed perimeter groove ring cut AFTER unioning corner piers so piers NEVER block the back lip!
        // Clears lip [outer_shell(1.6)..inner_cavity(0)] by +0.20mm radially & +0.20mm axially all around,
        // while corner piers inside inner_cavity(0.20) (X>= -0.4mm) still clamp the PCB cleanly at Z=17.4mm!
        translate([0, 0, z_split - 0.2])
            linear_extrude(lip_h + 0.4)
                difference() {
                    outer_shell_2d(wall - lip_t - lip_tol);
                    inner_cavity_2d(lip_tol);
                }

        // Oversized zero-calipers display window with crisp 45° outward bevel
        translate([lcd_aa_cx - lcd_win_w / 2, lcd_aa_cy - lcd_win_h / 2, total_z - roof_t - 1])
            linear_extrude(roof_t + 2)
                rrect2d(lcd_win_w, lcd_win_h, 1.4);
        hull() {
            translate([lcd_aa_cx - lcd_win_w / 2, lcd_aa_cy - lcd_win_h / 2, total_z - 1.0])
                linear_extrude(0.01) rrect2d(lcd_win_w, lcd_win_h, 1.4);
            translate([lcd_aa_cx - (lcd_win_w + 2.0) / 2, lcd_aa_cy - (lcd_win_h + 2.0) / 2, total_z + 0.05])
                linear_extrude(0.01) rrect2d(lcd_win_w + 2.0, lcd_win_h + 2.0, 2.0);
        }

        // 4x Roomy button cap bores (0.40mm radial clearance)
        for (p = btn_xy) {
            translate([p[0], p[1], total_z - roof_t - 1])
                cylinder(d = cap_hole_d, h = roof_t + 2);
        }

        // 4x M2.5 through-bores + inward-opening captive M2.5 hex nut pockets (zero tapping!)
        for (h = mount_holes) {
            // Clearance bore stopping cleanly 2.8mm below front bezel exterior (3.2mm headroom for M2.5x20!)
            translate([h[0], h[1], z_split - 0.5])
                cylinder(d = screw_clear_d, h = (screw_bore_top - z_split) + 0.5);

            // Side-entry captive hex nut slot opening horizontally inward toward pcb_w/2
            inward = (h[0] < pcb_w / 2) ? 1 : -1;
            translate([h[0], h[1], nut_z0]) {
                // Hexagonal anti-rotation pocket (flats parallel to X so slot entry matches AF!)
                cylinder(d = nut_af / cos(30), h = nut_h, $fn = 6);
                // Side-entry channel (width = nut_af) sliding nut cleanly into pocket from cavity interior
                translate([inward > 0 ? 0 : -8.5, -nut_af / 2, 0])
                    cube([8.5, nut_af, nut_h]);
            }
        }

        // Clean engraved button legends + IRONBOND wordmark
        for (i = [0 : 3]) {
            p = btn_xy[i];
            translate([p[0], p[1] - 6.8, total_z - 0.5])
                linear_extrude(0.7)
                    text(btn_labels[i], size = 3.1, font = "DejaVu Sans:style=Bold",
                         halign = "center", valign = "center");
        }
        translate([pcb_w / 2, 23.0, total_z - 0.5])
            linear_extrude(0.7)
                text("IRONBOND", size = 4.2, font = "DejaVu Sans:style=Bold",
                     halign = "center", valign = "center");
        translate([pcb_w / 2, 16.5, total_z - 0.5])
            linear_extrude(0.7)
                text("v2", size = 2.6, font = "DejaVu Sans",
                     halign = "center", valign = "center");
    }
}

// =============================================================================
// PART 3: 4x ANTI-RATTLE CAPTIVE BUTTON CAPS (SPRUE-LINKED SINGLE BODY!)
// =============================================================================
// Local origin Z=0 is bottom rim of stem-centering collar (0.5mm below switch stem top).
module one_button_cap() {
    bevel_h = (cap_flange_d - cap_stem_collar_d) / 2;  // 1.50mm -> 45° support-free SLA overhang!
    z_flange_bot = cap_z_stem_top + cap_collar_h;      // 2.35mm
    difference() {
        union() {
            // Thick-walled (1.275mm) underside stem collar resting squarely on 5.0mm switch stem
            cylinder(d = cap_stem_collar_d, h = z_flange_bot - bevel_h + 0.05);
            // Smooth 45° conical transition from Ø6.4mm collar -> Ø9.4mm flange (100% support-free in SLA & MJF!)
            translate([0, 0, z_flange_bot - bevel_h])
                cylinder(d1 = cap_stem_collar_d, d2 = cap_flange_d, h = bevel_h + 0.05);
            // Thick 1.50mm internal retention flange (0.25mm axial play below roof!)
            translate([0, 0, z_flange_bot])
                cylinder(d = cap_flange_d, h = cap_flange_t);
            // Main plunger shaft + subtly chamfered top face
            translate([0, 0, z_flange_bot])
                cylinder(d = cap_d, h = cap_shaft_top - cap_collar_h - 0.5);
            translate([0, 0, cap_print_total_h - 0.5])
                cylinder(d1 = cap_d, d2 = cap_d - 0.9, h = 0.5);
        }
        // Centering recess for Ø3.5mm tactile switch stem
        translate([0, 0, -0.05])
            cylinder(d = cap_stem_pocket_d, h = cap_stem_pocket_h + 0.05);
    }
}

module button_caps_installed() {
    for (p = btn_xy) {
        translate([p[0], p[1], z_pcb_top + sw_total_h - cap_z_stem_top])
            one_button_cap();
    }
}

module button_caps_print_plate() {
    pitch = 12.5;
    union() {
        for (i = [0 : 3]) {
            translate([i * pitch, 0, 0])
                one_button_cap();
            // Low snip-off gate tab from sprue runner to each Ø6.4mm cap collar (ample flush-cutter clearance!)
            translate([i * pitch - 0.8, -6.5, 0])
                cube([1.6, 4.0, 0.85]);
        }
        // Continuous sacrificial sprue runner -> exports as 1 single closed manifold STL shell!
        translate([-1.5, -8.2, 0])
            cube([3 * pitch + 3.0, 2.0, 1.2]);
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
            cube([lcd_w - 1.0, 51.8, 2.95]);
    color([0.12, 0.35, 0.78])  // Active screen glow
        translate([lcd_aa_cx - lcd_aa_w / 2, lcd_aa_cy - lcd_aa_h / 2, z_pcb_top + lcd_spacer + 4.56])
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

    // Back: FULL UNSNAPPED Mikroe Secure TROPIC Click (green PCB, 42.93 x 25.40 mm)
    color([0.10, 0.52, 0.22])
        translate([(pcb_w - 42.93) / 2, 61.50, z_pcb_bot - 2.54 - 1.59])
            cube([42.93, 25.40, 1.59]);

    // Back: Adafruit OPTIGA Trust M (Front-left) + ATECC608B (Front-right)
    color([0.10, 0.10, 0.12])
        translate([4.60, 91.50, z_pcb_bot - 2.54 - 1.6])
            cube([25.40, 17.78, 1.6]);
    color([0.10, 0.10, 0.12])
        translate([34.00, 91.50, z_pcb_bot - 2.54 - 1.6])
            cube([25.40, 17.78, 1.6]);
}

// =============================================================================
// TOP-LEVEL DISPATCH
// =============================================================================
if (part == "front") {
    // Flip upside-down so front bezel sits flat on SLA/SLS print bed
    translate([0, 0, total_z]) rotate([180, 0, 0]) front_shell();
} else if (part == "back") {
    back_shell_final();
} else if (part == "caps") {
    button_caps_print_plate();
} else if (part == "exploded") {
    color([0.82, 0.90, 0.96, 0.45]) translate([0, 0, -22]) back_shell_final();
    if (show_internals) internals_mockup();
    color([0.22, 0.25, 0.30]) translate([0, 0, 18]) button_caps_installed();
    color([0.82, 0.90, 0.96, 0.45]) translate([0, 0, 32]) front_shell();
} else {
    if (show_internals) internals_mockup();
    color([0.20, 0.24, 0.30]) button_caps_installed();
    color([0.82, 0.90, 0.96, 0.40]) back_shell_final();
    color([0.82, 0.90, 0.96, 0.40]) front_shell();
}
