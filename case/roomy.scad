// clearsign roomy dev case: clear 3 mm acrylic box for the breadboard build.
//
//   part = "assembly"  3D view with the parts inside (preview)
//   part = "floor" | "lid" | "front" | "back" | "side"   2D outline for laser cutting
//   tools/export_case.sh writes DXF/SVG for every panel plus preview PNGs.
//
// Coordinates: x across, y front (USB-C, -y) to back (+y), z up. Units: mm.
// Every value marked MEASURE is an estimate until the real part is measured.

part = "assembly";
explode = 0;
show_lid = true;      // assembly only          // assembly only: spread the panels apart (mm)
show_parts = true;    // assembly only: draw the boards inside

// ---------------- material ----------------
t = 3.0;              // acrylic sheet (SendCutSend lists clear acrylic at 0.118" = 3.0 mm)
fit = 0.2;            // extra clearance on notches and tab slots
tab_len = 12;

// ---------------- what goes inside ----------------
bb = [34.5, 45, 9.5];          // ELEGOO 170-point mini breadboard (x, y, z)
bb_rows_margin = 2.18;         // breadboard end to first row of holes
u585 = [20.78, 52.81, 1.5];    // WeAct STM32U585 core board
u585_pin1 = 1.40;              // USB end to pin 1
usb = [8.94, 7.9, 3.25];       // USB-C receptacle on the U585
header_plastic = 2.5;          // a board on male headers sits this high above the breadboard

post_r = 3.2;                  // M3 hex standoff, 5.5 mm across flats (circumradius 3.18)
in_h = 30;                     // inside height = standoff length (M3 x 30 mm, female-female)

// Breadboard grid: 2 x 2, pushed to the front so the USB-C ends up near the wall.
grid = [2 * bb[0], 2 * bb[1]];
front_gap = 0.2;               // breadboards to front wall

// Interior box, derived so the corner posts clear the breadboards.
X1 = grid[0] / 2 + 2 * post_r + 0.3;          // inner half-width
Y0 = -grid[1] / 2 - 4;                        // inner front face
grid_y0 = Y0 + front_gap;                     // breadboard front edge
Y1 = grid_y0 + grid[1] + 2 * post_r + 0.3;    // inner back face

post_xy = [for (sx = [-1, 1]) for (p = [[0, Y0 + post_r + 0.2], [0, Y1 - post_r - 0.2]])
           [sx * (X1 - post_r - 0.2), p[1]]];

// Outside of the box: walls flush with the floor and lid edges (box joints).
OX = X1 + t;
OY0 = Y0 - t;
OY1 = Y1 + t;
H = in_h + 2 * t;

// U585 across the two left breadboards, pin 1 in the first row, USB-C facing the front wall.
u585_x = -bb[0] / 2;                                   // centered on the left column's channel
u585_y0 = grid_y0 + bb_rows_margin - u585_pin1;        // USB end of the board
u585_z = t + bb[2] + header_plastic;
usb_center = [u585_x, u585_z + u585[2] + usb[2] / 2];  // x, z
usb_hole = [13.5, 8];          // room for the cable's overmold, not just the receptacle

// ---------------- lid side: screen and buttons ----------------
// AITRIP 2.0" ST7789 module. MEASURE: outline and hole positions are photo estimates.
scr = [36.3, 61.7, 1.6];
scr_glass = [36.0, 51.8, 2.45];
scr_hole_from_side = 4.2;      // MEASURE
scr_hole_from_end = 1.7;       // MEASURE
scr_hole_d = 2.4;              // M2 clearance
scr_spacer = 2.5;              // M2 spacer so the glass sits right under the lid
plug_room = 16;                // right-angle header + Dupont plugs toward the back wall
scr_y1 = Y1 - plug_room;       // header end of the module
scr_cy = scr_y1 - scr[1] / 2;

// Buttons on a 3 x 7 cm perfboard (ELEGOO kit) hanging under the lid.
strip = [70, 30, 1.6];
strip_hole_inset = 2.5;        // MEASURE: kit boards have corner mounting holes
// Far enough back that the strip's standoffs clear the front corner posts.
strip_cy = Y0 + post_r + 0.2 + sqrt(pow(2 * post_r + 0.4, 2) - pow((X1 - post_r - 0.2) - (strip[0] / 2 - strip_hole_inset), 2)) + strip[1] / 2 - strip_hole_inset;
strip_hole_d = 3.4;            // M3 clearance
strip_standoff = 8;            // M3 x 8 mm: clears the screen's M2 nuts under the strip
btn_y = strip_cy - 4;
btn_xs = [-15, -5, 5, 15];
btn_hole_d = 4.2;              // 6 x 6 tall tactile switch, round 3.5 mm stem
btn_height = 13;               // Hilitchi kit 13 mm: stem about 2 mm above the lid

post_hole_d = 3.4;

$fn = 48;

// ======================================================================
// 2D panels
// ======================================================================

// Tab positions along a wall of length len (two tabs, at the quarter points).
function tab_us(len) = [len / 4, 3 * len / 4];

module wall_2d(len, holes = []) {
    difference() {
        union() {
            square([len, in_h]);
            for (u = tab_us(len)) {
                translate([u - tab_len / 2, -t]) square([tab_len, t]);
                translate([u - tab_len / 2, in_h]) square([tab_len, t]);
            }
        }
        for (h = holes) translate([h[0], h[1]]) rounded_rect(h[2], h[3], 2);
    }
}

module rounded_rect(w, h, r) {
    offset(r) square([w - 2 * r, h - 2 * r], center = true);
}

// Notches in the floor/lid edge where each wall's tabs drop in.
module plate_notches() {
    lw = 2 * OX;                 // front/back walls run the full width
    ls = Y1 - Y0;                // side walls fit between them
    for (u = tab_us(lw)) {
        translate([-OX + u - (tab_len + fit) / 2, OY0 - 1]) square([tab_len + fit, t + 1 + fit]);
        translate([-OX + u - (tab_len + fit) / 2, Y1 - fit]) square([tab_len + fit, t + 1 + fit]);
    }
    for (u = tab_us(ls)) for (sx = [-1, 1])
        translate([sx > 0 ? X1 - fit : -OX - 1, Y0 + u - (tab_len + fit) / 2]) square([t + 1 + fit, tab_len + fit]);
}

module plate_2d() {
    difference() {
        translate([-OX, OY0]) square([2 * OX, OY1 - OY0]);
        plate_notches();
        for (p = post_xy) translate(p) circle(d = post_hole_d);
    }
}

function scr_holes() = [for (sx = [-1, 1]) for (sy = [-1, 1])
    [sx * (scr[0] / 2 - scr_hole_from_side), scr_cy + sy * (scr[1] / 2 - scr_hole_from_end)]];
function strip_holes() = [for (sx = [-1, 1]) for (sy = [-1, 1])
    [sx * (strip[0] / 2 - strip_hole_inset), strip_cy + sy * (strip[1] / 2 - strip_hole_inset)]];

module lid_2d() {
    difference() {
        plate_2d();
        for (x = btn_xs) translate([x, btn_y]) circle(d = btn_hole_d);
        for (p = scr_holes()) translate(p) circle(d = scr_hole_d);
        for (p = strip_holes()) translate(p) circle(d = strip_hole_d);
    }
}

module front_2d() {
    // Wall-local: u along x from -OX, v up from the floor top.
    wall_2d(2 * OX, [[usb_center[0] + OX, usb_center[1] - t, usb_hole[0], usb_hole[1]]]);
}

// ======================================================================
// 3D assembly
// ======================================================================

module acrylic() { color([0.80, 0.93, 1.0, 0.28]) children(); }

module wall_3d() { rotate([90, 0, 0]) linear_extrude(t) children(); }

module assembly() {
    e = explode;
    // Opaque parts first: OpenSCAD's preview only shows them through acrylic drawn afterwards.
    if (show_parts) parts();
    for (p = post_xy) {
        color("goldenrod") translate([p[0], p[1], t]) cylinder(r = post_r, h = in_h, $fn = 6);
        color("silver") {
            if (show_lid) translate([p[0], p[1], H + e]) cylinder(d = 5.5, h = 1.6);
            translate([p[0], p[1], -1.6 - e]) cylinder(d = 5.5, h = 1.6);
        }
    }
    acrylic() {
        translate([0, 0, -e]) linear_extrude(t) plate_2d();
        if (show_lid) translate([0, 0, t + in_h + e]) linear_extrude(t) lid_2d();
        // front wall: outer face at OY0
        translate([-OX, Y0 - e, t]) wall_3d() front_2d();
        // back wall
        translate([-OX, OY1 + e, t]) wall_3d() wall_2d(2 * OX);
        // side walls between the front and back walls
        for (sx = [-1, 1])
            translate([sx * (X1 + (sx > 0 ? 0 : t)) + sx * e, Y0, t])
                rotate([0, 0, 90]) rotate([90, 0, 0]) linear_extrude(t) wall_2d(Y1 - Y0);
    }
}

// The lid flipped over: what hangs under it (screen, button strip).
module lid_underside() {
    rotate([180, 0, 0]) translate([0, 0, -(t + in_h)]) {
        lid_parts(0);
        acrylic() translate([0, 0, t + in_h]) linear_extrude(t) lid_2d();
    }
}

module parts() {
    e = explode;
    // breadboards: blue (U585), red (TROPIC01), green (ATECC608 + buttons)
    for (sx = [-1, 1]) for (sy = [0, 1])
        color(sx < 0 ? "royalblue" : (sy == 1 ? "firebrick" : "seagreen"))
            translate([sx > 0 ? 0 : -bb[0], grid_y0 + sy * bb[1], t]) cube(bb);
    // U585 + USB-C
    color([0.12, 0.12, 0.14]) translate([u585_x - u585[0] / 2, u585_y0, u585_z]) cube(u585);
    color("silver") translate([usb_center[0] - usb[0] / 2, u585_y0 + 0.15, u585_z + u585[2]]) cube(usb);
    // TROPIC01 Click (full board, on the red breadboard) and ATECC608 (green)
    color([0.24, 0.26, 0.29]) translate([bb[0] / 2 - 25.4 / 2, grid_y0 + bb[1] + 1, t + bb[2] + 2.54]) cube([25.4, 42.93, 1.6]);
    color([0.17, 0.18, 0.2]) translate([bb[0] / 2 - 17.78 / 2, grid_y0 + 10, t + bb[2] + header_plastic]) cube([17.78, 25.4, 1.6]);
    if (show_lid) lid_parts(e);
}

module lid_parts(e) {
    // screen module on M2 spacers, button strip on M3 standoffs
    lid_under = t + in_h + e;
    color("mediumblue") translate([-scr[0] / 2, scr_cy - scr[1] / 2, lid_under - scr_spacer - scr[2]]) cube(scr);
    color([0.05, 0.05, 0.07]) translate([-scr_glass[0] / 2, scr_cy - scr[1] / 2 + 4.66, lid_under - scr_glass[2]]) cube(scr_glass);
    for (p = scr_holes()) color("goldenrod") translate([p[0], p[1], lid_under - scr_spacer]) cylinder(d = 3.5, h = scr_spacer, $fn = 6);
    color("darkgreen") translate([-strip[0] / 2, strip_cy - strip[1] / 2, lid_under - strip_standoff - strip[2]]) cube(strip);
    for (p = strip_holes()) color("goldenrod") translate([p[0], p[1], lid_under - strip_standoff]) cylinder(r = post_r - 0.4, h = strip_standoff, $fn = 6);
    for (x = btn_xs) {
        bz = lid_under - strip_standoff;
        color([0.1, 0.1, 0.1]) translate([x - 3, btn_y - 3, bz]) cube([6, 6, 3.4]);
        color("lightgray") translate([x, btn_y, bz]) cylinder(d = 3.5, h = btn_height);
    }
}

// ======================================================================
if (part == "assembly") assembly();
else if (part == "lid_underside") lid_underside();
else if (part == "floor") plate_2d();
else if (part == "lid") lid_2d();
else if (part == "front") front_2d();
else if (part == "back") wall_2d(2 * OX);
else if (part == "side") wall_2d(Y1 - Y0);

echo(str("CASE outside: ", 2 * OX, " x ", OY1 - OY0, " x ", H, " mm (without screw heads)"));
echo(str("CASE inside: ", 2 * X1, " x ", Y1 - Y0, " x ", in_h, " mm"));
echo(str("USB-C hole center: x=", usb_center[0], " z=", usb_center[1], "; receptacle face is ",
         u585_y0 + 0.15 - Y0, " mm behind the wall's inner face"));
echo(str("Button stem above lid: ", btn_height - strip_standoff - t, " mm"));
