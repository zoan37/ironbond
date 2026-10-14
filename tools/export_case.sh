#!/bin/sh
# Export the roomy case: one DXF + SVG per panel (upload these to the laser cutter)
# and preview PNGs. Output goes to case/out/.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
scad=$root/case/roomy.scad
out=$root/case/out
mkdir -p "$out"
for p in floor lid front back side; do
    openscad -q -D "part=\"$p\"" -o "$out/$p.dxf" "$scad"
    openscad -q -D "part=\"$p\"" -o "$out/$p.svg" "$scad"
done
openscad -q --imgsize=1400,1000 --colorscheme=Tomorrow --viewall --autocenter \
    --camera=0,0,0,55,0,25,0 -o "$out/assembly.png" "$scad"
openscad -q --imgsize=1400,1000 --colorscheme=Tomorrow --viewall --autocenter \
    --camera=0,0,0,60,0,35,0 -D explode=14 -o "$out/exploded.png" "$scad"
openscad -q --imgsize=1400,1000 --colorscheme=Tomorrow --viewall --autocenter \
    --camera=0,0,0,55,0,25,0 -D show_lid=false -o "$out/open.png" "$scad"
openscad -q --imgsize=1000,1200 --colorscheme=Tomorrow --viewall --autocenter --projection=o \
    --camera=0,0,0,0,0,0,0 -D 'part="lid_underside"' -o "$out/lid_underside.png" "$scad"
echo "Cut list (3 mm clear acrylic): floor x1, lid x1, front x1, back x1, side x2"
ls "$out"
