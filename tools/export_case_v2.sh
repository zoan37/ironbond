#!/usr/bin/env bash
# Export Ironbond v2 3D-printable STL files (for JLC3DP 8001 translucent resin / MJF PA12)
# and high-resolution preview PNG renders using OpenSCAD.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCAD="$ROOT/case/v2/ironbond_v2.scad"
OUT="$ROOT/case/v2/out"
mkdir -p "$OUT"

echo "Exporting STLs..."
openscad -D 'part="front"' -o "$OUT/ironbond-v2-front-shell.stl" "$SCAD"
openscad -D 'part="back"'  -o "$OUT/ironbond-v2-back-shell.stl"  "$SCAD"
openscad -D 'part="caps"'  -o "$OUT/ironbond-v2-button-caps.stl" "$SCAD"

echo "Rendering preview PNGs..."
openscad --imgsize=1200,1200 --colorscheme="Tomorrow Night" \
  --camera=32,64,14,55,0,32,295 \
  -D 'part="assembly"' -o "$OUT/preview-front-iso.png" "$SCAD"

openscad --imgsize=1200,1200 --colorscheme="Tomorrow Night" \
  --camera=32,64,14,125,0,212,330 \
  -D 'part="assembly"' -o "$OUT/preview-back-iso.png" "$SCAD"

openscad --imgsize=1400,1100 --colorscheme="Tomorrow Night" \
  --camera=32,64,16,62,0,38,345 \
  -D 'part="exploded"' -o "$OUT/preview-exploded.png" "$SCAD"

ls -lh "$OUT"
