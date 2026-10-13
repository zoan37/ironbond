#!/usr/bin/env bash
# Run kicad-cli (KiCad 10 docker image) on the build host against ./hardware.
# usage: KICAD_HOST=user@host tools/kicad_remote.sh <kicad-cli args...>   (paths relative to hardware/)
set -euo pipefail
HOST=${KICAD_HOST:?set KICAD_HOST=user@build-host}
REMOTE_DIR=clearsign-hw
cd "$(dirname "$0")/.."
rsync -a --delete hardware/ "$HOST:$REMOTE_DIR/"
ssh -o BatchMode=yes "$HOST" "zsh -lc 'docker run --rm --platform linux/amd64 -v \$HOME/$REMOTE_DIR:/w -w /w kicad/kicad:10.0 kicad-cli $*'"
rsync -a "$HOST:$REMOTE_DIR/out/" hardware/out/ 2>/dev/null || true
