#!/usr/bin/env bash
# make-icns.sh <icon.svg> <çalışma-dizini> <çıktı.icns>
set -euo pipefail
SVG="$1"; WORK="$2"; ICNS="$3"
PNG="$WORK/icon-1024.png"
if qlmanage -t -s 1024 -o "$WORK" "$SVG" >/dev/null 2>&1 && [ -f "$WORK/$(basename "$SVG").png" ]; then
  mv "$WORK/$(basename "$SVG").png" "$PNG"
else
  sips -s format png "$SVG" --out "$PNG" >/dev/null
fi
SET="$WORK/GUIDE.iconset"; mkdir -p "$SET"
for s in 16 32 128 256 512; do
  sips -z $s $s "$PNG" --out "$SET/icon_${s}x${s}.png" >/dev/null
  d=$((s*2)); sips -z $d $d "$PNG" --out "$SET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$SET" -o "$ICNS"
