#!/usr/bin/env bash
# GUIDE.app oluşturur: `cargo build --release -p guide-desktop` çıktısını paketler.
# Tam paket (zip/dmg, CLI, lisanslar): `cargo xtask package:desktop`. Ortam: GUIDE_DESKTOP_BIN, GUIDE_VERSION.
# Kullanım: crates/guide-desktop/packaging/macos/bundle.sh [çıktı-dizini]
# İmzalama/notarizasyon yetkisi yoksa paket "TEST PAKETİ (imzasız)" olarak işaretlenir (yalnız ad-hoc imza).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
OUT="${1:-$ROOT/target/release/bundle}"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="${GUIDE_DESKTOP_BIN:-$TARGET_DIR/release/guide-desktop}"
VERSION="${GUIDE_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | sed -n 2p)}"
[ -x "$BIN" ] || { echo "ikili yok: $BIN — önce: cargo build --release -p guide-desktop" >&2; exit 1; }

APP="$OUT/GUIDE.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/guide-desktop"
sed "s/__VERSION__/${VERSION:-0.1.0}/g" "$HERE/Info.plist" > "$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist" >/dev/null

# Simge: SVG → 1024 PNG (qlmanage, yoksa sips) → iconset → icns
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
"$HERE/make-icns.sh" "$HERE/icon.svg" "$WORK" "$APP/Contents/Resources/GUIDE.icns"

if [ -n "${GUIDE_SIGN_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp --sign "$GUIDE_SIGN_IDENTITY" "$APP"
else
  codesign --force --sign - "$APP"
  codesign --verify --strict "$APP"
  echo "UYARI: imza kimliği yok; GUIDE.app TEST PAKETİ (ad-hoc imzalı, notarize edilmemiş)." >&2
fi
echo "$APP"
