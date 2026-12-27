#!/usr/bin/env bash
# guide-desktop_<sürüm>_amd64.deb üretir (Linux'ta, dpkg-deb ile).
# macOS'ta aynı yapıyı `cargo xtask package:desktop` dpkg-deb olmadan (ar+tar) üretir ve geri okuyarak doğrular.
# LICENSES_TXT: `cargo xtask package:desktop` çıktısındaki LICENSES/LICENSES.txt (EUPL ve üçüncü taraf metinleri).
# Kullanım: LICENSES_TXT=... VERSION=0.1.0 BIN_DIR=target/x86_64-unknown-linux-gnu/release build-deb.sh [çıktı-dizini]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../../../.." && pwd)"
VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | sed -n 2p)}"
BIN_DIR="${BIN_DIR:-${CARGO_TARGET_DIR:-$ROOT/target}/x86_64-unknown-linux-gnu/release}"
OUT="${1:-.}"
: "${LICENSES_TXT:?lisans dosyası gerekli}"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
D="$W/guide-desktop"
mkdir -p "$D/DEBIAN" "$D/usr/bin" "$D/usr/share/applications" "$D/usr/share/icons/hicolor/scalable/apps" "$D/usr/share/doc/guide-desktop"
install -m755 "$BIN_DIR/guide-desktop" "$D/usr/bin/guide-desktop"
install -m755 "$BIN_DIR/guide" "$D/usr/bin/guide"
install -m644 "$HERE/guide-desktop.desktop" "$D/usr/share/applications/guide-desktop.desktop"
install -m644 "$HERE/../macos/icon.svg" "$D/usr/share/icons/hicolor/scalable/apps/guide-desktop.svg"
install -m644 "$LICENSES_TXT" "$D/usr/share/doc/guide-desktop/LICENSES.txt"
GLIBC="$(objdump -T "$D/usr/bin/guide-desktop" "$D/usr/bin/guide" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1 | cut -d_ -f2)"
SIZE="$(du -sk "$D/usr" | cut -f1)"
sed -e "s/__VERSION__/$VERSION/" -e "s/__INSTALLED_SIZE__/$SIZE/" -e "s/__DEPENDS__/libc6 (>= $GLIBC), libgcc-s1/" "$HERE/debian-control" > "$D/DEBIAN/control"
( cd "$D" && find usr -type f -exec md5sum {} + > DEBIAN/md5sums )
dpkg-deb --build --root-owner-group "$D" "$OUT/guide-desktop_${VERSION}_amd64.deb"
