#!/usr/bin/env bash
# GUIDE ilk deneme kurulumu: root gerektirmez, her şey tek klasörde durur.
# Özeti doğrulanıp açılmış paketten çalıştırılır:
#   ADRES=<sunucunun IP'si> AG=<deneme ağı CIDR> bash guide-edge_<sürüm>_<arch>/ops/ilk-deneme.sh
# Kaldırmak: pkill -u "$USER" -x guide-edge; rm -rf ~/guide-deneme
# Üretim kurulumu için bu betiği değil docs/ops/install.md yolunu kullanın (ayrı CA makinesi, systemd).
set -euo pipefail
: "${ADRES:?ADRES gerekli}" "${AG:?AG gerekli}"
PORT="${PORT:-9443}"
AD="${AD:-$ADRES}"   # DNS kaydı yoksa IP adresi yeterli
P="$(cd "$(dirname "$0")/.." && pwd)"
K="${K:-$HOME/guide-deneme}"

if [ -e "$K/ayar/guide.env" ]; then
  echo "Burada bir deneme zaten kurulu: $K. Yeniden kurmak için önce kaldırın: pkill -u \"\$USER\" -x guide-edge; rm -rf \"$K\"" >&2
  exit 1
fi

mkdir -p "$K"/{veri,ca,ca-cikti,ayar}
chmod 700 "$K"
if [ -x "$P/bin/guide-edge" ] && [ -f "$P/VERSION.json" ]; then
  alan() { awk -F'"' -v a="$1" '$2 == a {print $4; exit}' "$P/VERSION.json"; }
  PAKET="guide-edge_$(alan version)_$(alan arch)"
  cp -R "$P" "$K/$PAKET"
else
  # 0.1.1 rehberi betiği tek başına indirtip arşivin yanında çalıştırıyordu; o yol da çalışmayı sürdürür.
  case "$(uname -m)" in x86_64|amd64) MIMARI=amd64 ;; *) MIMARI=arm64 ;; esac
  PAKET="${PAKET:-guide-edge_0.1.1_$MIMARI}"
  tar xzf "$PAKET.tar.gz" -C "$K"
fi
B="$K/$PAKET/bin/guide-edge"
(cd "$K/$PAKET" && sha256sum -c --quiet SHA256SUMS)

head -c 32 /dev/urandom > "$K/ayar/audit.key"; chmod 600 "$K/ayar/audit.key"
cat > "$K/ayar/guide.env" <<EOF
APP_ENV=production
APP_DEBUG=false
APP_URL=https://$AD:$PORT
APP_KEY=base64:$(head -c 32 /dev/urandom | base64)
LOG_CHANNEL=stderr
LOG_LEVEL=info
DB_CONNECTION=sqlite
DATABASE_URL="sqlite://$K/veri/guide.sqlite?mode=rwc&journal_mode=wal&synchronous=full&busy_timeout=5000"
GUIDE_DATA_DIR="$K/veri"
GUIDE_LISTEN=$ADRES:$PORT
GUIDE_NODE_ID=deneme-1
GUIDE_ISSUER=guide-edge
GUIDE_ALLOWED_CIDRS=$AG,127.0.0.0/8
GUIDE_MIN_FREE_PERCENT=10
GUIDE_ISSUING_CA_CERT="$K/ca-cikti/issuing-ca.crt"
GUIDE_ISSUING_CA_KEY="$K/ca-cikti/issuing-ca.key"
GUIDE_AUDIT_KEY="$K/ayar/audit.key"
EOF
chmod 600 "$K/ayar/guide.env"

set -a; . "$K/ayar/guide.env"; set +a
cd "$K/veri"
NAMES=(--name "$AD"); [ "$AD" = "$ADRES" ] || NAMES+=(--name "$ADRES")
"$B" pki:init --ca-dir "$K/ca" --root "${NAMES[@]}"
"$B" pki:issue-intermediate --ca-dir "$K/ca" --domain "$AD" --days 90 \
  --out-cert "$K/ca-cikti/issuing-ca.crt" --out-key "$K/ca-cikti/issuing-ca.key"
"$B" pki:issue-device --ca-dir "$K/ca" --label yonetici-tarayici \
  --out "$K/ca-cikti/yonetici.crt" --allow-ca-host-key
"$B" migrate --force
echo "Kurulum tamam: $K"
