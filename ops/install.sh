#!/usr/bin/env bash
# GUIDE edge kurulumu (kılavuz 9; docs/ops/install.md). İnternet gerekmez.
# Paket dizininden root olarak çalıştırılır:
#   tar xzf guide-edge_<sürüm>_<arch>.tar.gz && cd guide-edge_<sürüm>_<arch> && sudo ./ops/install.sh
# Seçenekler:
#   --no-start            servis etkinleştirilir ama başlatılmaz (sertifikalar henüz yoksa)
#   --allow-rootfs        /var/lib/guide ayrı bir bağlama noktası olmasa da kur (yalnız laboratuvar
#                         x86_64 sunucusu; Pi'de KULLANMAYIN)
#   --backup-key <dosya>  yedek anahtarı, yoksa üretilir (varsayılan /etc/guide/backup.key)
# Çıkış kodları: 0 tamam, 2 kullanım, 10 araç eksik, 11 paket doğrulanamadı, 12 mimari uyumsuz,
#   13 veri diski bağlı değil / SD kart, 14 serbest alan < %10, 15 göç başarısız,
#   16 hazır olmadı, 17 göç öncesi yedek alınamadı.
set -euo pipefail
umask 027

PKG="$(cd "$(dirname "$0")/.." && pwd)"
DATA=/var/lib/guide
ETC=/etc/guide
OPT=/opt/guide
UNIT_DIR=/etc/systemd/system
START=1
ALLOW_ROOTFS=0
BACKUP_KEY="$ETC/backup.key"

while [ $# -gt 0 ]; do
  case "$1" in
    --no-start) START=0 ;;
    --allow-rootfs) ALLOW_ROOTFS=1 ;;
    --backup-key) BACKUP_KEY="$2"; shift ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "bilinmeyen seçenek: $1" >&2; exit 2 ;;
  esac
  shift
done

say() { printf '==> %s\n' "$*"; }
die() { local code="$1"; shift; printf 'HATA: %s\n' "$*" >&2; exit "$code"; }

# Yedek için durdurulan eski sürüm, `current` değişene kadar her çıkışta yeniden başlatılır.
RESTART_OLD=0
on_exit() {
  local rc=$?
  if [ "$RESTART_OLD" -eq 1 ]; then
    say "Kurulum yarıda kaldı; önceki sürüm yeniden başlatılıyor"
    systemctl start guide-edge.service 2>/dev/null || true
  fi
  exit "$rc"
}
trap on_exit EXIT

[ "$(id -u)" -eq 0 ] || die 2 "root olarak çalıştırın (sudo)."

# 0. Araçlar (kurulum çevrimdışı: eksik araç indirilmez)
for t in sha256sum findmnt mountpoint df awk systemctl useradd install runuser curl head base64 ln readlink; do
  command -v "$t" >/dev/null 2>&1 || die 10 "gerekli araç yok: $t"
done

# 1. Paket bütünlüğü
say "Paket doğrulanıyor (SHA256SUMS)"
( cd "$PKG" && sha256sum --check --quiet --strict SHA256SUMS ) || die 11 "SHA256SUMS doğrulanamadı; paketi yeniden kopyalayın."
VERSION="$(awk -F'"' '/"version"/{print $4; exit}' "$PKG/VERSION.json")"
ARCH="$(awk -F'"' '/"arch"/{print $4; exit}' "$PKG/VERSION.json")"
[ -n "$VERSION" ] && [ -n "$ARCH" ] || die 11 "VERSION.json okunamadı"

# 2. Mimari
case "$(uname -m)" in
  aarch64|arm64) HOST=arm64 ;;
  x86_64|amd64) HOST=amd64 ;;
  *) HOST="$(uname -m)" ;;
esac
[ "$HOST" = "$ARCH" ] || die 12 "paket $ARCH, makine $HOST"

# 3. Veri diski: ayrı bağlama noktası, SD kart değil, %10 serbest
install -d -m 0750 "$DATA" 2>/dev/null || true
if mountpoint -q "$DATA"; then
  SRC="$(findmnt -n -o SOURCE --target "$DATA")"
  case "$SRC" in
    /dev/mmcblk*) die 13 "$DATA SD kart üzerinde ($SRC). NVMe diski bağlayın (docs/ops/install.md §2)." ;;
  esac
  say "Veri diski: $SRC → $DATA"
elif [ "$ALLOW_ROOTFS" -eq 1 ]; then
  SRC="$(findmnt -n -o SOURCE --target "$DATA")"
  case "$SRC" in /dev/mmcblk*) die 13 "--allow-rootfs SD kartta kullanılamaz ($SRC)." ;; esac
  say "UYARI: $DATA ayrı disk değil ($SRC); --allow-rootfs ile devam (yalnız laboratuvar)."
else
  die 13 "$DATA bir bağlama noktası değil. NVMe'yi /var/lib/guide'a bağlayın (fstab) ve yeniden deneyin. SD karta yazılmaz."
fi
USED="$(df --output=pcent "$DATA" | tail -1 | tr -dc '0-9')"
[ $((100 - USED)) -ge 10 ] || die 14 "$DATA serbest alanı %$((100 - USED)) (< %10)"

# 4. Servis kullanıcısı
if ! id guide >/dev/null 2>&1; then
  say "Servis kullanıcısı: guide"
  useradd --system --home-dir "$DATA" --no-create-home --shell /usr/sbin/nologin --user-group guide
fi
# Kaldırıp yeniden kurulumda kullanıcının numarası değişebilir; veri ve anahtarlar yeni kullanıcıya geçer.
if [ -f "$DATA/guide.sqlite" ]; then
  OLD_UID="$(stat -c %u "$DATA/guide.sqlite")"; OLD_GID="$(stat -c %g "$DATA/guide.sqlite")"
  if [ "$OLD_UID" != "$(id -u guide)" ] || [ "$OLD_GID" != "$(id -g guide)" ]; then
    say "Veri dizininin ve anahtarların sahibi güncelleniyor: guide"
    chown -R guide:guide "$DATA"
    if [ -d "$ETC" ]; then
      find "$ETC" -gid "$OLD_GID" -exec chgrp guide {} +
      find "$ETC" -uid "$OLD_UID" -exec chown guide {} +
    fi
  fi
fi
chown guide:guide "$DATA"
chmod 0750 "$DATA"
install -d -o guide -g guide -m 0750 "$DATA/pki"

# 5. Ayar dizini ve dosyası
install -d -o root -g guide -m 0750 "$ETC" "$ETC/pki"
if [ ! -f "$ETC/guide.env" ]; then
  say "Ayar dosyası: $ETC/guide.env (örnekten; düzenleyin)"
  install -o root -g guide -m 0640 "$PKG/ops/guide.env.example" "$ETC/guide.env"
  KEY="base64:$(head -c 32 /dev/urandom | base64)"
  sed -i "s|^APP_KEY=.*|APP_KEY=$KEY|" "$ETC/guide.env"
fi
chown root:guide "$ETC/guide.env"; chmod 0640 "$ETC/guide.env"
grep -q '^APP_KEY=base64:' "$ETC/guide.env" || die 2 "$ETC/guide.env içinde APP_KEY yok"
# Denetim imza anahtarı (üretimde zorunlu, veri dizini dışında; ProtectSystem=strict altında
# servis /etc'ye yazamaz, bu yüzden burada üretilir). Varsa DEĞİŞTİRİLMEZ.
AUDIT_KEY="$(awk -F= '/^GUIDE_AUDIT_KEY=/{print $2}' "$ETC/guide.env")"
if [ -n "$AUDIT_KEY" ] && [ ! -f "$AUDIT_KEY" ]; then
  say "Denetim anahtarı üretiliyor: $AUDIT_KEY"
  head -c 32 /dev/urandom > "$AUDIT_KEY"
fi
[ -n "$AUDIT_KEY" ] && { chown root:guide "$AUDIT_KEY"; chmod 0640 "$AUDIT_KEY"; }
# Yedek anahtarı: ilk kurulumda üretilir ki zamanlayıcı ve backup.sh hemen çalışabilsin. Varsa DEĞİŞTİRİLMEZ.
if [ ! -f "$BACKUP_KEY" ]; then
  say "Yedek anahtarı üretiliyor: $BACKUP_KEY. Kopyasını ŞİMDİ düğüm dışına alın; anahtar yoksa yedek açılmaz."
  head -c 32 /dev/urandom > "$BACKUP_KEY"
fi
chown root:guide "$BACKUP_KEY" && chmod 0640 "$BACKUP_KEY" || say "UYARI: $BACKUP_KEY izinleri ayarlanamadı"
install -d -o guide -g guide -m 0700 "$DATA/backups"

REL="$OPT/releases/$VERSION"
PREV="$(readlink -f "$OPT/current" 2>/dev/null || true)"
[ -d "$PREV" ] || PREV=""   # yarım kalmış ilk kurulumda bağlantı henüz yoktur
run_edge() { # ortam dosyasıyla guide kullanıcısı olarak bir komut
  local bin="$1"; shift
  ( set -a; . "$ETC/guide.env"; set +a; cd "$DATA"; runuser -u guide -- "$bin" "$@" )
}

OUT=""
pre_migration_backup() { # $1: yedeği alacak sürümün dizini
  OUT="$DATA/backups/pre-migrate-$VERSION-$(date -u +%Y%m%dT%H%M%SZ).gbk"
  say "Göç öncesi yedek: $OUT"
  run_edge "$1/bin/guide-edge" backup:create --out "$OUT" --key-file "$BACKUP_KEY"
}

# 6. Göç öncesi yedek (DB varsa), çalışan sürümün ikilisiyle ve dosyalar değişmeden ÖNCE
if [ -f "$DATA/guide.sqlite" ] && [ -n "$PREV" ] && [ -x "$PREV/bin/guide-edge" ]; then
  systemctl is-active --quiet guide-edge.service && RESTART_OLD=1
  systemctl stop guide-edge.service 2>/dev/null || true
  pre_migration_backup "$PREV" || die 17 "göç öncesi yedek alınamadı; mevcut sürüm değiştirilmedi"
fi

# 7. Uygulama dizini (salt okunur, root sahipli)
say "Uygulama: $REL"
install -d -o root -g root -m 0755 "$OPT" "$OPT/releases"
if [ "$PREV" = "$REL" ]; then
  say "Aynı sürüm zaten kurulu; dosyalar yeniden kopyalanıyor."
fi
rm -rf "$REL.new"
install -d -m 0755 "$REL.new"
cp -R "$PKG/." "$REL.new/"
chown -R root:root "$REL.new"
chmod -R u+rwX,go+rX,go-w "$REL.new"
rm -rf "$REL"; mv "$REL.new" "$REL"
chmod -R a-w "$REL"

# 8. Sürüm geçişi: current → yeni, previous → eski
# Yedek kaydı `previous` ile birlikte yazılır: yarıda kalan ya da aynı sürümü yineleyen kurulum onu değiştirmez.
if [ -n "$PREV" ] && [ "$PREV" != "$REL" ]; then
  if [ -n "$OUT" ]; then
    printf '%s\n%s\n' "$PREV" "$OUT" > "$DATA/backups/LAST_PRE_MIGRATION"
    chown guide:guide "$DATA/backups/LAST_PRE_MIGRATION"
  fi
  ln -sfn "$PREV" "$OPT/previous"
fi
ln -sfn "$REL" "$OPT/current"
RESTART_OLD=0

# Veri var ama kurulu sürüm yok (uninstall.sh sonrası): yedeği yeni ikili alır.
if [ -f "$DATA/guide.sqlite" ] && [ -z "$PREV" ]; then
  pre_migration_backup "$REL" || die 17 "göç öncesi yedek alınamadı; veritabanı değiştirilmedi"
fi

# 9. Göçler (iki kez çalıştırmak güvenli)
say "Göçler uygulanıyor"
run_edge "$OPT/current/bin/guide-edge" migrate --force || die 15 "göç başarısız; geri dönüş: ops/rollback.sh --restore-pre-migration"

# 10. systemd ve journald
install -m 0644 "$REL/ops/systemd/guide-edge.service" "$UNIT_DIR/guide-edge.service"
install -m 0644 "$REL/ops/systemd/guide-disk-alarm.service" "$UNIT_DIR/guide-disk-alarm.service"
install -m 0644 "$REL/ops/systemd/guide-disk-alarm.timer" "$UNIT_DIR/guide-disk-alarm.timer"
install -m 0644 "$REL/ops/systemd/guide-checkpoint.service" "$UNIT_DIR/guide-checkpoint.service"
install -m 0644 "$REL/ops/systemd/guide-checkpoint.timer" "$UNIT_DIR/guide-checkpoint.timer"
# F-07: off-node export. Installed but not enabled: the operator mounts /mnt/guide-audit first,
# then runs `systemctl enable --now guide-audit-export.timer` (docs/ops/operations.md).
install -m 0644 "$REL/ops/systemd/guide-audit-export.service" "$UNIT_DIR/guide-audit-export.service"
install -m 0644 "$REL/ops/systemd/guide-audit-export.timer" "$UNIT_DIR/guide-audit-export.timer"
# Yedek de öyle: önce /mnt/guide-backup bağlanır, sonra `systemctl enable --now guide-backup.timer`
# (docs/ops/backup-restore.md). Bağlaması olmayan düğümde etkin olsaydı her gece hata üretirdi.
install -m 0644 "$REL/ops/systemd/guide-backup.service" "$UNIT_DIR/guide-backup.service"
install -m 0644 "$REL/ops/systemd/guide-backup.timer" "$UNIT_DIR/guide-backup.timer"
install -d -m 0755 /etc/systemd/journald.conf.d
install -m 0644 "$REL/ops/journald/guide.conf" /etc/systemd/journald.conf.d/guide.conf
rm -f "$UNIT_DIR/guide-disk-alarm.service.d/rootfs.conf" # 0.1.1'den kalan; koşul artık disk-alarm.sh içinde
if [ "$ALLOW_ROOTFS" -eq 1 ] && ! mountpoint -q "$DATA"; then
  install -d -m 0755 "$UNIT_DIR/guide-edge.service.d"
  printf '[Unit]\nConditionPathIsMountPoint=\n' > "$UNIT_DIR/guide-edge.service.d/rootfs.conf"
else
  rm -f "$UNIT_DIR/guide-edge.service.d/rootfs.conf"
fi
systemctl daemon-reload
systemctl restart systemd-journald || true
systemctl enable guide-edge.service guide-disk-alarm.timer guide-checkpoint.timer >/dev/null
yedek_notu() {
  systemctl is-enabled --quiet guide-backup.timer 2>/dev/null && return 0
  if [ -e /etc/cron.d/guide-backup ]; then
    say "UYARI: yedek yalnız /etc/cron.d/guide-backup ile alınıyor. Hedefi bu diskse disk bozulunca yedek de gider (docs/ops/backup-restore.md)."
  else
    say "UYARI: düzenli yedek kurulu değil. /mnt/guide-backup bağlayıp: systemctl enable --now guide-backup.timer (docs/ops/backup-restore.md)"
  fi
}

# 11. Sertifikalar ve başlatma
CERT="$(awk -F= '/^GUIDE_TLS_CERT=/{print $2}' "$ETC/guide.env")"; CERT="${CERT:-$DATA/pki/server.crt}"
CA="$(awk -F= '/^GUIDE_TLS_CA=/{print $2}' "$ETC/guide.env")"; CA="${CA:-$DATA/pki/ca.crt}"
if [ ! -f "$CERT" ] || [ ! -f "$CA" ]; then
  say "Sunucu sertifikası yok ($CERT). docs/ops/install.md §3–4'ü uygulayıp: systemctl start guide-edge guide-disk-alarm.timer guide-checkpoint.timer"
  yedek_notu; exit 0
fi
[ "$START" -eq 1 ] || { say "--no-start: servis başlatılmadı. Başlatmak için: systemctl start guide-edge guide-disk-alarm.timer guide-checkpoint.timer"; yedek_notu; exit 0; }
systemctl start guide-disk-alarm.timer guide-checkpoint.timer
systemctl reset-failed guide-edge.service 2>/dev/null || true
systemctl restart guide-edge.service

# 12. Hazır doğrulaması (sertifika doğrulaması AÇIK)
LISTEN="$(awk -F= '/^GUIDE_LISTEN=/{print $2}' "$ETC/guide.env")"; LISTEN="${LISTEN:-127.0.0.1:8443}"
HOSTP="${LISTEN%:*}"; PORT="${LISTEN##*:}"
[ "$HOSTP" = "0.0.0.0" ] && HOSTP=127.0.0.1
# Üretimde Host başlığı APP_URL adıyla eşleşmeli: adı dinleme adresine çöz (DNS gerekmez).
NAME="$(awk -F= '/^APP_URL=/{print $2}' "$ETC/guide.env" | sed -E 's#^https?://##; s#[:/].*$##')"
[ -n "$NAME" ] || die 2 "$ETC/guide.env içinde APP_URL yok"
say "Hazır bekleniyor: https://$NAME:$PORT/api/v1/health/ready (→ $HOSTP)"
for _ in $(seq 1 60); do
  if curl -fsS --max-time 2 --cacert "$CA" --resolve "$NAME:$PORT:$HOSTP" "https://$NAME:$PORT/api/v1/health/ready" >/dev/null 2>&1; then
    say "GUIDE $VERSION hazır. Panel: https://$NAME:$PORT/admin/ (yönetici tarayıcı sertifikası gerekir)"
    yedek_notu; exit 0
  fi
  sleep 1
done
journalctl -u guide-edge -n 30 --no-pager || true
die 16 "edge 60 sn içinde hazır olmadı. Geri dönüş: sudo $REL/ops/rollback.sh"
