#!/usr/bin/env bash
# GUIDE yönetim yedeği (çevrimiçi, tutarlı, şifreli; kuyruk ve içerik HARİÇ): `backup:create`.
# Kullanım: sudo /opt/guide/current/ops/backup.sh [--out-dir /var/lib/guide/backups] [--key-file /etc/guide/backup.key] [--keep 14]
# Yedekle birlikte denetim arşivi ve kontrol noktaları da aynı anahtarla şifreli paketlenir (.tar.gz.gbk;
# açmak için `backup:open-archive`). Hepsini düğüm DIŞINA taşıyın. --keep her üç tür için de geçerlidir.
# guide-backup.timer her gece /mnt/guide-backup bağlamasına yazar (docs/ops/backup-restore.md).
# Göç öncesi yedekler ve geri almada kenara alınan veritabanları 30 gün sonra silinir; LAST_PRE_MIGRATION kaydındaki kalır.
# Çıkış: 0 tamam, 2 kullanım, 30 anahtar yok, 31 yedek başarısız.
set -euo pipefail
DATA=/var/lib/guide; ETC=/etc/guide; OUT_DIR="$DATA/backups"; KEY="$ETC/backup.key"; KEEP=14
while [ $# -gt 0 ]; do
  case "$1" in
    --out-dir) OUT_DIR="$2"; shift ;;
    --key-file) KEY="$2"; shift ;;
    --keep) KEEP="$2"; shift ;;
    *) echo "bilinmeyen seçenek: $1" >&2; exit 2 ;;
  esac; shift
done
case "$KEEP" in ''|0*|*[!0-9]*) echo "--keep en az 1 olmalı" >&2; exit 2 ;; esac
[ -f "$KEY" ] || { echo "yedek anahtarı yok: $KEY (32 bayt ya da ≥12 karakter parola; docs/ops/backup-restore.md)" >&2; exit 30; }
# Hedefe hep `guide` yazar ve siler: dosya sunucusu root yetkisini tanımayabilir (NFS root_squash).
guide() { runuser -u guide -- "$@"; }
[ -d "$OUT_DIR" ] || install -d -o guide -g guide -m 0700 "$OUT_DIR"
guide test -w "$OUT_DIR" || { echo "guide kullanıcısı $OUT_DIR dizinine yazamıyor" >&2; exit 31; }
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$OUT_DIR/guide-$STAMP.gbk"
edge() ( set -a; . "$ETC/guide.env"; set +a; cd "$DATA"; guide /opt/guide/current/bin/guide-edge "$@" --key-file "$KEY" )
edge backup:create --out "$OUT" || exit 31
guide sh -c 'cd "$1" && sha256sum "$2" > "$2.sha256"' _ "$OUT_DIR" "guide-$STAMP.gbk" || exit 31
arsivle() { # $1: $DATA altındaki dizin; açık hali diske hiç yazılmaz
  [ -d "$DATA/$1" ] || return 0
  local out="$OUT_DIR/$1-$STAMP.tar.gz.gbk"
  if ! guide tar -C "$DATA" -czf - "$1" | edge backup:seal-archive --out "$out" >&2; then
    guide rm -f "$out"; echo "arşiv şifrelenemedi: $1" >&2; exit 31
  fi
}
# F-06/ADR 0010: archived audit periods are the only copy of closed chain segments.
arsivle audit-archive
arsivle checkpoints
prune() { # adlar UTC damgalı: ters ad sırası en yeniden eskiye gider; bu koşunun dosyası saat geri kaymış olsa da kalır
  local kalan="$KEEP"
  [ -n "$(guide find "$OUT_DIR" -maxdepth 1 -type f -name "$1" -name "*-$STAMP.*")" ] && kalan=$((KEEP - 1))
  guide find "$OUT_DIR" -maxdepth 1 -type f -name "$1" ! -name "*-$STAMP.*" | sort -r | tail -n +$((kalan + 1)) |
    while read -r old; do guide rm -f "$old" "$old.sha256"; done
}
prune 'guide-*.gbk'; prune 'audit-archive-*.tar.gz*'; prune 'checkpoints-*.tar.gz*' # eski sürümün şifresiz .tar.gz dosyaları da
if [ -d "$DATA/backups" ]; then
  SAKLA="$(sed -n 2p "$DATA/backups/LAST_PRE_MIGRATION" 2>/dev/null || true)"
  guide find "$DATA/backups" -maxdepth 1 -type f \( -name 'pre-migrate-*.gbk' -o -name 'guide.sqlite*.rolledback-*' \) \
    -mtime +30 ! -path "${SAKLA:-/yok}" -delete
fi
echo "$OUT"
