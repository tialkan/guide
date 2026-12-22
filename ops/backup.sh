#!/usr/bin/env bash
# GUIDE yönetim yedeği (çevrimiçi, tutarlı, şifreli; kuyruk ve içerik HARİÇ) — `backup:create`.
# Kullanım: sudo /opt/guide/current/ops/backup.sh [--out-dir /var/lib/guide/backups] [--key-file /etc/guide/backup.key] [--keep 14]
# Yedekle birlikte denetim arşivi ve kontrol noktaları da paketlenir (.tar.gz; bu ikisi ŞİFRESİZDİR,
# yalnız dosya izniyle korunur). Hepsini düğüm DIŞINA taşıyın. --keep her üç tür için de geçerlidir.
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
[ -f "$KEY" ] || { echo "yedek anahtarı yok: $KEY (32 bayt ya da ≥12 karakter parola; docs/ops/backup-restore.md)" >&2; exit 30; }
install -d -o guide -g guide -m 0700 "$OUT_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$OUT_DIR/guide-$STAMP.gbk"
( set -a; . "$ETC/guide.env"; set +a; cd "$DATA"; runuser -u guide -- /opt/guide/current/bin/guide-edge backup:create --out "$OUT" --key-file "$KEY" ) || exit 31
# F-06/ADR 0010: archived audit periods are the only copy of closed chain segments.
if [ -d "$DATA/audit-archive" ]; then
  tar -C "$DATA" -czf "$OUT_DIR/audit-archive-$STAMP.tar.gz" audit-archive
  chown guide:guide "$OUT_DIR/audit-archive-$STAMP.tar.gz"; chmod 0600 "$OUT_DIR/audit-archive-$STAMP.tar.gz"
fi
if [ -d "$DATA/checkpoints" ]; then
  tar -C "$DATA" -czf "$OUT_DIR/checkpoints-$STAMP.tar.gz" checkpoints
  chown guide:guide "$OUT_DIR/checkpoints-$STAMP.tar.gz"; chmod 0600 "$OUT_DIR/checkpoints-$STAMP.tar.gz"
fi
( cd "$OUT_DIR" && sha256sum "guide-$STAMP.gbk" > "guide-$STAMP.gbk.sha256" )
prune() { # adlar UTC damgalı: ters ad sırası en yeniden eskiye gider
  find "$OUT_DIR" -maxdepth 1 -type f -name "$1" | sort -r | tail -n +$((KEEP + 1)) | while read -r old; do rm -f "$old" "$old.sha256"; done
}
prune 'guide-*.gbk'; prune 'audit-archive-*.tar.gz'; prune 'checkpoints-*.tar.gz'
echo "$OUT"
