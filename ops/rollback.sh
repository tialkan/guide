#!/usr/bin/env bash
# GUIDE edge geri alma (docs/ops/rollback.md).
#   sudo /opt/guide/current/ops/rollback.sh                       # önceki pakete dön (veri aynı)
#   sudo /opt/guide/current/ops/rollback.sh --restore-pre-migration [--key-file /etc/guide/backup.key]
#        # önceki paket + göç öncesi yedekten geri yükleme (oturumlar biter, açık aktarımlar
#        # RESTORED_WITHOUT_DATA olur, silinen içerik geri gelmez)
# Çıkış: 0 tamam, 2 kullanım, 20 önceki paket yok, 21 yedek yok, 22 geri yükleme başarısız, 16 hazır olmadı
set -euo pipefail
OPT=/opt/guide; DATA=/var/lib/guide; ETC=/etc/guide
RESTORE=0; KEY="$ETC/backup.key"
while [ $# -gt 0 ]; do
  case "$1" in
    --restore-pre-migration) RESTORE=1 ;;
    --key-file) KEY="$2"; shift ;;
    *) echo "bilinmeyen seçenek: $1" >&2; exit 2 ;;
  esac; shift
done
[ "$(id -u)" -eq 0 ] || { echo "root olarak çalıştırın" >&2; exit 2; }
PREV="$(readlink -f "$OPT/previous" 2>/dev/null || true)"
CUR="$(readlink -f "$OPT/current")"
[ -n "$PREV" ] && [ -x "$PREV/bin/guide-edge" ] || { echo "önceki paket yok ($OPT/previous)" >&2; exit 20; }
echo "==> Durduruluyor: $CUR"
systemctl stop guide-edge.service
if [ "$RESTORE" -eq 1 ]; then
  [ -f "$DATA/backups/LAST_PRE_MIGRATION" ] || { echo "göç öncesi yedek kaydı yok" >&2; exit 21; }
  BK="$(sed -n 2p "$DATA/backups/LAST_PRE_MIGRATION")"
  [ -f "$BK" ] || { echo "yedek dosyası yok: $BK" >&2; exit 21; }
  # Mevcut (göç edilmiş) DB'yi kenara al; silme yok.
  STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
  for f in guide.sqlite guide.sqlite-wal guide.sqlite-shm; do
    [ -f "$DATA/$f" ] && mv "$DATA/$f" "$DATA/backups/$f.rolledback-$STAMP"
  done
  echo "==> Geri yükleniyor: $BK"
  ( set -a; . "$ETC/guide.env"; set +a; cd "$DATA"; runuser -u guide -- "$PREV/bin/guide-edge" backup:restore --in "$BK" --key-file "$KEY" ) || exit 22
fi
ln -sfn "$PREV" "$OPT/current"
ln -sfn "$CUR" "$OPT/previous"
systemctl start guide-edge.service
CA="$(awk -F= '/^GUIDE_TLS_CA=/{print $2}' "$ETC/guide.env")"; CA="${CA:-$DATA/pki/ca.crt}"
LISTEN="$(awk -F= '/^GUIDE_LISTEN=/{print $2}' "$ETC/guide.env")"; LISTEN="${LISTEN:-127.0.0.1:8443}"
H="${LISTEN%:*}"; [ "$H" = 0.0.0.0 ] && H=127.0.0.1; P="${LISTEN##*:}"
NAME="$(awk -F= '/^APP_URL=/{print $2}' "$ETC/guide.env" | sed -E 's#^https?://##; s#[:/].*$##')"
for _ in $(seq 1 60); do
  curl -fsS --max-time 2 --cacert "$CA" --resolve "$NAME:$P:$H" "https://$NAME:$P/api/v1/health/ready" >/dev/null 2>&1 && { echo "==> Geri alındı: $PREV hazır."; exit 0; }
  sleep 1
done
echo "hazır olmadı; journalctl -u guide-edge" >&2; exit 16
