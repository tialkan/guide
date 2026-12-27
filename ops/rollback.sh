#!/usr/bin/env bash
# GUIDE edge geri alma (docs/ops/rollback.md).
#   sudo /opt/guide/current/ops/rollback.sh                       # önceki pakete dön (veri aynı)
#   sudo /opt/guide/current/ops/rollback.sh --restore-pre-migration [--key-file /etc/guide/backup.key]
#        # önceki paket + göç öncesi yedekten geri yükleme (oturumlar biter, açık aktarımlar
#        # RESTORED_WITHOUT_DATA olur, bütün cihazlar yönetici onayına döner, silinen içerik geri gelmez)
# Çıkış: 0 tamam, 2 kullanım, 20 önceki paket yok, 21 yedek ya da anahtar yok, yedek başka sürüme ait, 22 geri yükleme başarısız, 16 hazır olmadı,
#        23 geri alındı ve hazır, ama cihazlar onaya döndürülemedi: panelde cihazları gözden geçirin,
#        24 geri alındı ve hazır, ama kenara alınan veritabanı şifrelenemedi: düz kopya duruyor
set -euo pipefail
OPT=/opt/guide; DATA=/var/lib/guide; ETC=/etc/guide
RESTORE=0; INCELE=0; KEY="$ETC/backup.key"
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
BK=""
if [ "$RESTORE" -eq 1 ]; then
  # Servis durmadan önce denetlenir: eksik yedek çalışan sürümü kapatmamalı.
  MARK="$DATA/backups/LAST_PRE_MIGRATION"
  [ -f "$MARK" ] || { echo "göç öncesi yedek kaydı yok; servis durdurulmadı" >&2; exit 21; }
  [ "$(sed -n 1p "$MARK")" = "$PREV" ] || { echo "kayıtlı göç öncesi yedek bu sürüme ait değil: $PREV; servis durdurulmadı" >&2; exit 21; }
  BK="$(sed -n 2p "$MARK")"
  [ -f "$BK" ] || { echo "yedek dosyası yok: $BK; servis durdurulmadı" >&2; exit 21; }
  [ -f "$KEY" ] || { echo "yedek anahtarı yok: $KEY; servis durdurulmadı" >&2; exit 21; }
fi
echo "==> Durduruluyor: $CUR"
systemctl stop guide-edge.service
if [ "$RESTORE" -eq 1 ]; then
  # Mevcut (göç edilmiş) DB'yi kenara al; önceki sürüm hazır olunca şifrelenir, 30 gün sonra silinir.
  STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
  for f in guide.sqlite guide.sqlite-wal guide.sqlite-shm; do
    [ -f "$DATA/$f" ] && mv "$DATA/$f" "$DATA/backups/$f.rolledback-$STAMP"
  done
  echo "==> Geri yükleniyor: $BK"
  geri_yukle() ( set -a; . "$ETC/guide.env"; set +a; cd "$DATA"; runuser -u guide -- "$1/bin/guide-edge" backup:restore --in "$BK" --key-file "$KEY" 2>&1 )
  # Önce çalışan sürüm dener: önceki sürüm cihazları onaya döndürmeyi bilmeyebilir. Açılmazsa önceki sürüm yükler.
  RC=0
  RAPOR="$(geri_yukle "$CUR")" || { printf '%s\n' "$RAPOR" >&2; RAPOR="$(geri_yukle "$PREV")" || RC=$?; }
  printf '%s\n' "$RAPOR"
  case "$RAPOR" in *devicesPending*) ;; *) INCELE=1 ;; esac
  if [ "$RC" -ne 0 ]; then
    echo "geri yükleme başarısız; veritabanı yerine konuyor ve $CUR yeniden başlatılıyor" >&2
    for f in guide.sqlite guide.sqlite-wal guide.sqlite-shm; do
      rm -f "$DATA/$f"
      [ -f "$DATA/backups/$f.rolledback-$STAMP" ] && mv "$DATA/backups/$f.rolledback-$STAMP" "$DATA/$f"
    done
    systemctl reset-failed guide-edge.service 2>/dev/null || true
    systemctl start guide-edge.service || true
    exit 22
  fi
fi
ln -sfn "$PREV" "$OPT/current"
ln -sfn "$CUR" "$OPT/previous"
# Sürekli çöken sürüm başlatma sınırını doldurmuş olabilir; sıfırlanmazsa start reddedilir.
systemctl reset-failed guide-edge.service 2>/dev/null || true
systemctl start guide-edge.service
CA="$(awk -F= '/^GUIDE_TLS_CA=/{print $2}' "$ETC/guide.env")"; CA="${CA:-$DATA/pki/ca.crt}"
LISTEN="$(awk -F= '/^GUIDE_LISTEN=/{print $2}' "$ETC/guide.env")"; LISTEN="${LISTEN:-127.0.0.1:8443}"
H="${LISTEN%:*}"; [ "$H" = 0.0.0.0 ] && H=127.0.0.1; P="${LISTEN##*:}"
# Yükseltmeden sonraki verinin tek kopyası: düz dosyalar ancak şifreli arşiv yazılınca silinir.
sakla() {
  local d="$DATA/backups" ad="guide.sqlite.rolledback-$STAMP.tar.gz.gbk" f; local -a duz=()
  for f in guide.sqlite guide.sqlite-wal guide.sqlite-shm; do
    [ -f "$d/$f.rolledback-$STAMP" ] && duz+=("$f.rolledback-$STAMP")
  done
  [ "${#duz[@]}" -gt 0 ] || return 0
  if tar -C "$d" -czf - "${duz[@]}" | ( set -a; . "$ETC/guide.env"; set +a; cd "$DATA"
      runuser -u guide -- "$CUR/bin/guide-edge" backup:seal-archive --out "$d/$ad" --key-file "$KEY" ) >&2 && [ -s "$d/$ad" ]; then
    ( cd "$d" && rm -f "${duz[@]}" ) || { echo "UYARI: düz kopya silinemedi: $d" >&2; return 1; }
    echo "==> Önceki veritabanı şifreli saklandı, 30 gün sonra silinir: $d/$ad"
  else
    rm -f "$d/$ad"
    echo "UYARI: önceki veritabanı şifrelenemedi; düz kopya duruyor: $d/guide.sqlite.rolledback-$STAMP" >&2
    return 1
  fi
}
NAME="$(awk -F= '/^APP_URL=/{print $2}' "$ETC/guide.env" | sed -E 's#^https?://##; s#[:/].*$##')"
for _ in $(seq 1 60); do
  curl -fsS --max-time 2 --cacert "$CA" --resolve "$NAME:$P:$H" "https://$NAME:$P/api/v1/health/ready" >/dev/null 2>&1 && {
    echo "==> Geri alındı: $PREV hazır."
    SIFRE=0; if [ "$RESTORE" -eq 1 ]; then sakla || SIFRE=24; fi
    [ "$INCELE" -eq 0 ] && exit "$SIFRE"
    echo "UYARI: cihazlar yönetici onayına döndürülemedi. Yedekten sonra iptal ettiğiniz cihazları panelde şimdi yeniden iptal edin." >&2
    exit 23
  }
  sleep 1
done
echo "hazır olmadı; journalctl -u guide-edge" >&2; exit 16
