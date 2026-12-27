#!/usr/bin/env bash
# Root ve systemd istemeyen işletim sınamaları: ilk deneme betiği paketten çalışır, docs/ops/backup-restore.md
# adımları geçici dizinde sırayla koşulur, belgelerdeki sunucu komutları ikilide vardır.
#   bash tests/ops/deneme.sh <guide-edge_X_arch.tar.gz>
# Paketteki ikili kullanılır, ops/ dosyaları bu depodan alınır. macOS'taki bash 3.2 ile de çalışır.
set -euo pipefail
TAR="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; DEPO="$(cd "$(dirname "$0")/../.." && pwd)"
W="$(mktemp -d)"; PORT="${PORT:-19443}"; PID=""
trap '[ -z "$PID" ] || kill "$PID" 2>/dev/null || true; rm -rf "$W"' EXIT

ADIM=""
adim() { ADIM="$1"; printf '\n### %s\n' "$1"; }
tamam() { printf 'GEÇTİ  %s\n' "$*"; }
hata() { printf 'KALDI  [%s] %s\n' "$ADIM" "$*" >&2; exit 1; }
bekle() { [ "$2" = "$3" ] && tamam "$1: $3" || hata "$1: beklenen '$2', gelen '$3'"; }
kos() { local rc=0; "$@" >"$W/cikti" 2>&1 || rc=$?; RC=$rc; }
say_json() { find "$1" -maxdepth 1 -name '*.json' | wc -l | tr -d ' '; }

adim "hazırlık: paket"
mkdir "$W/ham"; tar xzf "$TAR" -C "$W/ham" --strip-components=1
AD=guide-edge_9.9.9_sinama; mkdir "$W/$AD"; cp -R "$W/ham/bin" "$W/$AD/"; cp -R "$DEPO/ops" "$W/$AD/ops"
printf '{\n  "version": "9.9.9",\n  "arch": "sinama"\n}\n' > "$W/$AD/VERSION.json"
( cd "$W/$AD" && find . -type f ! -name SHA256SUMS -print0 | xargs -0 sha256sum > SHA256SUMS )
( cd "$W" && tar czf "$AD.tar.gz" "$AD" )

adim "belgelerdeki sunucu komutları ikilide var"
"$W/$AD/bin/guide-edge" list > "$W/liste"
for k in $(grep -rhoE '\b(admin|pki|audit|backup|guide):[a-z]+(-[a-z]+)*' "$DEPO/docs/ops" "$DEPO/ops" | grep -v '^guide:guide$' | sort -u); do
  grep -qE "^ +$k( |\$)" "$W/liste" && tamam "$k" || hata "belgede ya da betikte geçen komut ikilide yok: $k"
done
grep -rn '/main/ops/' "$DEPO/docs/ops" "$DEPO/README.md" && hata "betik main dalından indiriliyor" || tamam "main dalından betik indirilmiyor"

adim "ilk deneme betiği paketten çalışır"
cd "$W"; export ADRES=127.0.0.1 AG=127.0.0.0/8 PORT; K="$W/guide-deneme"
kos env K="$K" bash "$AD/ops/ilk-deneme.sh"; bekle "çıkış" 0 "$RC"
[ -f "$K/veri/guide.sqlite" ] && tamam "veritabanı hazır" || hata "veritabanı yok"
kos env K="$K" bash "$AD/ops/ilk-deneme.sh"; bekle "ikinci çalıştırma reddedilir" 1 "$RC"

adim "arşivin yanındaki tek betik de çalışır (0.1.1 rehberi)"
cp "$DEPO/ops/ilk-deneme.sh" "$W/ilk-deneme.sh"
kos env K="$W/eski-yol" PAKET="$AD" bash "$W/ilk-deneme.sh"; bekle "çıkış" 0 "$RC"

adim "bozuk paket kurulmaz"
cp -R "$W/$AD" "$W/bozuk"; echo "# ek" >> "$W/bozuk/ops/backup.sh"
kos env K="$W/bozuk-k" bash "$W/bozuk/ops/ilk-deneme.sh"; [ "$RC" -ne 0 ] && tamam "reddedildi ($RC)" || hata "bozuk paket kuruldu"
[ ! -e "$W/bozuk-k/veri/guide.sqlite" ] && tamam "veritabanı oluşmadı" || hata "bozuk ikili çalıştırıldı"

adim "rehberin 3. adımı: yönetici ve sunucu"
set -a; . "$K/ayar/guide.env"; set +a; cd "$K/veri"
G=$(ls "$K"/guide-edge_*/bin/guide-edge)
echo deneme-parolasi-1 | "$G" admin:create --username admin --cert "$K/ca-cikti/yonetici.crt" >/dev/null
"$G" serve > "$W/sunucu.log" 2>&1 & PID=$!
HAZIR=hayır
for _ in $(seq 1 30); do
  curl -fsS --max-time 3 --cacert "$K/veri/pki/ca.crt" "https://127.0.0.1:$PORT/api/v1/health/live" >/dev/null 2>&1 && { HAZIR=evet; break; }; sleep 1
done
bekle "sunucu yanıt veriyor" evet "$HAZIR"

adim "yedek ve dış kontrol noktası"
head -c 32 /dev/urandom > "$W/backup.key"; DIS="$W/dis"; mkdir "$DIS"
kos "$G" audit:checkpoint --export-dir "$DIS"; bekle "dış aktarım" 0 "$RC"
kos "$G" backup:create --out "$W/y.gbk" --key-file "$W/backup.key"; bekle "yedek" 0 "$RC"
"$G" admin:recover-network --cidr 127.0.0.0/8 >/dev/null
kos "$G" audit:checkpoint --export-dir "$DIS"; bekle "yedekten sonraki dış aktarım" 0 "$RC"

adim "yedeği ayrı dizinde deneme: sunucu çalışırken"
ONCE="$("$G" audit:verify | grep '"headHash"')"
mkdir "$W/prova"
(
  export GUIDE_DATA_DIR="$W/prova" DATABASE_URL="sqlite://$W/prova/guide.sqlite?mode=rwc"
  cd "$W/prova"
  "$G" backup:restore --in "$W/y.gbk" --key-file "$W/backup.key" && "$G" migrate --force && "$G" audit:verify
) > "$W/cikti" 2>&1 && tamam "geri yükleme, göç, denetim doğrulaması" || { cat "$W/cikti"; hata "deneme başarısız"; }
[ "$(head -c 15 "$W/prova/guide.sqlite")" = "SQLite format 3" ] && tamam "deneme veritabanı oluştu" || hata "deneme veritabanı yok"
bekle "canlı denetim zinciri değişmedi" "$ONCE" "$("$G" audit:verify | grep '"headHash"')"
rm -rf "$W/prova"

adim "geri yükleme: durdur, yükle, göç, dış kontrol noktalarını ayır, başlat"
kos "$G" backup:restore --in "$W/y.gbk" --key-file "$W/backup.key"; [ "$RC" -ne 0 ] && tamam "sunucu açıkken reddedildi" || hata "sunucu açıkken geri yüklendi"
kill "$PID"; wait "$PID" || true; PID=""
kos "$G" backup:restore --in "$W/y.gbk" --key-file "$W/backup.key"; bekle "geri yükleme" 0 "$RC"
kos "$G" migrate --force; bekle "göç" 0 "$RC"
kos "$G" audit:checkpoint --export-dir "$DIS"; bekle "eski çizgi dururken dış aktarım reddedilir" 1 "$RC"
ESKI="$(say_json "$DIS")"; Y="$DIS/onceki-$(date -u +%Y%m%dT%H%M%SZ)"; mkdir "$Y"; mv "$DIS"/*.json "$Y"/
kos "$G" audit:checkpoint --export-dir "$DIS"; bekle "alt dizine taşındıktan sonra dış aktarım" 0 "$RC"
kos "$G" audit:verify --checkpoint-dir "$DIS"; bekle "dış doğrulama" 0 "$RC"
bekle "eski kontrol noktaları duruyor" "$ESKI" "$(say_json "$Y")"
"$G" serve > "$W/sunucu.log" 2>&1 & PID=$!; HAZIR=hayır
for _ in $(seq 1 30); do
  curl -fsS --max-time 3 --cacert "$K/veri/pki/ca.crt" "https://127.0.0.1:$PORT/api/v1/health/live" >/dev/null 2>&1 && { HAZIR=evet; break; }; sleep 1
done
bekle "sunucu yeniden yanıt veriyor" evet "$HAZIR"

echo; echo "Root istemeyen bütün işletim adımları geçti."
