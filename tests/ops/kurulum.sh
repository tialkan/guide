#!/usr/bin/env bash
# ops/ betiklerinin gerçek systemd üzerinde sınanması. Yalnız atılabilir bir makinede (CI) çalıştırın:
# /opt/guide, /etc/guide ve /var/lib/guide yollarını kullanır, sonunda siler.
#   sudo KABUL=evet [SAHA=<guide-field ikilisi>] bash tests/ops/kurulum.sh <guide-edge_X_amd64.tar.gz>
# SAHA verilirse gerçek bir cihaz kaydedilir ve ara CA ile sunucu sertifikası değişimi onunla sınanır.
# Paketteki ikili kullanılır, ops/ dosyaları bu depodan alınır.
set -euo pipefail
[ "${KABUL:-}" = evet ] && [ "$(id -u)" -eq 0 ] || { echo "root ve KABUL=evet gerekli" >&2; exit 2; }
[ ! -e /opt/guide ] && [ ! -e /etc/guide ] || { echo "bu makinede GUIDE kurulu; test çalıştırılmadı" >&2; exit 2; }
TAR="$(readlink -f "$1")"; DEPO="$(cd "$(dirname "$0")/../.." && pwd)"
W="$(mktemp -d)"; chmod 755 "$W"; DATA=/var/lib/guide; OPT=/opt/guide
mkdir "$W/ham"; tar xzf "$TAR" -C "$W/ham" --strip-components=1
# 0.1.0 ikilisi arşiv şifrelemeyi ve geri yüklemede cihazları onaya döndürmeyi bilmez; ilgili beklentiler ayrılır.
grep -aq 'backup:seal-archive' "$W/ham/bin/guide-edge" && YENI=evet || YENI=hayır

ADIM=""
adim() { ADIM="$1"; printf '\n### %s\n' "$1"; }
tamam() { printf 'GEÇTİ  %s\n' "$*"; }
hata() { printf 'KALDI  [%s] %s\n' "$ADIM" "$*" >&2; journalctl -u guide-edge -u guide-backup -u "mnt*.mount" -n 30 --no-pager >&2 || true; exit 1; }
bekle() { [ "$2" = "$3" ] && tamam "$1: $3" || hata "$1: beklenen '$2', gelen '$3'"; }
kos() { local rc=0; "$@" || rc=$?; RC=$rc; }
calisiyor() { systemctl is-active guide-edge.service || true; }
hazir() { curl -fsS --max-time 3 --cacert $DATA/pki/ca.crt --resolve guide.test:8443:127.0.0.1 https://guide.test:8443/api/v1/health/ready >/dev/null 2>&1 && echo evet || echo hayır; }
bekle_hazir() { for _ in $(seq 1 30); do [ "$(hazir)" = evet ] && return 0; sleep 1; done; return 0; }
surum() { basename "$(readlink -f $OPT/current)"; }
paket() { # $1 sürüm, $2 = bozuk: serve hemen çıkar
  local d="$W/p-$1"; cp -a "$W/ham" "$d"; rm -rf "$d/ops"; cp -a "$DEPO/ops" "$d/ops"
  sed -i "s/\"version\": \".*\"/\"version\": \"$1\"/" "$d/VERSION.json"
  if [ "${2:-}" = bozuk ]; then
    mv "$d/bin/guide-edge" "$d/bin/guide-edge.asil"
    printf '#!/bin/sh\n[ "$1" = serve ] && exit 1\nexec "$(dirname "$(readlink -f "$0")")/guide-edge.asil" "$@"\n' > "$d/bin/guide-edge"
    chmod 755 "$d/bin/guide-edge"
  fi
  ( cd "$d" && find . -type f ! -name SHA256SUMS -print0 | xargs -0 sha256sum > SHA256SUMS )
  echo "$d"
}
kur() { local d="$1"; shift; kos bash "$d/ops/install.sh" "$@" > "$W/kur.log" 2>&1; cat "$W/kur.log"; }
yedek_uyarisi() { grep -q 'düzenli yedek kurulu değil' "$W/kur.log" && echo var || echo yok; }
duz_sqlite() { # yedek dizininde düz SQLite başlığı taşıyan dosyalar
  find $DATA/backups -type f | while read -r f; do if [ "$(head -c 15 "$f" | tr -d '\0')" = "SQLite format 3" ]; then echo "$f"; fi; done
}

adim "hazırlık: ayrı veri diski"
truncate -s 2G "$W/disk.img"; mkfs.ext4 -q "$W/disk.img"; mkdir -p $DATA; mount -o loop "$W/disk.img" $DATA
A="$(paket 9.0.0)"; B="$(paket 9.0.1)"; C="$(paket 9.0.2 bozuk)"; D="$(paket 9.0.3)"

adim "ilk kurulum, --no-start"
kur "$A" --no-start; bekle "çıkış" 0 "$RC"; bekle "servis" inactive "$(calisiyor)"
bekle "yedek anahtarı" "root:guide 640 32" "$(stat -c '%U:%G %a %s' /etc/guide/backup.key)"; ANAHTAR="$(sha256sum < /etc/guide/backup.key)"
bekle "düzenli yedek uyarısı" var "$(yedek_uyarisi)"
bekle "yedek zamanlayıcısı" disabled "$(systemctl is-enabled guide-backup.timer || true)"
mkdir -p "$W/edge-out"
( export APP_ENV=production APP_KEY="base64:$(head -c32 /dev/urandom | base64)" GUIDE_DATA_DIR="$W/edge-out" DATABASE_URL="sqlite://$W/ca.sqlite?mode=rwc"
  "$A/bin/guide-edge" pki:init --ca-dir "$W/ca" --root --name guide.test
  "$A/bin/guide-edge" pki:issue-intermediate --ca-dir "$W/ca" --domain guide.test --days 30 --out-cert "$W/ara.crt" --out-key "$W/ara.key"
  "$A/bin/guide-edge" pki:issue-device --ca-dir "$W/ca" --label yonetici --out "$W/yonetici.crt" --allow-ca-host-key )
install -o guide -g guide -m 0644 "$W/edge-out/pki/server.crt" "$W/edge-out/pki/ca.crt" $DATA/pki/
install -o guide -g guide -m 0600 "$W/edge-out/pki/server.key" $DATA/pki/
install -o root -g guide -m 0640 "$W/ara.crt" /etc/guide/pki/issuing-ca.crt
install -o guide -g guide -m 0600 "$W/ara.key" /etc/guide/pki/issuing-ca.key
sed -i -e 's|^APP_URL=.*|APP_URL=https://guide.test:8443|' -e 's|^GUIDE_LISTEN=.*|GUIDE_LISTEN=127.0.0.1:8443|' \
  -e 's|^GUIDE_ALLOWED_CIDRS=.*|GUIDE_ALLOWED_CIDRS=127.0.0.0/8|' /etc/guide/guide.env
systemctl start guide-edge guide-disk-alarm.timer guide-checkpoint.timer; bekle_hazir
bekle "hazır" evet "$(hazir)"

adim "kontrol noktası durmuş sunucuyu başlatmaz"
systemctl stop guide-edge
kos systemctl start guide-checkpoint.service; [ "$RC" -ne 0 ] && tamam "kontrol noktası çalışmadı" || hata "kontrol noktası edge kapalıyken çalıştı"
bekle "servis" inactive "$(calisiyor)"
systemctl start guide-edge; bekle_hazir
kos systemctl start guide-checkpoint.service; bekle "edge açıkken kontrol noktası" 0 "$RC"
kos systemctl start guide-disk-alarm.service; bekle "disk alarmı" 0 "$RC"

adim "düğüm dışı yedek yalnız bağlı hedefe yazılır"
# CI makinesinin fstab dosyasında olmayan bir disk için /mnt satırı bulunabilir. RequiresMountsFor üst dizinleri de
# bekler, birim o yüzden başlamazdı.
if grep -E "^[^#].*[[:space:]]/mnt[[:space:]]" /etc/fstab && ! mountpoint -q /mnt; then
  sed -i -E "s|^([^#].*[[:space:]]/mnt[[:space:]].*)|# \1|" /etc/fstab; systemctl daemon-reload
fi
systemctl list-units --all --no-pager --no-legend "mnt*.mount" || true
mkdir -p /mnt/guide-backup
kos systemctl start guide-backup.service; [ "$RC" -ne 0 ] && tamam "bağlama yokken hata ($RC)" || hata "bağlama yokken yedek alındı"
bekle "bağlanmamış dizin boş" 0 "$(find /mnt/guide-backup -type f | wc -l)"
truncate -s 200M "$W/yedek.img"; mkfs.ext4 -q "$W/yedek.img"; mount -o loop "$W/yedek.img" /mnt/guide-backup
chown guide:guide /mnt/guide-backup; chmod 0750 /mnt/guide-backup
if [ "$YENI" = evet ]; then
  kos systemctl start guide-backup.service; bekle "bağlıyken yedek" 0 "$RC"
  bekle "yedek dosyası" 1 "$(find /mnt/guide-backup -maxdepth 1 -name 'guide-*.gbk' | wc -l)"
  ( cd /mnt/guide-backup && sha256sum -c --quiet guide-*.gbk.sha256 ) && tamam "özet" || hata "yedek özeti tutmuyor"
  bekle "yedeğin sahibi" guide "$(stat -c %U /mnt/guide-backup/guide-*.gbk)"
fi
systemctl enable --now guide-backup.timer
kur "$A"; bekle "çıkış" 0 "$RC"; bekle "zamanlayıcı etkinken uyarı" yok "$(yedek_uyarisi)"
bekle "yedek anahtarı değişmedi" "$ANAHTAR" "$(sha256sum < /etc/guide/backup.key)"
systemctl disable --now guide-backup.timer; umount /mnt/guide-backup

adim "yükseltme ve aynı sürümü yeniden kurma"
kur "$B"; bekle "çıkış" 0 "$RC"; bekle "sürüm" 9.0.1 "$(surum)"
KAYIT="$(cat $DATA/backups/LAST_PRE_MIGRATION)"
bekle "yedeği alan sürüm" "$OPT/releases/9.0.0" "$(sed -n 1p $DATA/backups/LAST_PRE_MIGRATION)"
sleep 1; kur "$B"; bekle "çıkış" 0 "$RC"
bekle "göç öncesi kayıt değişmedi" "$KAYIT" "$(cat $DATA/backups/LAST_PRE_MIGRATION)"

adim "yedekten sonra yarıda kalan kurulum eski sürümü yeniden başlatır"
chattr +i $OPT/releases; kur "$D"; chattr -i $OPT/releases
[ "$RC" -ne 0 ] && tamam "kurulum durdu ($RC)" || hata "kurulum başarısız olmalıydı"
bekle_hazir; bekle "sürüm" 9.0.1 "$(surum)"; bekle "hazır" evet "$(hazir)"

adim "geri yükleme hataları çalışan sürümü kapatmaz"
kos bash $OPT/current/ops/rollback.sh --restore-pre-migration --key-file /yok; bekle "anahtar yok" 21 "$RC"; bekle "servis" active "$(calisiyor)"
head -c 32 /dev/urandom > /etc/guide/yanlis.key; chown root:guide /etc/guide/yanlis.key; chmod 640 /etc/guide/yanlis.key
kos bash $OPT/current/ops/rollback.sh --restore-pre-migration --key-file /etc/guide/yanlis.key; bekle "yanlış anahtar" 22 "$RC"
bekle_hazir; bekle "sürüm" 9.0.1 "$(surum)"; bekle "hazır" evet "$(hazir)"

adim "sürekli çöken sürümden geri dönüş"
kur "$C"; bekle "çıkış" 16 "$RC"; bekle "sürüm" 9.0.2 "$(surum)"
kos bash $OPT/current/ops/rollback.sh; bekle "geri alma" 0 "$RC"; bekle "sürüm" 9.0.1 "$(surum)"
kos bash $OPT/current/ops/rollback.sh --restore-pre-migration; bekle "başka sürüme ait yedek" 21 "$RC"; bekle "servis" active "$(calisiyor)"

adim "paket ve göç öncesi yedekle geri dönüş"
kur "$D"; bekle "çıkış" 0 "$RC"
[ "$YENI" = evet ] && BEKLENEN=0 || BEKLENEN=23
kos bash $OPT/current/ops/rollback.sh --restore-pre-migration; bekle "geri alma" "$BEKLENEN" "$RC"; bekle "sürüm" 9.0.1 "$(surum)"
bekle_hazir; bekle "hazır" evet "$(hazir)"
if [ "$YENI" = evet ]; then
  bekle "düz veritabanı kopyası" "" "$(duz_sqlite)"
  ESKI_DB="$(find $DATA/backups -name 'guide.sqlite.rolledback-*.tar.gz.gbk')"
  install -d -o guide -g guide "$W/eski-db"
  ( set -a; . /etc/guide/guide.env; set +a; cd $DATA; runuser -u guide -- $OPT/current/bin/guide-edge backup:open-archive --in "$ESKI_DB" --out "$W/eski-db/db.tar.gz" --key-file /etc/guide/backup.key )
  tar -xzf "$W/eski-db/db.tar.gz" -C "$W/eski-db"
  bekle "saklanan kopya açılıyor" "SQLite format 3" "$(head -c 15 "$W"/eski-db/guide.sqlite.rolledback-*Z)"
fi

adim "30 günü geçen kopyalar silinir, geri dönüşün yedeği kalır"
eskit() { runuser -u guide -- touch -d '40 days ago' "$1"; }
SAKLI="$(sed -n 2p $DATA/backups/LAST_PRE_MIGRATION)"; eskit "$SAKLI"
eskit "$DATA/backups/pre-migrate-1.0.0-20200101T000000Z.gbk"; eskit "$DATA/backups/guide.sqlite.rolledback-20200101T000000Z"
kos systemctl start guide-checkpoint.service; bekle "kontrol noktası" 0 "$RC"
[ ! -e $DATA/backups/guide.sqlite.rolledback-20200101T000000Z ] && tamam "eski veritabanı günlük birimde silindi" || hata "eski veritabanı duruyor"
if [ "$YENI" = evet ]; then
  eskit "$DATA/backups/guide.sqlite.rolledback-20200101T000000Z.tar.gz.gbk"
  bash $OPT/current/ops/backup.sh >/dev/null
  bekle "eski kopyalar" 0 "$(find $DATA/backups -name '*-20200101T000000Z*' | wc -l)"
  [ -f "$SAKLI" ] && tamam "LAST_PRE_MIGRATION yedeği duruyor" || hata "geri dönüşün yedeği silindi"
fi

adim "yedek budama"
install -d -o guide -g guide $DATA/audit-archive $DATA/checkpoints
echo '{"seq":1}' > $DATA/audit-archive/period-1-1.jsonl
if [ "$YENI" = evet ]; then
  for t in audit-archive checkpoints; do tar -C $DATA -czf "$DATA/backups/$t-20200101T000000Z.tar.gz" "$t"; done # 0.1.0'dan kalan
  bash $OPT/current/ops/backup.sh --keep 2 >/dev/null; sleep 1
  tar -tzf $DATA/backups/audit-archive-20200101T000000Z.tar.gz >/dev/null && tamam "eski şifresiz arşiv okunuyor"
  for _ in 1 2; do bash $OPT/current/ops/backup.sh --keep 2 >/dev/null; sleep 1; done
  for d in 'guide-*.gbk' 'audit-archive-*.tar.gz.gbk' 'checkpoints-*.tar.gz.gbk'; do
    bekle "$d" 2 "$(find $DATA/backups -maxdepth 1 -name "$d" | wc -l)"
  done
  bekle "şifresiz arşiv" 0 "$(find $DATA/backups -maxdepth 1 -name '*.tar.gz' | wc -l)"
  touch $DATA/backups/guide-2099010{1,2}T000000Z.gbk; bash $OPT/current/ops/backup.sh --keep 2 > "$W/son"
  [ -f "$(cat "$W/son")" ] && tamam "saat geri kaymışken yeni yedek silinmedi" || hata "yeni yedek hemen budandı"
  rm -f $DATA/backups/guide-2099*; bash $OPT/current/ops/backup.sh --keep 2 >/dev/null
  adim "denetim arşivi yedek anahtarıyla açılır"
  ARSIV="$(find $DATA/backups -name 'audit-archive-*.gbk' | sort | tail -n 1)"
  bekle "izin" 600 "$(stat -c %a "$ARSIV")"
  kos tar -tzf "$ARSIV"; [ "$RC" -ne 0 ] && tamam "anahtarsız açılmıyor" || hata "arşiv şifresiz"
  install -d -o guide -g guide "$W/ac"
  ac() ( set -a; . /etc/guide/guide.env; set +a; cd $DATA; runuser -u guide -- $OPT/current/bin/guide-edge backup:open-archive --in "$ARSIV" --out "$W/ac/arsiv.tar.gz" --key-file "$1" )
  kos ac /etc/guide/yanlis.key; [ "$RC" -ne 0 ] && [ ! -e "$W/ac/arsiv.tar.gz" ] && tamam "yanlış anahtar reddedildi" || hata "yanlış anahtarla açıldı"
  kos ac /etc/guide/backup.key; bekle "açma" 0 "$RC"
  bekle "içerik" "$(cat $DATA/audit-archive/period-1-1.jsonl)" "$(tar -xzOf "$W/ac/arsiv.tar.gz" audit-archive/period-1-1.jsonl)"
  adim "anahtar yoksa yedek dosyası yazılmaz"
  ONCEKI="$(find $DATA/backups -type f | wc -l)"
  kos bash $OPT/current/ops/backup.sh --key-file /etc/guide/yok.key; bekle "anahtar yok" 30 "$RC"
  bekle "dosya sayısı" "$ONCEKI" "$(find $DATA/backups -type f | wc -l)"
else
  echo "ATLANDI  yedek budama ve arşiv şifreleme: paketteki ikili 0.1.1'den eski"
fi

adim "kaldırıp yeniden kurma, kullanıcı numarası değişir"
ESKI="$(id -u guide)"; ONCE="$(find $DATA/backups -name 'pre-migrate-*' | wc -l)"
bash $OPT/current/ops/uninstall.sh; useradd --system --uid "$ESKI" guide-yer-tutucu
kur "$B"; bekle "çıkış" 0 "$RC"; bekle "hazır" evet "$(hazir)"
[ "$(id -u guide)" != "$ESKI" ] && tamam "yeni kullanıcı numarası" || hata "sınama koşulu oluşmadı"
bekle "yeni göç öncesi yedek" $((ONCE + 1)) "$(find $DATA/backups -name 'pre-migrate-*' | wc -l)"

adim "ara CA ve sunucu sertifikası değişimi (docs/ops/operations.md)"
if [ -n "${SAHA:-}" ]; then
  echo '127.0.0.1 guide.test # guide-sinama' >> /etc/hosts
  printf 'deneme-parolasi-1' > "$W/parola"; chmod 600 "$W/parola"
  ( set -a; . /etc/guide/guide.env; set +a; cd $DATA; install -o guide -m 0644 "$W/yonetici.crt" "$W/ac-yonetici.crt"
    runuser -u guide -- $OPT/current/bin/guide-edge admin:create --username admin --cert "$W/ac-yonetici.crt" < "$W/parola" )
  "$SAHA" setup --edge https://guide.test:8443 --ca $DATA/pki/ca.crt --admin-cert "$W/yonetici.crt" --admin-key "$W/yonetici.key" \
    --admin-password-file "$W/parola" --clients "$W/istemci" --users ayse
  baglan() { kos "$SAHA" agent sync --clients "$W/istemci" --profile ayse; bekle "$1" 0 "$RC"; }
  baglan "kayıtlı cihaz, değişimden önce"
  konu() { openssl x509 -noout -subject -in "$1"; }
  ( export APP_ENV=production APP_KEY="base64:$(head -c32 /dev/urandom | base64)" GUIDE_DATA_DIR="$W/edge-out-2" DATABASE_URL="sqlite://$W/ca.sqlite?mode=rwc"
    "$A/bin/guide-edge" pki:issue-intermediate --ca-dir "$W/ca" --domain guide.test --days 365 --out-cert "$W/ara-yeni.crt" --out-key "$W/ara-yeni.key"
    "$A/bin/guide-edge" pki:init --ca-dir "$W/ca" --root --name guide.test )
  [ "$(konu "$W/ara.crt")" != "$(konu "$W/ara-yeni.crt")" ] && tamam "yeni ara CA'nın adı farklı" || hata "yeni ara CA eskisinin adını taşıyor; eski cihazlar TLS'te düşer"
  install -o root -g guide -m 0640 "$W/ara-yeni.crt" /etc/guide/pki/issuing-ca.crt
  install -o guide -g guide -m 0600 "$W/ara-yeni.key" /etc/guide/pki/issuing-ca.key
  systemctl restart guide-edge; bekle_hazir; bekle "yeni ara CA ile hazır" evet "$(hazir)"
  baglan "önceden kayıtlı cihaz, yeni ara CA ile"
  ESKI_IZ="$(sha256sum < $DATA/pki/server.crt)"
  install -o guide -g guide -m 0644 "$W/edge-out-2/pki/server.crt" $DATA/pki/
  install -o guide -g guide -m 0600 "$W/edge-out-2/pki/server.key" $DATA/pki/
  systemctl restart guide-edge; bekle_hazir; bekle "yeni sunucu sertifikasıyla hazır" evet "$(hazir)"
  [ "$ESKI_IZ" != "$(sha256sum < $DATA/pki/server.crt)" ] && tamam "sunucu sertifikası değişti" || hata "sunucu sertifikası aynı kaldı"
  baglan "önceden kayıtlı cihaz, yeni sunucu sertifikasıyla"
  sed -i '/# guide-sinama$/d' /etc/hosts
else
  echo "ATLANDI  ara CA değişimi: SAHA verilmedi (cargo build -p guide-field)"
fi

adim "veri diski çözülünce disk alarmı başarısız görünür"
systemctl stop guide-edge guide-disk-alarm.timer guide-checkpoint.timer; umount $DATA
kos systemctl start guide-disk-alarm.service; [ "$RC" -ne 0 ] && tamam "alarm çıkışı $RC" || hata "alarm sustu"
bekle "alarm birimi" failed "$(systemctl is-failed guide-disk-alarm.service || true)"
systemctl reset-failed guide-disk-alarm.service

adim "--allow-rootfs ayarı yazılır, sonraki kurulumda kalkar"
kur "$B" --allow-rootfs --no-start; bekle "çıkış" 0 "$RC"
bekle "geçersiz kılma dosyaları" 1 "$(find /etc/systemd/system -name rootfs.conf | wc -l)"
kos systemctl start guide-disk-alarm.service; bekle "disk alarmı" 0 "$RC"
rm -rf "${DATA:?}"/*; mount -o loop "$W/disk.img" $DATA
kur "$B"; bekle "çıkış" 0 "$RC"; bekle "geçersiz kılma dosyaları" 0 "$(find /etc/systemd/system -name rootfs.conf | wc -l)"

adim "temizlik"
bash $OPT/current/ops/uninstall.sh; userdel guide-yer-tutucu; umount $DATA; rmdir /mnt/guide-backup; rm -rf "$W" /etc/guide
echo; echo "Bütün kurulum adımları geçti."
