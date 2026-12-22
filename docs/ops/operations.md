# İşletim — izleme, disk, log, sertifikalar, denetim

Bu belgedeki komutlar Pi üzerindeki kurulumu varsayar (bkz. [install.md](install.md)). Kolaylık için:

```sh
ge() { sudo bash -c 'set -a; . /etc/guide/guide.env; set +a; cd /var/lib/guide; exec runuser -u guide -- /opt/guide/current/bin/guide-edge "$@"' _ "$@"; }
```

Bu kabuk işlevi edge komutlarını servisle aynı ortamda ve `guide` kullanıcısıyla çalıştırır.

## İzleme

| Ne | Nasıl | Eşik / beklenen |
|---|---|---|
| Hazır | `curl -fsS --cacert /var/lib/guide/pki/ca.crt --resolve guide.kurum.local:8443:10.20.0.5 https://guide.kurum.local:8443/api/v1/health/ready` | 200 `ready`. 503 dönüyorsa `checks` alanında database, schema, disk, clock veya cleanupWorker false'tur |
| Canlı | `.../api/v1/health/live` | 200 |
| Ölçümler | `.../api/v1/metrics` (servis anahtarı, `SERVICE` rolü) | kuyruk, bayt, en eski kayıt |
| Servis | `systemctl status guide-edge`, `systemctl is-failed guide-edge` | active (running) |
| Sıcaklık | `vcgencmd measure_temp`, `cat /sys/class/thermal/thermal_zone0/temp` | < 80 °C; kısma için `vcgencmd get_throttled` = 0x0 |
| Panel | `/admin/` → Genel bakış | kuyruk, disk ve son temizlik |

## Disk alarmı

- `guide-disk-alarm.timer` 5 dakikada bir `ops/disk-alarm.sh` çalıştırır. Serbest alan %20'nin
  altında UYARI, %15'in altında KRİTİK kaydı yazar: `journalctl -t guide-disk-alarm`.
- Edge serbest alan `GUIDE_MIN_FREE_PERCENT` (varsayılan %10) altına inince yeni yüklemeleri 507 ile
  reddeder ve `/health/ready` 503 döner (T12: alan yetersizliği yerelde doğrulandı).
- Yer açmak için önce süresi dolmuş kayıtlar temizlenir: `ge guide:cleanup`. Sonra yedekler
  düğüm dışına taşınıp silinir: `/var/lib/guide/backups`.

## Log

Loglar journald'a yazılır (`LOG_CHANNEL=stderr`), dosya yoktur, bu yüzden logrotate gerekmez
(`ops/logrotate/README.md`). Sınırlar `/etc/systemd/journald.conf.d/guide.conf` içindedir:
500 MB, 30 gün.

```sh
journalctl -u guide-edge -e
journalctl -u guide-edge --since "1 hour ago" -p warning
journalctl -u guide-edge --since today -o json > /media/usb/guide-log-$(date +%F).json   # inceleme için dışa aktarma
```

Loglar dosya içeriği, parola, belirteç veya anahtar içermez ([data-inventory.md](https://github.com/tialkan/guide/blob/main/docs/security/data-inventory.md)).

## Sertifikalar ve ara CA

| Sertifika | Ömür | Yenileme |
|---|---|---|
| Cihaz (çalışan) | 90 gün (ara CA keser) | İstemci süre dolmadan kendisi yeniler: `guide renew-cert` veya masaüstü otomatik. Yanıt kaybında 5 dk içinde kurtarma vardır (ADR 0008). Süre kaçarsa yeni kayıt kodu ile `guide enroll --reenroll --code …` |
| Ara CA (edge) | ≤ 365 gün | Bitmeden 30 gün önce aşağıdaki adımlar |
| Sunucu | kök CA keser | Aşağıdaki adımlar |
| Yönetici tarayıcı | kök CA keser | `pki:issue-device --allow-ca-host-key` ile yeni sertifika, ardından `ge admin:set-cert --username admin --cert <yeni.crt>` |
| Kök CA | uzun | Çevrimdışı; değişirse tüm zincir yeniden kurulur |

Kalan süre:
`openssl x509 -noout -enddate -in /etc/guide/pki/issuing-ca.crt`. Aynı komut
`/var/lib/guide/pki/server.crt` için de çalışır. Bu makinede `cargo xtask doctor` aynı denetimi yapar.

**Ara CA yenileme** (CA makinesinde, ardından edge'de):

```sh
# CA makinesi
./bin/guide-edge pki:issue-intermediate --ca-dir /media/ca-offline --domain guide.kurum.local --days 365 \
    --out-cert issuing-ca.crt --out-key issuing-ca.key
# edge
sudo install -o root -g guide -m 0640 issuing-ca.crt /etc/guide/pki/issuing-ca.crt
sudo install -o guide -g guide -m 0600 issuing-ca.key /etc/guide/pki/issuing-ca.key
sudo systemctl restart guide-edge     # hazır doğrulaması: install.md §8
shred -u issuing-ca.key               # CA makinesindeki kopya
```

Eski ara CA'nın kestiği cihaz sertifikaları, kök aynı kaldığı sürece süreleri bitene kadar
geçerlidir. Sonraki yenilemede yeni ara CA ile kesilir.

**Sunucu sertifikası yenileme:** `pki:init` var olan `server.key`'i değiştirmez. Bu yüzden CA
makinesinde boş bir çıktı dizini (`GUIDE_DATA_DIR=$PWD/edge-out-YYYY`) ile
`pki:init --ca-dir /media/ca-offline --root --name guide.kurum.local --name 10.20.0.5` çalıştırılır;
var olan kök kullanılır. Yeni `server.crt/server.key` [install.md §4](install.md#4-kurulum-betiği-ayar-dosyası-ve-politika-cidr)
tablosundaki izinlerle kopyalanır, ardından `systemctl restart guide-edge`.

**CRL:** Ara CA'nın imzaladığı iptal listesi `GET /pki/crl` adresindedir. Edge kendi
doğrulayıcısında bu listeyi uygular. İptal panelden (Cihazlar → İptal) yapılır; oturum hemen biter.
Kontrol: `curl -fsS --cacert /var/lib/guide/pki/ca.crt --resolve guide.kurum.local:8443:10.20.0.5 https://guide.kurum.local:8443/pki/crl | openssl crl -noout -text | head` (PEM; `Content-Type: application/x-pem-file`, istemci sertifikası gerekmez, CIDR denetimi uygulanır).

**Anahtar yenileme:**
- Cihaz imza ve sarma anahtarları istemcide yenilenir; anahtar sürümü artar, eskiler yalnız yerel geçmişi açmak için saklanır.
- Denetim imza anahtarı (`/etc/guide/audit.key`) değiştirilirse eski kontrol noktaları eski açık
  anahtarla doğrulanır. Bu yüzden değiştirmeden önce bir kontrol noktası alınıp düğüm dışına kopyalanır.
- `APP_KEY` değişirse panel oturumları düşer.

## Denetim kontrol noktaları (düğüm dışına)

`guide-checkpoint.timer` günde bir kez `audit:checkpoint` çalıştırır. İmzalı kontrol noktası
`/var/lib/guide/checkpoints/` altına yazılır. Bunlar **düğüm dışına** kopyalanır; kesilme ve değişiklik
ancak dışarıdaki kopyaya karşı kanıtlanabilir.

```sh
ge audit:checkpoint
rsync -a /var/lib/guide/checkpoints/ denetci@arsiv.kurum.local:/guide/checkpoints/edge-1/    # veya USB
ge audit:verify --checkpoint /media/usb/checkpoints/<en-son>.json        # dış kopyaya karşı doğrula
```

`audit:verify` tutarsızlıkta 1 ile çıkar. Değişiklik, boşluk ya da kontrol noktasının gerisinde
kesilme raporlanır (T10).

### Otomatik dış aktarım (F-07)

`guide-audit-export.timer` her gün 02:30'da (±15 dk) `audit:checkpoint --export-dir /mnt/guide-audit`
çalıştırır, ardından `audit:verify --checkpoint-dir /mnt/guide-audit` ile dizindeki **tüm** dış
kontrol noktalarına karşı doğrular.

- Hedef **ayrı bir bağlama** olmalıdır (kurum dosya sunucusu NFS/SMB ya da ayrı disk); düğümün kök
  diski değil. Birim `AssertPathIsMountPoint=/mnt/guide-audit` taşır: bağlama yoksa birim
  **başarısız** olur (sessizce atlanmaz) ve hata `journalctl -u guide-audit-export` içinde görünür.
- Komut hedef dizini **oluşturmaz**; yoksa 1 ile çıkar ve `guide::audit` hedefine hata yazar.
- Yazmadan önce hedefte zaten bulunan kontrol noktalarının imzası ve zincirle sürekliliği
  doğrulanır; uyuşmazlıkta (başka düğümün dosyası, değiştirilmiş zincir, bozuk dosya) yeni dosya
  yazılmaz. Dosya geçici adla yazılıp `fsync` + yeniden adlandırma ile atomik olarak yerleşir.
- Hedefte `guide` kullanıcısının yalnız yazma/okuma yetkisi olmalı; silme yetkisi arşiv tarafında
  kısıtlanmalıdır (WORM/anlık görüntü önerilir).

Etkinleştirme (bağlama kurulduktan sonra):

```sh
sudo mkdir -p /mnt/guide-audit && sudo mount /mnt/guide-audit     # /etc/fstab kaydı kurumca
sudo chown guide:guide /mnt/guide-audit && sudo chmod 0750 /mnt/guide-audit
sudo systemctl enable --now guide-audit-export.timer
sudo systemctl start guide-audit-export.service && journalctl -u guide-audit-export -n 20
```

### Saklama dönemi kapanışı (F-06)

Temizlik işçisi `audit_retention_days` süresini aşan denetim olaylarını imzalı bir **dönem
kapanışıyla** arşivler: önce `audit.period.close` olayı ve bir kontrol noktası eklenir, olaylar
`/var/lib/guide/audit-archive/period-<ilk>-<son>.jsonl` dosyasına `fsync` ile yazılır, dönem kaydı
(son seq, son özet, arşiv SHA-256) denetim anahtarıyla imzalanır ve ancak ondan sonra satırlar
silinir. Kalan zincir dönemin son özetine bağlanır; `audit:verify` bunu `archivedTo` alanıyla
gösterir. Arşiv dosyaları da düğüm dışına (ör. `/mnt/guide-audit/archive/`) kopyalanmalıdır.
`ops/backup.sh` onları yedek anahtarıyla şifreli paketler (`backup-restore.md`).
Süreler ve gerekçe: `docs/security/retention.md`.
