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
| Ölçümler | `.../api/v1/metrics` (servis anahtarı, `SERVICE` rolü) | kuyruk, bayt, en eski kayıt. 0.1.2 ve sonrasında `certificates` (bitiş ve kalan gün), `lastBackupAt` ve `ldap` (son eşitleme, son hata) da vardır |
| Servis | `systemctl status guide-edge`, `systemctl is-failed guide-edge` | active (running) |
| Sıcaklık | `vcgencmd measure_temp`, `cat /sys/class/thermal/thermal_zone0/temp` | < 80 °C; kısma için `vcgencmd get_throttled` = 0x0 |
| Panel | `/admin/` → Genel bakış | kuyruk, disk ve son temizlik |
| Saat | `timedatectl show -p NTPSynchronized --value` | `yes` ([install.md](install.md#saat)) |

### Saat bekçisi

0.1.2 ve sonrasında sunucu şüpheli saatte **süre doldurmaz ve silmez**. `/health/ready` 503 döner, `checks` içinde `clock` false olur ve
günlüğe `system clock jumped` yazılır. İki durumda devreye girer:

- Sunucu çalışırken sistem saati bir saatten fazla ileri ya da geri atlarsa. Başlangıçtan sonraki ilk 10 dakikadaki düzeltme olağan sayılır.
- Sunucu, son gördüğü saatten bir saatten fazla geride başlarsa. Son görülen saat `/var/lib/guide/clock-last-seen` dosyasındadır.

Aynı dosya sayesinde makine yeniden başlatılmadıkça sıçramayı yeni süreçler de görür: `guide-edge` servisini yeniden başlatmak bekçiyi kaldırmaz,
elle çalıştırılan `guide:cleanup` da süreye göre hiçbir şey silmez, dosyanın adını yazar ve 1 ile çıkar.

**Önce saati düzeltin.** Makine yeniden başladıktan sonra ileride olan bir saat, uzun süre kapalı kalmış bir düğümden ayırt edilemez ve doğru kabul
edilir; süresi dolmamış içerik silinebilir. Bu durumda günlüğe `the clock is ahead of the last time this node saw` uyarısı yazılır.

1. `timedatectl` ile saati ve NTP'yi düzeltin. Saat yanlışken makineyi yeniden başlatmayın.
2. Hazır ucuna yeniden bakın. Saat düzelince bekçi kendiliğinden kalkar.
3. Hâlâ 503 ise ve **saatin doğru olduğundan eminseniz** kayıtlı saat yanlıştır (ör. saat uzun süre yanlış kalmış, şimdi düzeltilmiştir):
   `sudo rm /var/lib/guide/clock-last-seen`. Sunucu o anki saati doğru kabul eder; yeniden başlatma gerekmez.

### Başka bir makineden yoklama

Düğümdeki alarmlar yalnız düğümün günlüğüne yazılır; düğüm susarsa onlar da susar. Hazır ucunu kurumun izleme
sistemi ya da başka bir Linux makine dakikada bir yoklasın. Bu yoklama donan sunucuyu, elektrik kesintisini,
bağlanmayan veri diskini, dolan diski ve biten sunucu sertifikasını yakalar. Yoklayan makinenin adresi
`GUIDE_ALLOWED_CIDRS` ve panel politikası içinde olmalıdır. İstemci sertifikası ve parola gerekmez.

`/usr/local/bin/guide-yokla` (yoklayan makinede; `ca.crt` düğümden kopyalanır):

```sh
#!/bin/sh
# Üst üste 3 başarısız yoklamada bir kez uyarır, düzelince bir kez haber verir.
URL=https://guide.kurum.local:8443/api/v1/health/ready
SAYAC=/var/lib/guide-yokla/hata
mkdir -p "${SAYAC%/*}"
N=$(cat "$SAYAC" 2>/dev/null || echo 0)
if curl -fsS --max-time 10 --cacert /etc/guide-yokla/ca.crt "$URL" >/dev/null 2>&1; then
  [ "$N" -ge 3 ] && logger -p daemon.notice -t guide-yokla "GUIDE yeniden hazır"
  echo 0 > "$SAYAC"
else
  N=$((N + 1)); echo "$N" > "$SAYAC"
  [ "$N" -eq 3 ] && logger -p daemon.crit -t guide-yokla "GUIDE hazır değil: $URL"
fi
exit 0
```

`/etc/cron.d/guide-yokla` satırı: `* * * * * root /usr/local/bin/guide-yokla`. `logger` satırlarının yerine
kurumun e-posta ya da izleme komutu konabilir. Bildirimin kime gideceğine kurum karar verir.

## Disk alarmı

- `guide-disk-alarm.timer` 5 dakikada bir `ops/disk-alarm.sh` çalıştırır. Serbest alan %20'nin
  altında UYARI, %15'in altında KRİTİK kaydı yazar: `journalctl -t guide-disk-alarm`.
- Veri diski bağlı değilse edge hiç başlamaz. Betik bu durumda KRİTİK kayıt yazar ve 1 ile çıkar;
  `systemctl is-failed guide-disk-alarm.service` `failed` döner. 0.1.1 ve öncesinde alarm bu durumda susar.
- Edge serbest alan `GUIDE_MIN_FREE_PERCENT` (varsayılan %10) altına inince yeni yüklemeleri 507 ile
  reddeder ve `/health/ready` 503 döner (T12: alan yetersizliği yerelde doğrulandı).
- Yer açmak için önce süresi dolmuş kayıtlar temizlenir: `ge guide:cleanup` (saat şüpheliyken silmez, 1 ile çıkar: [saat bekçisi](#saat-bekçisi)). Sonra yedekler
  düğüm dışına taşınıp silinir: `/var/lib/guide/backups`.

## Bağlantı sınırları

0.1.2 ve sonrasında `/etc/guide/guide.env` içindeki iki değerle ayarlanır. Değişiklikten sonra `sudo systemctl restart guide-edge` gerekir.

| Ayar | Varsayılan | Anlam |
|---|---|---|
| `GUIDE_MAX_CONNECTIONS` | 512 (64 ile 20000 arası) | Aynı anda açık HTTPS bağlantısı. Sekizde biri (64) sertifikasız istemcilere, kalanı (448) sertifikalı cihazlara ayrılır. Açık WebSocket bu sayıya girmez |
| `GUIDE_MAX_ANONYMOUS_PER_IP` | 32 | Bir adresin istemci sertifikası olmadan tutabileceği bağlantı |

- Sertifikasız bağlantı 30 saniye sonra kapanır. Kayıt, iptal listesi ve hazır yoklaması buna sığar.
- Bir istemci sertifikası en çok 32 bağlantı tutar. Süren TLS el sıkışmaları ayrı sayılır (256).
- Sertifikalı yerler doluysa yeni bağlantı bekletilmeden kapatılır; istemci yeniden dener.
- **Toplu kayıt:** Çok sayıda cihaz aynı NAT adresinin arkasından birlikte kaydedilecekse `GUIDE_MAX_ANONYMOUS_PER_IP` değerini geçici olarak yükseltin.
  Onay bekleme yoklaması adres başına dakikada 1200 istekle sınırlıdır: aynı adresin arkasında 60 uygulama birlikte bekleyebilir.
  Bilinmeyen kayıt numarası ya da yanlış sır ise adres başına dakikada 30 denemeden sonra 429 alır.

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

## Dizin (LDAP) eşitlemesi

- 0.1.2 ve sonrasında `GUIDE_LDAP_USER_FILTER` girişte olduğu gibi eşitlemede de uygulanır. **Süzgecin ya da grubun dışında kalan hesap eşitlemede kapanır**,
  oturumları biter ve açık aktarımları düşer. Süzgeci değiştirmeden önce kimleri dışarıda bıraktığına dizinde bakın.
- Dizine dönen kişinin hesabı sonraki eşitlemede açılır. Yöneticinin panelden kilitlediği hesap kilitli kalır.
- Grubun bir üyesinin kimliği, adı ya da grubu okunamıyorsa (servis hesabının okuma izni eksik) o eşitlemede listede görünmeyen hesaplar **kapatılmaz**. Panel
  "Bazı grup üyelerinin bilgisi okunamadı" der, `ldap` ölçümünde son hata `ldap_sync_incomplete` olur. İzni düzeltip yeniden eşitleyin. Dizinde kapalı görünen hesap yine kapanır.
- Aynı anda tek eşitleme çalışır. Süren varken ikinci istek 409 `ldap_sync_running` alır; bitmesini bekleyin.

## Yönetici parolası

Tek yönetici parolasını yitirirse düğümün konsolundan yenisi verilir (0.1.2 ve sonrası): `ge admin:set-password --username admin`.
Komut parolayı sorar, işlemi denetim izine yazar ve o yöneticinin açık oturumlarını kapatır. Dizin hesabının parolası dizinde değişir.

## Sertifikalar ve ara CA

| Sertifika | Ömür | Yenileme |
|---|---|---|
| Cihaz (çalışan) | 90 gün (ara CA keser) | Sürüme bağlıdır, aşağıdaki "Cihaz sertifikası" bölümüne bakın |
| Ara CA (edge) | ≤ 365 gün | Bitmesine **en az 120 gün** kala, aşağıdaki adımlar ve sürüm koşuluyla |
| Sunucu | 397 gün (kök CA keser) | Bitmesine 30 gün kala, aşağıdaki adımlar |
| Yönetici tarayıcı | 365 gün (kök CA keser) | `pki:issue-device --allow-ca-host-key` ile yeni sertifika, ardından `ge admin:set-cert --username admin --cert <yeni.crt>` |
| Kök CA | uzun | Çevrimdışı; değişirse tüm zincir yeniden kurulur |

Kalan süre düğümde şu komutla görülür:

```sh
for f in /etc/guide/pki/issuing-ca.crt /var/lib/guide/pki/server.crt; do sudo openssl x509 -noout -subject -enddate -in $f; done
```

Yönetici sertifikasının süresini aynı komutla CA makinesindeki `admin-browser.crt` üzerinde denetleyin. Ayda bir bakın ve
bitiş tarihlerini kurum takvimine yazın. `cargo xtask doctor` yalnız geliştirme makinesindeki `.guide-dev`
sertifikalarına bakar; üretim düğümünü denetlemez.

0.1.2 ve sonrasında panelin Genel bakış sayfası da kalan günleri gösterir ("Sertifikalar, yedek ve dizin") ve sunucu 90, 60, 30 ve 7 gün kala günlüğe uyarı
yazar; 7 günden sonra her gün yazar. Yönetici sertifikasının bitişi yalnız `admin:create` ya da `admin:set-cert` komutuna `--cert` ile dosya verildiyse bilinir.
`admin:set-cert` yükseltmeden sonra ancak `migrate --force` çalıştıktan sonra kullanılır.

### Cihaz sertifikası

- **0.1.1 ve öncesi:** Masaüstü ve mobil uygulamalar sertifikayı kendiliğinden **yenilemez**. Yalnız komut satırı istemcisi
  `guide renew-cert` ile yeniler. Cihaz, onaydan 90 gün sonra bağlanamaz hale gelir.
- **0.1.2 ve sonrası:** İstemci, sertifika ömrünün üçte ikisi (60 gün) geçince ilk parolalı girişte kendisi yeniler. Yenileme
  sunucuda değil istemcide başlar, bu yüzden 0.1.1 sunucusuyla da çalışır. Yanıt yolda kaybolursa sonraki girişte tamamlanır.
- **Süresi biten cihaz** hiçbir sürümde kendiliğinden dönemez. Panelden yeni kayıt kodu verilir, cihaz
  yeniden kaydolur ve parmak izi karşılaştırılarak onaylanır. Komut satırında: `guide enroll --reenroll --code …`.
  Süre açık bir bağlantı sürerken dolarsa sunucu isteği 401 `certificate_expired` ile reddeder ve bağlantıyı kapatır.

0.1.1 kullanan kurum her cihazın onay tarihini not eder ve 90 gün dolmadan istemcileri yükseltir.

### Ara CA yenileme

**Sürüm koşulu:** Bu adımları CA makinesindeki `guide-edge` 0.1.2 ya da daha yeniyse uygulayın. 0.1.1 ve öncesi
her ara CA'ya aynı adı verir. Aynı adlı yeni ara CA kurulunca **önceden kayıtlı bütün cihazlar TLS bağlantısında reddedilir**
ve hepsinin yeniden kaydolması gerekir. 0.1.1 ile ara CA'yı değiştirmeyin, önce sürümü yükseltin.

**Zamanı:** Cihaz sertifikası 90 gün geçerlidir ve ara CA bitince onun kestiği sertifikalar da biter. Bu yüzden ara CA,
bitmesine **en az 120 gün** kala değiştirilir: 90 gün sertifika ömrü, 30 gün pay.

```sh
# CA makinesi: yeni, boş bir dizinde; komut var olan anahtarın üzerine yazmaz
mkdir ca-out-$(date +%Y) && cd ca-out-$(date +%Y)
<paket>/bin/guide-edge pki:issue-intermediate --ca-dir /media/ca-offline --domain guide.kurum.local --days 365 \
    --out-cert $PWD/issuing-ca.crt --out-key $PWD/issuing-ca.key
openssl x509 -noout -subject -enddate -in issuing-ca.crt

# edge: önce adları karşılaştırın. Aynıysa DURUN; CA makinesindeki sürüm eskidir.
sudo openssl x509 -noout -subject -in /etc/guide/pki/issuing-ca.crt
openssl x509 -noout -subject -in issuing-ca.crt

# edge: eskisini saklayın, yenisini kurun
sudo mv /etc/guide/pki/issuing-ca.crt /etc/guide/pki/issuing-ca.eski.crt
sudo mv /etc/guide/pki/issuing-ca.key /etc/guide/pki/issuing-ca.eski.key
sudo install -o root -g guide -m 0640 issuing-ca.crt /etc/guide/pki/issuing-ca.crt
sudo install -o guide -g guide -m 0600 issuing-ca.key /etc/guide/pki/issuing-ca.key
sudo systemctl restart guide-edge     # hazır doğrulaması: install.md §8
shred -u issuing-ca.key               # edge'e taşınan kopya ve CA makinesindeki kopya
```

CA makinesindeki komutlar için [install.md §3](install.md#3-kök-ca-çevrimdışı-ve-ara-ca-adr-0005) içindeki ortam değişkenleri
(`APP_ENV`, `APP_KEY`, `GUIDE_DATA_DIR`, `DATABASE_URL`) yeniden tanımlanır.

Değişimden sonra önceden kayıtlı bir cihazla girin. Bağlanamıyorsa `.eski` dosyalarını geri koyup servisi yeniden başlatın.
Eski ara CA'nın kestiği cihaz sertifikaları kendi süreleri ya da eski ara CA'nın süresi bitene kadar (hangisi önceyse) geçerlidir; sonraki yenilemede yeni ara CA ile
kesilir. Eski ara CA'dan çıkmış ve panelden iptal edilmiş cihazı TLS katmanı değil, sunucudaki cihaz durumu denetimi reddeder.
Eski ara CA bitince `.eski` dosyaları silinir.

0.1.1 ile aynı adlı değişim yaptıysanız 0.1.2 ile yeni adlı üçüncü bir ara CA üretip kurun; önceki iki ara CA'dan çıkan cihazlar yeniden
kaydolmadan bağlanır. Eski çifti geri koymak yalnız eski cihazları kurtarır, aradaki değişimden sonra kaydolanlar düşer.

### Sunucu sertifikası ve iptal listesi

**Sunucu sertifikası yenileme:** `pki:init` var olan `server.key`'i değiştirmez. Bu yüzden CA
makinesinde boş bir çıktı dizini (`GUIDE_DATA_DIR=$PWD/edge-out-YYYY`) ile
`pki:init --ca-dir /media/ca-offline --root --name guide.kurum.local --name 10.20.0.5` çalıştırılır;
var olan kök kullanılır. Yeni `server.crt/server.key` [install.md §4](install.md#4-kurulum-betiği-ayar-dosyası-ve-politika-cidr)
tablosundaki izinlerle kopyalanır, ardından `systemctl restart guide-edge`. Kök aynı kaldığı için
cihazlarda bir değişiklik gerekmez.

**CRL:** Ara CA'nın imzaladığı iptal listesi `GET /pki/crl` adresindedir. Edge kendi
doğrulayıcısında bu listeyi uygular. İptal panelden (Cihazlar → Cihazı kapat) yapılır; oturum hemen biter.
Kontrol: `curl -fsS --cacert /var/lib/guide/pki/ca.crt --resolve guide.kurum.local:8443:10.20.0.5 https://guide.kurum.local:8443/pki/crl | openssl crl -noout -text | head` (PEM; `Content-Type: application/x-pem-file`, istemci sertifikası gerekmez, CIDR denetimi uygulanır).

### Anahtarlar

- **Cihazın imza ve sarma anahtarları** kayıtta üretilir ve cihaz yeniden kaydolana kadar aynı kalır. İstemcilerde anahtar yenileme yoktur;
  sertifika yenileme de bu anahtarları değiştirmez. Bir cihazın anahtarından şüphelenirseniz cihazı panelden iptal edin
  (Cihazlar → Cihazı kapat), sonra yeni kayıt koduyla yeniden kaydedin ve yeni parmak izini karşılaştırarak onaylayın. Bu cihaza gönderilmiş, henüz alınmamış
  dosya ve mesajlar yeniden gönderilir. Eski anahtarla şifrelenmiş ve başkasının eline geçmiş içerik geri alınamaz.
- **Denetim imza anahtarını** (`/etc/guide/audit.key`) değiştirmeyin. Sunucu tek anahtara güvenir: anahtar değişince
  `audit:verify` eski kontrol noktaları için `signature invalid` yazar, 1 ile çıkar ve gece dış aktarımı durur. Anahtar kaybolduysa ya da
  çalındıysa önce dıştaki kontrol noktalarını ve eski `audit.key` dosyasını salt okunur saklayın. Eski kayıtlar
  `GUIDE_AUDIT_KEY` eski dosyayı gösterirken, yedeğin ayrı dizine açılmış kopyasında doğrulanır.
- `APP_KEY` değişirse panel oturumları düşer.

## Çalınan ya da kaybolan düğüm

Düğümün diski şifreli değilse ([install.md §2](install.md#disk-şifreleme)) onu alan kişi kullanıcı listesini, kimin kiminle ne
zaman yazıştığını, denetim izini ve `/etc/guide` altındaki anahtarları okur. `backup.key` aynı düğümde durduğu için
yanındaki yedekleri de açar. Dosya ve mesaj içeriği uçtan uca şifrelidir; içeriği açacak anahtarlar yalnız cihazlardadır.

1. **Yalıtın.** Ağ yöneticisi düğümün anahtar portunu ve MAC adresini kapatır. `guide.kurum.local` DNS kaydı kaldırılır.
2. **Kaydedin.** Olay saatini, son dış kontrol noktasını ve son dış yedeği not edin. Kişisel veri olayını kurumun veri sorumlusuna bildirin.
3. **Yeni düğümü kurun.** [Boş Pi'den geri dönüş](backup-restore.md#boş-piden-geri-dönüş) adımlarını izleyin, ama şu sırları çalınan
   düğümden **taşımayın**, yenilerini üretin: `backup.key`, `APP_KEY`, LDAP servis hesabının parolası (dizinde de değişir), ara CA ve sunucu sertifikası.
   Yeni ara CA için yukarıdaki sürüm koşulu geçerlidir.
4. **Kök CA'ya karar verin.** Çalınan `server.key` ile kurum ağındaki biri, sertifikanın süresi bitene kadar (en çok 397 gün) kendini sunucu gibi
   gösterebilir; istemciler sunucu sertifikası için iptal listesine bakmaz. Bunu yalnız yeni bir kök CA keser ve bütün cihazlar yeni `ca.crt`
   ile yeniden kaydolur. Bunu yapmayacaksanız kararı ve bitiş tarihini yazılı kaydedin.
5. **Çalınan ara CA** ile kesilen sahte bir cihaz sertifikası oturum açamaz: sunucu, onayladığı cihazın sertifikasını izinden tanır.
   Bu koruma düğümdeki cihaz kaydına dayanır; ara CA yine de değiştirilir.
6. **Denetim anahtarı.** Çalan kişi `audit.key` ile kontrol noktası imzalayabilir. Olaydan önce düğüm dışına alınmış kontrol noktaları kanıt olarak kalır;
   onları salt okunur saklayın. Aynı denetim zinciri sürecekse anahtar aynı kalmak zorundadır (yukarıdaki "Anahtarlar").
7. **Erişimi yeniden açın.** Geri yükleme bütün cihazları onaya düşürür. Parmak izlerini karşılaştırarak onaylayın. Yönetici parolalarını değiştirin,
   servis anahtarlarını yeniden oluşturun. Eski dış yedekleri okuyan `backup.key` artık başkasının elindedir; o yedekleri erişimi kısıtlı bir yere alın.

Bu yordam yazılıdır, gerçek bir olayda ya da tatbikatta denenmedi.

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
  diski değil. Birim `AssertPathIsMountPoint=/mnt/guide-audit` taşır: bağlama yoksa başlatma isteği
  **hata verir** ve `journalctl -u guide-audit-export` içinde görünür. systemd bu birimi `systemctl --failed`
  listesine almaz; hedefteki en yeni dosyanın tarihine arşiv tarafından bakın.
- Geri yüklemeden sonra hedefteki eski dosyalar yeni aktarımı durdurur. Çıkış yolu:
  [backup-restore.md](backup-restore.md#dış-kontrol-noktalarını-ayırın).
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
gösterir. Satırları doğrulamadan geçmeyen dönem **kapatılmaz**: günlüğe `audit period not closed` yazılır ve `audit:verify`
sorunu göstermeye devam eder. Aynı adda farklı bir arşiv varsa (ör. geri yüklemeden sonra) `onceki-<zaman>-period-…` adıyla saklanır. Arşiv dosyaları da düğüm dışına (ör. `/mnt/guide-audit/archive/`) kopyalanmalıdır.
`ops/backup.sh` onları yedek anahtarıyla şifreli paketler (`backup-restore.md`).
Süreler ve gerekçe: `docs/security/retention.md`.
