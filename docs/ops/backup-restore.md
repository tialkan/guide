# Yedek ve kurtarma (kılavuz 9)

## Ne yedeklenir, ne yedeklenmez

| İçerik | Yönetim yedeğinde (`backup:create`) | Not |
|---|---|---|
| Kullanıcılar, cihazlar, açık anahtarlar, politika, izinler, denetim zinciri | evet (tutarlı `VACUUM INTO`, şifreli) | |
| Şifreli aktarım kuyruğu (parçalar), mesaj gövdeleri | **hayır** | geri yüklemede açık hata olarak işaretlenir |
| Edge anahtar dosyaları (`/etc/guide/*.key`, `pki/server.key`) | hayır | ayrı anahtar kurtarma prosedürü (aşağıda) |
| Kapanan denetim dönemleri ve kontrol noktaları | ayrı dosyalarda, aynı anahtarla şifreli (`ops/backup.sh`) | |
| Kök CA anahtarı | hayır, edge'de hiç yok | çevrimdışı ortamın kendi yedeği |

Yedek dosyası şifrelidir. Anahtar 32 ham bayt ya da en az 12 karakterlik bir paroladır (Argon2id).
Dosya 0600 izniyle yazılır.

## Yedek alma (çevrimiçi)

```sh
sudo /opt/guide/current/ops/backup.sh                    # → /var/lib/guide/backups/guide-<UTC>.gbk (+ .sha256, audit-archive-<UTC>.tar.gz.gbk, checkpoints-<UTC>.tar.gz.gbk)
```

**Yedek anahtarı** `/etc/guide/backup.key` ilk kurulumda `install.sh` tarafından üretilir (0.1.2 ve sonrası). Kurulum biter bitmez bir kopyasını
düğüm dışına, yedeklerden ayrı bir yere alın. Anahtar yalnız düğümde durursa disk bozulunca yedekler açılamaz. Düğüm çalınırsa
anahtar da gider ve o düğümdeki yedekler açılır. 0.1.1 kurulumunda anahtar yoksa elle üretilir:

```sh
sudo head -c 32 /dev/urandom | sudo tee /etc/guide/backup.key >/dev/null   # yalnız dosya yoksa; üzerine yazmayın
sudo chown root:guide /etc/guide/backup.key && sudo chmod 0640 /etc/guide/backup.key
```

`backup.sh` servisi durdurmaz; `backup:create` yazıcı kilidi almaz (ADR 0008). İki arşiv de yedek anahtarıyla
şifrelidir (0600). `--keep` üç tür için de geçerlidir. Arşiv şifrelenemezse betik 31 ile çıkar ve yarım dosya bırakmaz.

### Düzenli yedek: düğüm dışına, her gece

`install.sh` `guide-backup.service` ve `guide-backup.timer` birimlerini kurar ama **etkinleştirmez**. Siz açana kadar düzenli yedek
yoktur; kurulum betiği de bunu son satırında söyler. Birim yalnız ayrı bir bağlama olan `/mnt/guide-backup` dizinine yazar. Böylece veri
diski bozulduğunda yedek kaybolmaz.

```sh
sudo mkdir -p /mnt/guide-backup && sudo mount /mnt/guide-backup     # NFS/SMB ya da ayrı disk; /etc/fstab kaydı kurumca
sudo chown guide:guide /mnt/guide-backup && sudo chmod 0750 /mnt/guide-backup
sudo systemctl enable --now guide-backup.timer
sudo systemctl start guide-backup.service && ls -l /mnt/guide-backup     # ilk yedek hemen
```

- Zamanlayıcı her gece 01:30'da çalışır (en çok 15 dakika kayar) ve 14 yedek tutar. Sayıyı değiştirmek için `sudo systemctl edit guide-backup.service`
  içine boş bir `ExecStart=` ve ardından kendi satırınızı yazın.
- Hedef bağlı değilse yedek alınmaz ve başlatma isteği hata verir: `journalctl -u guide-backup`. systemd bu durumda birimi
  `systemctl --failed` listesine almaz. En güvenilir denetim dosya sunucusundadır. Şu komut boş dönerse son 48 saatte yedek gelmemiştir:
  `find <paylaşım> -name 'guide-*.gbk' -mmin -2880`.
- `guide` kullanıcısı eski yedekleri budamak için hedefte silme yetkisi taşır. Düğümü ele geçiren biri yedekleri de silebilir; dosya sunucusunda
  anlık görüntü (snapshot) açın.
- Yedek anahtarını bu paylaşıma koymayın.
- Daha önce `/etc/cron.d/guide-backup` yazdıysanız zamanlayıcıyı açınca o dosyayı silin.
- Eski pakete dönülürse birim yerinde kalır ve 0.1.1'in `backup.sh` betiğiyle de çalışır. O sürüm hedefe root olarak yazar; root yetkisini tanımayan NFS paylaşımında
  hata verebilir.

### Aynı diskte kalan kopyalar

`/var/lib/guide/backups` altındaki göç öncesi yedekler (`pre-migrate-*.gbk`) `backup.sh` her çalıştığında gözden geçirilir ve 30 günü
geçenler silinir. `LAST_PRE_MIGRATION` dosyasının gösterdiği yedek silinmez, çünkü geri dönüş onu kullanır. Geri almada kenara alınan veritabanı
için [rollback.md](rollback.md) bölüm 2'ye bakın.

### Denetim arşivini açma

```sh
sudo bash -c 'set -a; . /etc/guide/guide.env; set +a; cd /var/lib/guide; runuser -u guide -- /opt/guide/current/bin/guide-edge backup:open-archive --in /var/lib/guide/backups/audit-archive-<UTC>.tar.gz.gbk --out /var/lib/guide/backups/audit-archive.tar.gz --key-file /etc/guide/backup.key'
sudo tar -tzf /var/lib/guide/backups/audit-archive.tar.gz
```

Açılan kopya şifresizdir; işiniz bitince silin. 0.1.0 sürümünün yazdığı `.tar.gz` dosyaları şifresizdir ve
doğrudan `tar` ile açılır. Düğümdekiler `--keep` sayısı dolunca silinir. Düğüm dışındaki eski kopyaları şifreli
bir ortamda tutun.

## Geri yükleme

```sh
sudo systemctl stop guide-edge                                   # backup:restore yazıcı kilidi ister
sudo bash -c 'set -a; . /etc/guide/guide.env; set +a; cd /var/lib/guide; runuser -u guide -- /opt/guide/current/bin/guide-edge backup:restore --in /var/lib/guide/backups/guide-<UTC>.gbk --key-file /etc/guide/backup.key'
sudo bash -c 'set -a; . /etc/guide/guide.env; set +a; cd /var/lib/guide; runuser -u guide -- /opt/guide/current/bin/guide-edge migrate --force'
sudo systemctl start guide-edge
```

`migrate --force` adımını atlamayın. `backup:restore` veritabanını yedekteki şemasıyla koyar, göç çalıştırmaz. Yedek önceki bir
sürümden kaldıysa 0.1.1 eksik şemayla açılır, temizlik işi hata verir ve hazır yanıtı 503 olur. 0.1.2 ve sonrası eksik göçte hiç başlamaz ve bu komutu ister.
Eksik göç yoksa komut hiçbir şeyi değiştirmez.

Yedekteki veritabanı bütünlük denetiminden geçmezse komut durur. Önce daha eski bir yedeği deneyin. Başka yedek yoksa `backup:restore ... --force` bozuk yedeği yine de yükler;
bozulan kayıtlar eksik ya da hatalı olabilir (0.1.2 ve sonrası).

Geri yükleme sırasında:
- Tüm oturumlar ve yenileme belirteçleri iptal edilir.
- Bütün etkin cihazlar yönetici onayına döner. Kullanılmamış kayıt kodları ve servis anahtarları geçersiz olur.
- Açık aktarımlar ve silinmemiş mesajlar `RESTORED_WITHOUT_DATA` olur. Elde olmayan kuyruk kayıtları
  açık hata olarak görünür; sessizce kaybolmaz.
- Silinen içerik ve süresi bitmiş izinler geri gelmez.

### Geri yüklemeden sonra yapılacaklar

Yedek, alındıktan sonraki iptal ve kilitleme kararlarını içermez. Bu yüzden erişim kendiliğinden açılmaz:

1. Panele tarayıcı sertifikanızla girin. Yönetici girişi cihaz onayına bağlı değildir.
2. Yedekten sonra kilitlediğiniz ya da kapattığınız hesapları yeniden kilitleyin. Komut, panele girebilen
   yönetici hesaplarını listeler; önce onlara bakın. Yedekten sonra değiştirdiğiniz yönetici sertifikalarını
   (`admin:set-cert`), parolaları ve rolleri de yeniden değiştirin.
3. Cihazlar sayfasında parmak izini karşılaştırarak cihazları onaylayın. Yedekten sonra iptal ettiğiniz ya da
   tanımadığınız cihazları onaylamayın, iptal edin. Onaylanan cihaz aynı sertifikayla çalışır; yeni kayıt kodu gerekmez.
4. Yedekten sonra kaydolmuş, sertifikasını ya da anahtarını yenilemiş cihazlara yeni kayıt kodu verin.
5. Servis anahtarlarını yeniden oluşturun.

### Dış kontrol noktalarını ayırın

Dıştaki kontrol noktası yedekten ileride ise `audit:verify --checkpoint` başarısız olur. Bu beklenen
durumdur: kayıp aralık görünür kalır. Ama gece dış aktarımı da aynı denetimi yaptığı için eski dosyalar durdukça **her gece hata verir** ve
yeni kontrol noktası dışarı çıkmaz. Eski dosyaları silmeden alt dizine taşıyın:

```sh
sudo -u guide sh -c 'd=/mnt/guide-audit/onceki-$(date -u +%Y%m%dT%H%M%SZ); mkdir "$d" && mv /mnt/guide-audit/*.json "$d"/'
sudo systemctl start guide-audit-export.service && journalctl -u guide-audit-export -n 20
```

Sunucu yalnız üst dizindeki dosyalara bakar. Alt dizin, geri yüklemede kaybedilen aralığın kanıtıdır; saklayın ve geri yükleme tutanağına
adını yazın. Hedefte `guide` kullanıcısının taşıma yetkisi yoksa taşımayı arşiv yöneticisi yapar ya da `/mnt/guide-audit` için yeni, boş bir
paylaşım bağlanır.

## Yedeği denemek: çalışan sunucuya dokunmadan

Açılıp açılmadığı denenmemiş yedeğe güvenmeyin. Üç ayda bir, **düğüm dışındaki** kopyayla deneyin. Aşağıdaki adımlar ayrı bir dizinde çalışır;
servis açık kalır, canlı veritabanı değişmez.

```sh
sudo -u guide mkdir -m 0700 /var/lib/guide/deneme
sudo bash -c 'set -a; . /etc/guide/guide.env; GUIDE_DATA_DIR=/var/lib/guide/deneme; DATABASE_URL="sqlite:///var/lib/guide/deneme/guide.sqlite?mode=rwc"; set +a
  cd /var/lib/guide/deneme && g() { runuser -u guide -- /opt/guide/current/bin/guide-edge "$@"; }
  g backup:restore --in /mnt/guide-backup/guide-<UTC>.gbk --key-file /etc/guide/backup.key && g migrate --force && g audit:verify'
sudo rm -rf /var/lib/guide/deneme          # açık kopyayı bırakmayın
```

İki ortam değişkeninin de `deneme` dizinini gösterdiğini çalıştırmadan önce okuyun. Beklenen sonuç: `Geri yüklendi`, yönetici hesaplarınızın adı ve
`Denetim zinciri doğrulandı`. Aynı adımlar ayrı bir Linux makinede de çalışır; o zaman `guide.env`, `audit.key` ve `backup.key` kopyaları da gerekir. En değerli deneme budur, çünkü
anahtarların dış kopyasını da sınar.

## Boş Pi'den geri dönüş

Düğüm yandığında ya da kaybolduğunda baştan sona yol. Önce elinizde şunların **düğüm dışında** bulunduğunu bugün denetleyin:

- [ ] Son `guide-<UTC>.gbk`, varsa `audit-archive-<UTC>.tar.gz.gbk` ve `checkpoints-<UTC>.tar.gz.gbk`
- [ ] `/etc/guide/backup.key` (yedeklerden ayrı yerde)
- [ ] `/etc/guide/guide.env` ve `/etc/guide/audit.key`
- [ ] `/etc/guide/pki/issuing-ca.crt` ve `issuing-ca.key`
- [ ] `/var/lib/guide/pki/server.crt`, `server.key`, `ca.crt`
- [ ] LDAP kullanılıyorsa parola dosyası (`/etc/guide/ldap.pw`) ve dizin CA sertifikası
- [ ] Çalışan sürümün paketi ve `SHA256SUMS.txt`
- [ ] Dış kontrol noktaları (`/mnt/guide-audit`)

`server.key` ya da `issuing-ca.key` yoksa çevrimdışı kök CA ile yenileri kesilir ([operations.md](operations.md#sertifikalar-ve-ara-ca)).

1. Diski bağlayın ve saati doğrulayın ([install.md](install.md) §2). Yanlış saat sertifika doğrulamasını ve saklama sürelerini bozar.
2. Aynı sürümün paketini doğrulayıp `sudo ./ops/install.sh --no-start` çalıştırın. Betik kullanıcıyı, dizinleri ve boş bir veritabanını kurar, yeni anahtarlar üretir.
3. Kendi dosyalarınızı yerine koyun; üretilen anahtarların üzerine yazılır:
   ```sh
   sudo install -o root -g guide -m 0640 guide.env audit.key backup.key /etc/guide/
   sudo install -o root -g guide -m 0640 issuing-ca.crt /etc/guide/pki/
   sudo install -o guide -g guide -m 0600 issuing-ca.key /etc/guide/pki/
   sudo install -o guide -g guide -m 0644 server.crt ca.crt /var/lib/guide/pki/
   sudo install -o guide -g guide -m 0600 server.key /var/lib/guide/pki/
   sudo install -o guide -g guide -m 0600 guide-<UTC>.gbk /var/lib/guide/backups/
   ```
   Düğümün adresi değiştiyse `guide.env` içindeki `GUIDE_LISTEN` satırını düzeltin.
4. Yukarıdaki "Geri yükleme" adımlarını `migrate --force` dahil uygulayın.
5. Kapanmış denetim dönemlerini geri koyun: arşivi [yukarıdaki gibi açıp](#denetim-arşivini-açma) `sudo tar -C /var/lib/guide -xzpf audit-archive.tar.gz` ile yerine çıkarın, sonra açık `.tar.gz` dosyasını silin.
6. Hazır yanıtını denetleyin ([install.md §8](install.md#8-systemd-başlat-ve-doğrula)), ardından zamanlayıcıları başlatın: `sudo systemctl start guide-disk-alarm.timer guide-checkpoint.timer`.
7. Dış kontrol noktalarını ayırın, `/mnt/guide-audit` ve `/mnt/guide-backup` bağlamalarını kurup iki zamanlayıcıyı etkinleştirin.
8. "Geri yüklemeden sonra yapılacaklar" listesini tamamlayın: hesaplar, cihaz onayları, servis anahtarları.

Süreyi tatbikatta ölçüp buraya kurumunuzun hedefini yazın. Bu sıranın tamamı boş bir Pi üzerinde henüz denenmedi: **ÇALIŞTIRILAMADI**.

**Doğrulama kaydı (17.12.2026, macOS arm64, `APP_ENV=production`):**
- Çalışan `serve` sırasında `backup:create` 434 229 baytlık şifreli yedek yazdı.
- `serve` çalışırken `backup:restore` kilit nedeniyle reddedildi (beklenen davranış).
- SIGTERM ile kapanmadan sonra `backup:restore` başarılı oldu: `{"sessionsRevoked":0,...}`.
- Cihazların onaya dönmesi, yönetici girişi ve kodsuz yeniden onay otomatik testle doğrulanır
  (`hardening::restore_puts_every_device_back_to_administrator_approval`).
- Göç öncesi yedekten geri yükleme Ubuntu x86_64 üzerinde systemd ile de geçti (`tests/ops/kurulum.sh`).
- Pi üzerinde geri yükleme ÇALIŞTIRILAMADI.

**Doğrulama kaydı (27.12.2026, macOS arm64, root'suz):** Ayrı dizinde deneme, geri yükleme, `migrate --force`, dış aktarımın reddi ve
dosyalar alt dizine taşındıktan sonra yeniden çalışması `tests/ops/deneme.sh` ile geçti. Düzenli yedek birimi `tests/ops/kurulum.sh` içindedir;
bu değişiklikle Ubuntu üzerinde henüz koşulmadı.

## Anahtar kurtarma prosedürü (ayrı korunur)

Aşağıdaki dosyalar yönetim yedeğinden **ayrı** saklanır: iki ayrı mühürlü USB ve kasada kâğıt kayıt. `backup.key` düğümde de
durur, çünkü gece yedeği ona ihtiyaç duyar; düğümü ele geçiren kişi yedekleri açabilir.

| Dosya | Kaybolursa |
|---|---|
| `/etc/guide/backup.key` | yedekler açılamaz |
| `/etc/guide/audit.key` | `audit:verify` eski kontrol noktalarını artık doğrulamaz ve gece dış aktarımı durur (operations.md, Anahtarlar) |
| `/etc/guide/guide.env` | ayarlar elle yeniden yazılır |
| `/etc/guide/pki/issuing-ca.key` | yeni ara CA kesilir; önce sürüm koşulunu okuyun (operations.md) |
| `/var/lib/guide/pki/server.key` | yeni sunucu sertifikası kesilir |
| `APP_KEY` (`/etc/guide/guide.env`) | panel oturumları düşer |
| kök CA dizini | tüm zincir yeniden kurulur; tüm cihazlar yeniden kayıt olur |

Cihazların özel anahtarları yalnız cihazlardadır (Anahtar Zinciri, Secret Service, Credential
Manager). Edge'de kurtarılamaz. Kaybolan cihaz yeni kayıt koduyla yeniden kaydolur (ADR 0008).

## Göç öncesi yedek ve geri dönüş provası

`install.sh` yeni sürümde göçten önce `pre-migrate-<sürüm>-<UTC>.gbk` alır ve yolu
`/var/lib/guide/backups/LAST_PRE_MIGRATION` dosyasına yazar. Geri dönüş: [rollback.md](rollback.md).
