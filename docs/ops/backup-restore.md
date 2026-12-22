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
sudo head -c 32 /dev/urandom | sudo tee /etc/guide/backup.key >/dev/null   # yalnız ilk kez
sudo chown root:guide /etc/guide/backup.key && sudo chmod 0640 /etc/guide/backup.key
sudo /opt/guide/current/ops/backup.sh                    # → /var/lib/guide/backups/guide-<UTC>.gbk (+ .sha256, audit-archive-<UTC>.tar.gz.gbk, checkpoints-<UTC>.tar.gz.gbk)
```

`backup.sh` servisi durdurmaz; `backup:create` yazıcı kilidi almaz (ADR 0008). Yedeği, `.sha256`
dosyasını, denetim arşivini ve kontrol noktası arşivini düğüm dışına kopyalayın. Bu iki arşiv de yedek anahtarıyla
şifrelidir (0600). `--keep` üç tür için de geçerlidir. Arşiv şifrelenemezse betik 31 ile çıkar ve yarım dosya bırakmaz. Zamanlama için
`/etc/cron.d/guide-backup` dosyasına şu satır yazılır:
`15 2 * * * root /opt/guide/current/ops/backup.sh --keep 14`.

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
sudo systemctl start guide-edge
```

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

Dış kontrol noktası yedekten ileride ise `audit:verify --checkpoint` başarısız olur. Bu beklenen
durumdur: kayıp aralık görünür kalır.

**Doğrulama kaydı (17.12.2026, macOS arm64, `APP_ENV=production`):**
- Çalışan `serve` sırasında `backup:create` 434 229 baytlık şifreli yedek yazdı.
- `serve` çalışırken `backup:restore` kilit nedeniyle reddedildi (beklenen davranış).
- SIGTERM ile kapanmadan sonra `backup:restore` başarılı oldu: `{"sessionsRevoked":0,...}`.
- Cihazların onaya dönmesi, yönetici girişi ve kodsuz yeniden onay otomatik testle doğrulanır
  (`hardening::restore_puts_every_device_back_to_administrator_approval`).
- Göç öncesi yedekten geri yükleme Ubuntu x86_64 üzerinde systemd ile de geçti (`tests/ops/kurulum.sh`).
- Pi üzerinde geri yükleme ÇALIŞTIRILAMADI.

## Anahtar kurtarma prosedürü (ayrı korunur)

Aşağıdaki dosyalar yönetim yedeğinden **ayrı** saklanır: iki ayrı mühürlü USB ve kasada kâğıt kayıt.

| Dosya | Kaybolursa |
|---|---|
| `/etc/guide/backup.key` | yedekler açılamaz |
| `/etc/guide/audit.key` | yeni kontrol noktası imzalanır; eskiler eski açık anahtarla doğrulanır |
| `/etc/guide/pki/issuing-ca.key` | yeni ara CA kesilir (operations.md) |
| `/var/lib/guide/pki/server.key` | yeni sunucu sertifikası kesilir |
| `APP_KEY` (`/etc/guide/guide.env`) | panel oturumları düşer |
| kök CA dizini | tüm zincir yeniden kurulur; tüm cihazlar yeniden kayıt olur |

Cihazların özel anahtarları yalnız cihazlardadır (Anahtar Zinciri, Secret Service, Credential
Manager). Edge'de kurtarılamaz. Kaybolan cihaz yeni kayıt koduyla yeniden kaydolur (ADR 0008).

## Göç öncesi yedek ve geri dönüş provası

`install.sh` yeni sürümde göçten önce `pre-migrate-<sürüm>-<UTC>.gbk` alır ve yolu
`/var/lib/guide/backups/LAST_PRE_MIGRATION` dosyasına yazar. Geri dönüş: [rollback.md](rollback.md).
