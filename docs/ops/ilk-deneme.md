# İlk deneme kurulumu

GUIDE'ı kurumunuzda incelemenin en kısa yolu. Root yetkisi, systemd, ayrı CA makinesi ya da DNS kaydı
gerekmez; her şey tek bir klasörde durur ve tek komutla kaldırılır. Üretim kurulumu için
[install.md](install.md) kullanılır.

## Gerekenler

- Linux sunucu: Raspberry Pi 5 (Raspberry Pi OS 64 bit) ya da x86_64 bir Linux makine veya sanal makine (glibc 2.34 ve üstü).
- Aynı ağda iki bilgisayar (masaüstü uygulaması için). Biri Android telefon da olabilir.
- Sunucuda `openssl`, `curl` ve `sha256sum`. Raspberry Pi OS'ta ve Debian'da hazır gelir.

Örnek değerler: sunucu adresi `192.168.1.50`, deneme ağı `192.168.1.0/24`.

## 1. Paketi ve betiği indirin

```sh
curl -LO https://github.com/tialkan/guide/releases/download/v0.1.0/guide-edge_0.1.0_arm64.tar.gz
curl -LO https://github.com/tialkan/guide/releases/download/v0.1.0/SHA256SUMS.txt
curl -LO https://raw.githubusercontent.com/tialkan/guide/main/ops/ilk-deneme.sh
sha256sum -c --ignore-missing SHA256SUMS.txt
```

Beklenen: `guide-edge_0.1.0_arm64.tar.gz: OK`. x86_64 sunucuda dosya adındaki `arm64` yerine `amd64` yazın.

## 2. Kurulumu çalıştırın

```sh
ADRES=192.168.1.50 AG=192.168.1.0/24 bash ilk-deneme.sh
```

x86_64 sunucuda başına `PAKET=guide-edge_0.1.0_amd64` ekleyin. Betik paketi `~/guide-deneme` altına açar,
paket içindeki her dosyanın özetini denetler, ayar dosyasını ve anahtarları üretir, deneme için bir kök
ve ara sertifika otoritesi, sunucu sertifikası ve yönetici tarayıcı sertifikası çıkarır, veritabanını hazırlar.
Son satır: `Kurulum tamam: /home/<kullanıcı>/guide-deneme`.

Denemede kök sertifika otoritesi sunucuyla aynı klasördedir. Üretimde kök otorite ayrı ve çevrimdışı bir makinede tutulur.

## 3. İlk yöneticiyi oluşturun ve sunucuyu başlatın

```sh
K=~/guide-deneme; set -a; . $K/ayar/guide.env; set +a; cd $K/veri
$K/guide-edge_0.1.0_arm64/bin/guide-edge admin:create --username admin --cert $K/ca-cikti/yonetici.crt
setsid nohup $K/guide-edge_0.1.0_arm64/bin/guide-edge serve > $K/sunucu.log 2>&1 < /dev/null &
curl --cacert $K/veri/pki/ca.crt https://192.168.1.50:9443/api/v1/health/ready
```

Parola iki kez sorulur (en az 12 karakter). Beklenen yanıt: `{"status":"ready", ...}` ve beş denetimin hepsi `true`.

## 4. Yönetim panelini açın

Yönetici sertifikasını tarayıcının içe aktarabileceği bir dosyaya dönüştürün; `openssl` bir dışa aktarma parolası sorar:

```sh
openssl pkcs12 -export -name "GUIDE yönetici" -in $K/ca-cikti/yonetici.crt -inkey $K/ca-cikti/yonetici.key \
  -certfile $K/veri/pki/ca.crt -out $K/yonetici.p12
```

`yonetici.p12` dosyasını yöneticinin bilgisayarına alıp tarayıcıya aktarın ([browser-certificate.md](../admin/browser-certificate.md)).
Aynı bilgisayarda `ca.crt` dosyasını da güvenilen kök olarak ekleyin. Ardından `https://192.168.1.50:9443/admin/`
adresini açın; tarayıcı sertifikayı seçmenizi ister. Kullanıcı adı `admin` ve 3. adımdaki parolayla girin.

## 5. İki kullanıcı oluşturun

Panelde **Kullanıcılar → Yeni kullanıcı**: kullanıcı adı, görünen ad ve ilk parola (en az 10 karakter). İki kullanıcı ekleyin.

## 6. Cihazları kaydedin

1. Her iki bilgisayara masaüstü uygulamasını kurun ([indirme sayfası](https://kurumici.com/indir/)) ve `ca.crt` dosyasını kopyalayın.
2. Panelde **Cihazlar → Kayıt kodu üret**. Kod 15 dakika geçerlidir ve bir kez kullanılır.
3. Uygulamada sunucu adresini (`https://192.168.1.50:9443`) ve `ca.crt` dosyasını seçin, kayıt kodunu, kullanıcı adını ve parolayı girin. Ekranda cihazın parmak izi görünür.
4. Panelde **Cihazlar → Onay bekleyen cihazlar**: uygulamadaki parmak izini paneldekiyle karşılaştırın ve **Doğrula ve onayla**.

Onaydan önce cihaz oturum açamaz; onaydan sonra uygulamanın sekmeleri açılır.

## 7. İlk dosyayı gönderin

Birinci bilgisayarda **Gönder** sekmesinden ikinci kullanıcıyı ve bir dosya seçin. İkinci bilgisayarda dosya **Gelen** sekmesinde
görünür; kabul edildiğinde uygulama dosyayı kaydeder, özetleri doğrular ve teslim makbuzunu imzalar. Gönderen tarafta aktarım
"Teslim edildi" olur. Panelde **Aktarımlar** sayfası aynı kaydı içeriği göstermeden listeler.

## 8. Denemeyi kaldırın

```sh
pkill -u "$USER" -x guide-edge
rm -rf ~/guide-deneme
```

Tarayıcıya eklenen yönetici sertifikasını ve `ca.crt` kökünü de silin. Sunucuda başka iz kalmaz.

## Doğrulama kaydı

| Tarih | Ortam | Sonuç |
|---|---|---|
| 19.12.2026 | Raspberry Pi 5, Raspberry Pi OS 64 bit, `guide-edge_0.1.0_arm64` (yayımlanan paket), root'suz kullanıcı, 9443 | 1-3. adımlar bu belgedeki komutlarla: kurulum 0,6 sn, hazır yanıtı 200 ve beş denetim true. 4. adımın `openssl pkcs12` komutu çalıştı. 5-7. adımlar aynı istemci çekirdeğini kullanan saha aracıyla (`tests/field`, `setup` ve `agent`): yönetici girişi, iki kullanıcı, iki cihaz kaydı (onay öncesi giriş reddedildi), 5 MB dosya kuyruk üzerinden gönderildi, alıcı kaydetti ve makbuz imzaladı, durum `RECEIPT`, SHA-256 eşit. 8. adım: süreç durdu, klasör silindi; Pi'deki üretim servisi etkilenmedi. |
| — | x86_64 (`amd64` paketi) | Bu betikle çalıştırılmadı. |
| — | Masaüstü uygulamasının arayüzüyle 5-7. adımlar | Bu turda arayüzden tıklanarak yapılmadı; aynı akış daha önce masaüstü ve mobil uygulamalarla Pi'deki sunucuya karşı denendi (`docs/research/`). |
