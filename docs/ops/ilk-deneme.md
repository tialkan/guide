# İlk deneme kurulumu

GUIDE'ı kurumunuzda incelemenin en kısa yolu. Root yetkisi, systemd, ayrı CA makinesi ya da DNS kaydı
gerekmez; her şey tek bir klasörde durur ve tek komutla kaldırılır. Üretim kurulumu için
[install.md](install.md) kullanılır.

## Gerekenler

- Linux sunucu: Raspberry Pi 5 (Raspberry Pi OS 64 bit) ya da x86_64 bir Linux makine veya sanal makine (glibc 2.34 ve üstü).
- Aynı ağda iki bilgisayar (masaüstü uygulaması için). Biri Android telefon da olabilir.
  **Android paketi deneme içindir:** 0.1.2 sürüm derlemesidir ve hata ayıklamaya kapalıdır, ama geliştirme anahtarıyla imzalıdır. Bu paketle gerçek belge
  göndermeyin, deneme bitince uygulamayı kaldırın.
- Sunucuda `openssl`, `curl` ve `sha256sum`. Raspberry Pi OS'ta ve Debian'da hazır gelir.

Örnek değerler: sunucu adresi `192.168.1.50`, deneme ağı `192.168.1.0/24`.

## 1. Paketi indirin, doğrulayın ve açın

```sh
curl -LO https://github.com/tialkan/guide/releases/download/v0.1.2/guide-edge_0.1.2_arm64.tar.gz
curl -LO https://github.com/tialkan/guide/releases/download/v0.1.2/SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
tar xzf guide-edge_0.1.2_arm64.tar.gz
```

Beklenen: `guide-edge_0.1.2_arm64.tar.gz: OK`. Bu satır yoksa devam etmeyin. x86_64 sunucuda dosya adındaki `arm64` yerine `amd64` yazın.
Kurulum betiği paketin içindedir, ayrıca indirilmez.

## 2. Kurulumu çalıştırın

Arşivin durduğu klasörden:

```sh
ADRES=192.168.1.50 AG=192.168.1.0/24 bash guide-edge_0.1.2_arm64/ops/ilk-deneme.sh
```

x86_64 sunucuda: `PAKET=guide-edge_0.1.2_amd64 ADRES=192.168.1.50 AG=192.168.1.0/24 bash guide-edge_0.1.2_amd64/ops/ilk-deneme.sh`.
0.1.2 ve sonrasında `PAKET` gerekmez ve arşiv yanında durmasa da olur. Betik paketi `~/guide-deneme` altına koyar,
paket içindeki her dosyanın özetini denetler, ayar dosyasını ve anahtarları üretir, deneme için bir kök
ve ara sertifika otoritesi, sunucu sertifikası ve yönetici tarayıcı sertifikası çıkarır, veritabanını hazırlar.
Son satır: `Kurulum tamam: /home/<kullanıcı>/guide-deneme`.

Denemede kök sertifika otoritesi sunucuyla aynı klasördedir. Üretimde kök otorite ayrı ve çevrimdışı bir makinede tutulur.

## 3. İlk yöneticiyi oluşturun ve sunucuyu başlatın

```sh
K=~/guide-deneme; set -a; . $K/ayar/guide.env; set +a; cd $K/veri
G=$(ls $K/guide-edge_*/bin/guide-edge)
$G admin:create --username admin --cert $K/ca-cikti/yonetici.crt
setsid nohup $G serve > $K/sunucu.log 2>&1 < /dev/null &
curl --retry 10 --retry-connrefused --cacert $K/veri/pki/ca.crt https://192.168.1.50:9443/api/v1/health/ready
```

Parola iki kez sorulur (en az 10 karakter). Beklenen yanıt: `{"status":"ready", ...}` ve beş denetimin hepsi `true`.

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
2. Panelde **Cihazlar → Kayıt kodu üret**. Kod 15 dakika geçerlidir (0.1.2 ve sonrasında 30 ya da 60 da seçilebilir) ve bir kez kullanılır.
3. Uygulamada sunucu adresini (`https://192.168.1.50:9443`) ve `ca.crt` dosyasını seçin, kayıt kodunu, kullanıcı adını ve parolayı girin. Ekranda cihazın parmak izi görünür.
4. Uygulamadaki parmak izini okuyun. Yönetici panelde **Cihazlar → Onay bekleyen cihazlar** bölümünde o cihazın satırına bu izi yazar ve **Eşleşiyorsa onayla** düğmesine basar.
   Panel izin yalnız kısaltılmış halini gösterir ve yazılanı kendisi karşılaştırır. Büyük ve küçük harf, tire ve alt çizgi önemlidir. Uygulama izi dörderli öbeklerle gösterir; 0.1.1 sunucusunda **boşluk bırakmadan** yazın.
   0.1.2 ve sonrası boşlukları kendisi yok sayar.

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
| 28.12.2026 | Raspberry Pi 5, Raspberry Pi OS 64 bit, `guide-edge_0.1.2_arm64`, root'suz kullanıcı, 9443 | 1-3. adımlar paketin içindeki betikle: kurulum 0,4 sn, hazır yanıtı 200 ve beş denetim true. 5-7. adımlar saha aracıyla: iki kullanıcı, iki cihaz, 5 MB dosya teslim edildi, makbuz imzalandı, SHA-256 eşit. 8. adım: süreç durdu, klasör silindi. 4. adım (tarayıcı) bu turda yapılmadı. |
| 27.12.2026 | macOS arm64, bu kaynaktan derlenen ikili, `tests/ops/deneme.sh` | 1-3. adımlar: betik açılmış paketten çalıştı, bozuk paket reddedildi, sunucu yanıt verdi. |
| — | x86_64 (`amd64` paketi) | Bu betikle çalıştırılmadı. |
| — | Masaüstü uygulamasının arayüzüyle 5-7. adımlar | Bu turda arayüzden tıklanarak yapılmadı; aynı akış daha önce masaüstü ve mobil uygulamalarla Pi'deki sunucuya karşı denendi (`docs/research/`). |
