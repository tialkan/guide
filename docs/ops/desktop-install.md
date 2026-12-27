# Masaüstü kurulumu — macOS, Windows, Linux

Bütün paketler **TEST PAKETİ**dir: kurumsal kod imzası ve notarizasyon yetkisi yoktur. Güvenlik
ayarları (Gatekeeper, SmartScreen, imza denetimi) **kapatılmaz**. Bunların yerine yalnız bu dosya
için tek seferlik izin verilir. İzin vermeden önce dosya sürüm sayfasındaki `SHA256SUMS.txt` ile doğrulanır. Hedef
mimari ve en düşük işletim sistemi sürümleri: [../release/platforms.md](../release/platforms.md).

İlk açılışta her platformda aynı akış izlenir ([../desktop/desktop.md](../desktop/desktop.md)):
1. Kurum adresini (`https://guide.kurum.local:8443`) ve kurum CA dosyasını (`ca.crt`, BT'den) girin.
2. Kayıt kodunu ve parolanızı girin.
3. Ekranda görünen cihaz parmak izini yöneticiye ayrı bir kanaldan (telefon veya yüz yüze) okuyun. Yönetici duyduğu izi panele yazar;
   panel izin yalnız kısaltılmış halini gösterir. Büyük ve küçük harf, tire ve alt çizgi önemlidir. 0.1.1 sunucusunda iz boşluksuz yazılır.
4. Yönetici onaylayınca sertifika otomatik kurulur.

## macOS (arm64, macOS 11+)

```sh
shasum -a 256 -c SHA256SUMS.txt --ignore-missing        # GUIDE_0.1.1_macos_arm64.zip: OK
ditto -x -k GUIDE_0.1.1_macos_arm64.zip ~/Downloads/
mv ~/Downloads/GUIDE_0.1.1_macos_arm64/GUIDE.app /Applications/
codesign --verify --deep --strict /Applications/GUIDE.app   # ad-hoc imza bütünlüğü
```

`.dmg` de vardır: açın ve `GUIDE.app`'i Uygulamalar klasörüne sürükleyin.

**İlk açılış:** Uygulama notarize edilmediği için macOS ilk açılışı engeller. Sistem Ayarları →
Gizlilik ve Güvenlik → "GUIDE yine de açılsın" → Aç. Bu izin yalnız bu uygulama içindir; Gatekeeper
kapatılmaz (`spctl --master-disable` KULLANMAYIN).

- Anahtarlar Anahtar Zinciri'nde `GUIDE/<profil>` hizmet adıyla tutulur.
- Profil dizini `~/Library/Application Support/GUIDE` altındadır.
- Komut satırı istemcisi `guide` zip içindedir: `sudo install -m 0755 GUIDE_0.1.1_macos_arm64/guide /usr/local/bin/guide`.

**Güncelleme:** Yeni `GUIDE.app` eskisinin üzerine kopyalanır. Profil ve anahtarlar korunur.

**Kaldırma:**
```sh
rm -rf /Applications/GUIDE.app /usr/local/bin/guide
rm -rf ~/Library/Application\ Support/GUIDE            # yerel profil, gelen kutusu kopyaları
security delete-generic-password -s "GUIDE/default"    # her profil için, "item could not be found" diyene kadar tekrarlayın
```
Kaldırmadan önce yöneticiden cihazınızı iptal etmesini isteyin.

## Windows (x86_64, Windows 10+)

1. `GUIDE_0.1.1_windows_x86_64.zip` dosyasını doğrulayın:
   `Get-FileHash .\GUIDE_0.1.1_windows_x86_64.zip -Algorithm SHA256` sonucunu `SHA256SUMS.txt` ile karşılaştırın.
2. Zip'i `C:\Program Files\GUIDE\` altına açın (yönetici izni gerekir) veya kullanıcı dizinine açın.
3. `guide-desktop.exe` dosyasını çalıştırın.

**SmartScreen uyarısı:** "Windows bilgisayarınızı korudu" uyarısı beklenir, çünkü Authenticode
imzası yoktur. "Ek bilgi" → "Yine de çalıştır" seçilir. SmartScreen'i KAPATMAYIN. Kurum dağıtımı için
`GUIDE_0.1.1_windows_x86_64.msi` da vardır (wixl ile üretildi, imzasız; Windows'ta kurulumu ÇALIŞTIRILAMADI).
İmzalı paket Windows'ta şu komutla üretilip kurum sertifikasıyla imzalanır:
`wix build packaging\guide-desktop.wxs -d BinDir=. -o GUIDE.msi`

- Anahtarlar Windows Kimlik Bilgisi Yöneticisi'nde (Credential Manager) tutulur.
- Profil `%LOCALAPPDATA%\GUIDE` altındadır (kullanıcıya özel, dolaşmayan).
- Komut satırı istemcisi `guide.exe`'dir.

**Güncelleme:** Uygulama kapatılır ve dosyalar yeni zip'tekilerle değiştirilir. MSI kullanılırsa
`MajorUpgrade` ile güncellenir.

**Kaldırma:** Klasör silinir. `%LOCALAPPDATA%\GUIDE` silinir. Kimlik Bilgisi Yöneticisi → Windows Kimlik
Bilgileri altındaki `GUIDE/<profil>` öğeleri kaldırılır.

## Linux (x86_64; Debian 12, Ubuntu 22.04+)

**Gereksinim — Secret Service:** Cihaz anahtarları `org.freedesktop.secrets` hizmetinde saklanır
(GNOME Keyring veya KWallet). Hizmet yoksa uygulama anahtarları açık metin dosyaya **yazmaz**; kurulum
yardımı gösterir. Kontrol için: `busctl --user status org.freedesktop.secrets`. Gerekirse:
`sudo apt install gnome-keyring`; oturum açılışında anahtarlık açık olmalıdır.

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
sudo apt install ./guide-desktop_0.1.1_amd64.deb      # bağımlılıkları çözer (Recommends: GL/X11/Wayland, portal, keyring)
guide-desktop &                                        # veya uygulama menüsü → GUIDE
```

`.deb` dışında `.tar.gz` de vardır: `tar xzf GUIDE_0.1.1_linux_x86_64.tar.gz && ./GUIDE_0.1.1_linux_x86_64/guide-desktop`.

**Güncelleme:** `sudo apt install ./guide-desktop_<yeni>_amd64.deb`.
**Kaldırma:** `sudo apt remove guide-desktop`. Ardından `rm -rf ~/.local/share/guide` (veya `$XDG_DATA_HOME/guide`) ile profil
silinir; anahtarlık öğeleri "Parolalar ve Anahtarlar" uygulamasından (`GUIDE/<profil>`) silinir.

## Doğrulama durumu (17.12.2026)

| Platform | Paket üretimi | Kurulum / ilk açılış / aktarım / güncelleme / kaldırma |
|---|---|---|
| macOS arm64 | geçti (zip + dmg, ad-hoc imza, `codesign --verify --deep --strict` geçti) | paketlenmiş uygulama açıldı, pencere görüntülendi ([../release/platforms.md](../release/platforms.md)). Aktarım/güncelleme/kaldırma testi paketlenmiş uygulamayla ÇALIŞTIRILAMADI |
| Linux x86_64 | tar.gz + .deb (yapı geri okunarak doğrulandı) | ÇALIŞTIRILAMADI: Linux masaüstü yok |
| Windows x86_64 | zip ve MSI (mingw-w64 çapraz derleme; içe aktarılan DLL'ler yalnız Windows sistem/UCRT DLL'leri, libgcc/libwinpthread yok) | ÇALIŞTIRILAMADI: Windows yok (zip ve MSI) |

Tekrar: her platformda bu belgedeki kur → ilk açılış → `guide send/receive` (veya GUI aktarımı) →
güncelleme → kaldırma adımları uygulanır. Sonuç `artifacts/desktop/platform-tests.json` dosyasına yazılır.
