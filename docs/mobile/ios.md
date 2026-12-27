# GUIDE iOS uygulaması

SwiftUI, iOS 17+. Çekirdek `crates/guide-mobile-core`; UniFFI ile Swift'e açılan statik XCFramework olarak bağlanır (ADR 0011). Kaynak: `mobile/ios/`.

## Yapı

| Yol | İçerik |
|---|---|
| `GUIDE.xcodeproj` | Elle yazılmış proje (XcodeGen/Tuist yok). `GUIDE/`, `GUIDETests/` ve `GUIDEUITests/` eşitlenmiş klasörlerdir: yeni `.swift` dosyası projeye kendiliğinden girer. Paylaşılan şema: `GUIDE`. |
| `GUIDE/` | `GuideApp` (kök, banner'lar, doğrulama sayfası), `SetupView` (sihirbaz), `MainTabs` (Sohbetler, Dosyalar, Kişiler, Ayarlar), `AppModel` (çekirdek köprüsü, olaylar), `KeychainStore` (`SecretStore`), `Logic` (arayüzsüz kararlar ve metinler), `Platform` (UIKit çağrıları, gizlilik perdesi), `Theme` (belirteçler). |
| `GUIDE/Assets.xcassets` | Renk belirteçleri (açık/koyu), `docs/design/kaynak/ikonlar` SVG'leri (şablon), `Logo`, `AppIcon` (açık/koyu/renklendirilmiş, `mobile/assets/icon/`), `SetupBackground` (yalnız sihirbaz; bkz. `mobile/assets/KAYNAK.md`). |
| `Support/Info.plist` | `UIAppFonts`, Dosyalar uygulamasında görünürlük (`UIFileSharingEnabled`, `LSSupportsOpeningDocumentsInPlace`), yerel ağ izni metni (`NSLocalNetworkUsageDescription`). |
| `Generated/` | `cargo xtask mobile:ios` çıktısı: `GuideMobileCore.xcframework` + `guide_mobile_core.swift`. Elle değiştirilmez. |
| `GUIDETests/` | Birim testleri: `AppModel` ve `Logic`, sahte çekirdekle. |
| `mactest/run.sh` | `GUIDETests`'i simülatör olmadan Mac'te çalıştırır; `Generated/` ister, Anahtar Zinciri'ne dokunmaz. |
| `GUIDEUITests/SmokeTests.swift` | Sır gerektirmeyen XCUITest: taze kurulumda sihirbaz açılır, adres doğrulaması ve sertifika adımı. |

Yazı tipleri `public/assets/fonts/` altından doğrudan pakete kopyalanır (Lato, Oswald, Crimson Pro; OFL metinleri de pakete girer). Renkler `public/assets/guide.css` ve `crates/guide-desktop/src/theme.rs` ile aynıdır. `guide.css`'te koyu tema yoktur: koyu değerler `Assets.xcassets` içinde türetildi; giden balon için ayrı `Bubble` rengi beyaz metinle 6,6:1 (açık) ve 7,6:1 (koyu) kontrast verir. Sihirbaz arka planında beyaz metin 13,9:1'dir.

## Davranış

- **Çevrimdışı:** telefondaki sohbetler açılışta hemen gösterilir ve sunucu yokken de okunur. Gönderme, yeni sohbet ve kişi listesi bağlantı ister.
- **Bağlantı:** edge'e ulaşılamazsa "Bağlanıyor…" şeridi görünür ve `restoreSession` 2 ile 30 sn arasında artan aralıklarla yeniden denenir. Yalnız oturum geçersizse giriş ekranına dönülür.
- **Giden dosya kopyası:** seçilen dosya `Caches/giden/<uuid>/` altına kopyalanır; gönderim bitince (başarı, hata, vazgeçme) silinir, onay beklerken durur. Yarıda kalanlar uygulama açılışında silinir.
- **Alınan dosyalar:** hangi aktarımın hangi dosyaya kaydedildiği UserDefaults'ta tutulur (`guide.saved.v1`: aktarım kimliği ve dosya adı). "Aç" yalnız bu eşlemeyi kullanır, ada göre tahmin etmez.
- **İlk gönderen:** parmak izi hiç onaylanmamış cihazdan gelen dosya, indirilmeden önce bir kez sorulur. Değişen cihaz ayrı bir onay kutusu ister.
- **Son alma:** bekleyen dosyada "Son alma: yarın 14.30" yazar; son 24 saatte uyarı rengine döner.
- **Yarım gönderim:** duran yükleme "Devam et" ile sürdürülür.
- **Mesaj saati:** sunucunun alma saatidir. Gönderenin saati beş dakikadan fazla farklıysa not düşülür.
- **Çıkış:** "Oturumu kapat" geçmişi telefonda bırakır, "Oturumu kapat ve mesajları sil" siler. Alınan dosyalar iki durumda da kalır.
- **Yeniden kayıt:** sertifikası biten ya da iptal edilen telefon giriş ekranındaki "Bu cihazı yeniden kaydet" ile yeni kodla kaydolur.
- **Koruma:** uygulama arka plana geçince içerik perdeyle örtülür. Kopyalanan mesaj kullanıcının öbür Apple cihazlarına gitmez. `Gelen` klasörü `completeUnlessOpen` dosya korumasını kullanır.
- **Kayıt reddi:** kayıt kodu adımına dönülür ve ret bilgisi orada gösterilir.
- **Taslak:** yazılan metin ve yanıt çubuğu gönderim başarılı olana kadar kalır.

## Derleme

Gerekenler: Xcode 16+ (denendi: Xcode 27.3, iOS 26.0 simülatörü), `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`.

```sh
cargo xtask mobile:ios                       # XCFramework + Swift bağlayıcıları → mobile/ios/Generated/
cd mobile/ios
xcodebuild -project GUIDE.xcodeproj -scheme GUIDE \
  -destination 'platform=iOS Simulator,name=iPhone 17 Pro' \
  -derivedDataPath ../../target/ios-dd build
xcodebuild -project GUIDE.xcodeproj -scheme GUIDE \
  -destination 'platform=iOS Simulator,name=iPhone 17 Pro' \
  -derivedDataPath ../../target/ios-dd test   # GUIDETests ve SmokeTests
sh mactest/run.sh                            # yalnız GUIDETests, simülatörsüz
```

Simülatör derlemesi ad-hoc imzalanır (`CODE_SIGN_IDENTITY = "-"`, takım yok); Anahtar Zinciri simülatörde bu imzayla çalışır. DerivedData'yı `target/ios-dd` altında tutun ve işiniz bitince silin (≈200 MB).

## Çalıştırma (dev edge)

1. Mac'te `cargo xtask dev:up` (edge `https://127.0.0.1:8443`). Simülatör Mac'in `127.0.0.1` adresine erişir; sunucu sertifikası bu adres için geçerlidir, TLS gevşetilmez.
2. Uygulamayı kurun: `xcrun simctl install booted ../../target/ios-dd/Build/Products/Debug-iphonesimulator/GUIDE.app`.
3. Sihirbaz: adres → kök sertifika (`.guide-dev/data/pki/ca.crt`'yi uygulamanın Belgeler klasörüne koyup "Dosyalar'dan seç" ya da metin olarak yapıştırın) → kayıt kodu → hesap → onay → giriş.
4. Kayıt kodu: `cargo xtask dev:code --profile alice >/dev/null` (kod stdout'a basılır; yönlendirin, `.guide-dev/secrets.json`'dan okuyun). Kod ve parola panoya `tr -d '\n' < dosya | xcrun simctl pbcopy booted` ile verilir (değer ekrana/loga yazılmaz) ve alana "Yapıştır" ile girilir. `simctl pbcopy` ile Türkçe karakter gönderirken `LANG=en_US.UTF-8` verin.
5. Yönetici onayı: cihazın **ekranda gösterdiği** parmak izi ile `target/debug/field approve --edge … --ca … --admin-cert .guide-dev/admin/admin-browser.crt --admin-key … --admin-password-file <0600 dosya> --device <id> --fingerprint <ekrandaki iz>`; panel izi farklıysa onay reddedilir (F-01). Uygulama birkaç saniyede bir yoklar ve onayda kendiliğinden giriş adımına geçer.
6. Karşı taraf olarak `tests/field` CLI'si: `field enroll/approve`, `field agent send|receive|inbox|message|sync`.

## Simülatörde gerçekten denenenler (17.12.2026, iPhone 17 Pro / iOS 26.0, dev edge)

- Kurulum: adres + CA (metin ve Dosyalar'dan seçim, ikisi de) → kayıt → yönetici onayı (ekrandaki izle, F-01 karşılaştırmalı) → otomatik yoklama → giriş. Yeni tasarımla baştan ikinci kez de yapıldı.
- Oturum sürdürme: uygulama yeniden başlatılınca `restoreSession` ile sohbetlere doğrudan açıldı (Anahtar Zinciri'nden).
- bob → iOS: 3 MB, 0,8 MB ve 2 MB dosyalar gerçek zamanlı geldi, "Kabul et" ile `Documents/Gelen/`e kaydedildi; üçünde de SHA-256 eşit.
- iOS → bob: Dosyalar sekmesinden (kişi → dosya, 2 dokunuş) ve sohbetten (+ → dosya, `shareFile`); ilk gönderimde parmak izi sayfası, onay sonrası gönderim; bob `agent receive` ile aldı, SHA-256 eşit (iki dosya: biri iki kez — doğrudan ve sohbette — gönderildi; üç aktarım).
- Mesaj: iOS → bob (bob `sync` ile çözdü, `failed: 0`), bob → iOS (gerçek zamanlı göründü, okunmamış rozeti), uzun basma → Yanıtla → alıntılı yanıt; bob aldı.
- Uygulama kapsayıcısında hesap parolası `grep -F` ile arandı, bulunmadı; profil dizininde yalnız config, CA, CSR, sertifika, şifreli yerel depo ve günlük var. Anahtarlar Anahtar Zinciri'nde.
- Koyu tema, sohbet listesi, sohbet, kişiler, ayarlar ekranları. Ekran görüntüleri: `docs/mobile/screens/ios-*.png`.
- Kişiler → mesaj (sohbeti açar), Kişiler → dosya (seçici açılır), Ayarlar → Oturumu kapat (giriş adımına döner), Dynamic Type (erişilebilirlik büyük), yeni ana ekran ikonu.
- XCUITest `SmokeTests` son kaynakla, taze kurulumda geçti.

Yukarıdaki kayıt 0.1.1 öncesi koda aittir. 27.12.2026'da eklenen davranışlar (çevrimdışı geçmiş, gizlilik perdesi, dosya koruması, yerel ağ izni, çıkışta silme, yeniden kayıt) simülatörde ve gerçek iPhone'da **denenmedi**.

Denenmeyenler: grup oluşturma ve gruptan ayrılma, ret ve iptal, Paylaş / Quick Look ile açma, sohbet balonundaki gelen dosyanın kabul/reddi (karşı taraf CLI'sında `shareFile` yok), "Bağlanıyor…" şeridi ve uygulama içi banner'ın görsel doğrulaması, arka plandan ön plana dönüş, VoiceOver ile gezinme, Release yapılandırması, gerçek cihaz.

## İmza, TestFlight ve dağıtım için gerekenler

- Kurumun Apple Developer Program üyeliği (kurumsal hesap ya da Apple Business Manager ile özel dağıtım).
- `PRODUCT_BUNDLE_IDENTIFIER` (`tr.edu.aybu.guide` yer tutucu) ve `DEVELOPMENT_TEAM` ayarı; `CODE_SIGN_STYLE = Automatic` ya da dağıtım sertifikası + provisioning profile.
- Gerçek cihazda Anahtar Zinciri için ek entitlement gerekmez (varsayılan erişim grubu). Uygulama grubu/paylaşım eklentisi yoktur.
- `ITSAppUsesNonExemptEncryption = YES` ayarlıdır: uygulama standart dışı uçtan uca şifreleme içerir; App Store Connect'te ihracat uyum beyanı (ve gerekirse yıllık self-classification raporu) gerekir.
- Gizlilik: kamera/fotoğraf izni istenmez; dosyalar sistem seçicisiyle alınır. App Store gizlilik etiketi: veri toplanmaz (kurum sunucusu dışında üçüncü taraf yok).
- Üçüncü taraf lisans listesine UniFFI (MPL-2.0) ve yazı tiplerinin OFL metinleri eklenmelidir.

## Bilinen eksikler

- **Uygulama kaldırılınca Anahtar Zinciri silinmez** (iOS davranışı). Düzeltildi (A0, 17.12 akşamı): ilk açılışta UserDefaults'ta `guide.installed.v1` işareti yoksa ve telefonda profil de yoksa `KeychainStore.deleteAll()` bu uygulamanın `GUIDE/` servisli tüm öğelerini siler. Simülatörde kaldır-yeniden kur sonrası anahtar veritabanında GUIDE öğesi kalmadığı görüldü. Edge'deki eski cihaz kaydını yönetici iptal etmelidir.
- **"+" altında fotoğraf ekleme yok**: yalnız Dosyalar seçicisi (fotoğraf Dosyalar'a kaydedilip seçilebilir). PhotosPicker eklenmedi.
- `Documents/Gelen` artık profil dizini gibi yedekten hariç (`isExcludedFromBackup`); alınan kurum dosyaları iCloud veya cihaz yedeğine çıkmaz (Android'de `allowBackup=false`). Kurum bunu isterse değiştirilebilir.
- **QR ile kurulum yok** (adres + CA): CA Dosyalar'dan ya da metin olarak alınıyor.
- **Okundu bilgisi var** (ADR 0003 ek): giden balonda tek tik (gönderildi), çift gri tik (teslim edildi), çift mavi tik (okundu); grupta kısmi okuma erişilebilirlik etiketinde "n/m kişi okudu". Okundu bildirimi yalnız sohbet ekrandayken ve uygulama etkinken gider (`markChatRead`). Ayarlar → Gizlilik → "Okundu bilgisi" anahtarı; kurum kapattıysa anahtar devre dışı ve "Kurumunuz kapattı" yazar. Simülatörde iki istemciyle elle denenmedi; akış `e2e_edge.rs` ile çekirdek düzeyinde sınandı.
- **Sohbet arşivi/silme yok** (çekirdekte yok); kaydırma eylemi yalnız grup için "Ayrıl".
- **Üçüncü taraf lisans listesi uygulamada yok.** Dağıtımdan önce eklenmelidir (yukarıdaki bölüm).
- **Daha yeni GUIDE sürümünden gelen mesaj** atlanır ve sunucuda bekler; uygulama bunu kullanıcıya bildirmez.
- **Kişiler cihaz başına listeleniyor** (aynı kişinin iki cihazı iki satır). Kişi başına gruplama yapılmadı.
- Dosya alırken gönderenin onaylanmış parmak izi değişmişse parmak izi sayfası "Doğruladım, al" düğmesiyle açılır; dosya onaydan önce indirilmez.
- Paylaşılan dosyanın ulaşmadığı cihazlar gönderimden sonra uyarı olarak yazılır (`SharedFile.missedNote`).
- Sohbet içi paylaşımda her alıcı cihaz için ayrı aktarım oluşur; balonda tek kart ve "n/m cihaza teslim edildi" olarak birleştirildi.
- Bu Xcode/simülatör sürümünde bağlam menüsü öğesine ilk dokunuş bazen yutuluyor (otomasyon aracıyla); ikinci dokunuşta çalışıyor. "+" düğmesi bu yüzden menü yerine doğrudan seçiciyi açar.
- Canlı edge'e karşı otomatik (XCUITest) uçtan uca test yok: XCUITest'in panoya yazdığı değer uygulamaya ulaşmadı ve `typeText` değerleri xcresult'a yazdığı için sırlar yazdırılmadı. Canlı akış elle (simülatör + `simctl pbcopy`) sürüldü.
- Bağlayıcının "built for newer iOS-simulator version" uyarısı giderildi: `xtask mobile:ios` Rust ve C (ring) derlemesine `IPHONEOS_DEPLOYMENT_TARGET=17.0` veriyor; yeniden derlemede uyarı yok. Gerçek iOS 17/18 cihazında denenmedi.
- Arka plan yükleme (`beginBackgroundTask`) eklenmedi; uygulama askıya alınınca aktarım yarım kalır, ön plana dönüşte sürdürülür; kendiliğinden sürmezse dosyanın yanında "Devam et" görünür (ADR 0011).
- Gerçek cihazda derlenmedi/çalıştırılmadı (imza yok).
