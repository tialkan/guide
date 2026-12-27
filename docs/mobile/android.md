# GUIDE Android uygulaması

Kotlin + Jetpack Compose (Material 3, kurumsal belirteçler). Çekirdek `crates/guide-mobile-core`, UniFFI/JNA ile bağlanır (ADR 0011). Kaynak: `mobile/android/`.

## Derleme

Gerekenler:
- JDK 17+ (Android Studio JBR yeterli).
- Android SDK: platform 36, build-tools.
- NDK: `~/Library/Android/sdk/ndk/<sürüm>` ya da `ANDROID_NDK_HOME`.
- Rust hedefleri: `rustup target add aarch64-linux-android x86_64-linux-android`.

```sh
cargo xtask mobile:android            # .so (arm64-v8a, x86_64) + Kotlin bağlayıcıları
cd mobile/android
export JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
./gradlew assembleDebug               # app/build/outputs/apk/debug/app-debug.apk
./gradlew assembleRelease             # anahtar verilmişse imzalı, verilmemişse app-release-unsigned.apk
./gradlew :app:testDebugUnitTest      # JVM birim testleri (sahte çekirdek)
./gradlew connectedDebugAndroidTest   # Compose duman testi (emülatör/cihaz gerekli)
```

Notlar:
- `cargo xtask mobile:android` `cargo-ndk` istemez; NDK'nın `clang` sarmalayıcısını (API 26) doğrudan linker olarak verir. 16 KB sayfa boyutu için `-Wl,-z,max-page-size=16384` ile bağlar (`llvm-readelf -lW` → `LOAD … 0x4000`).
- Üretilen dosyalar `.gitignore`'dadır (`jniLibs/` kökte, `java/uniffi/` `mobile/android/.gitignore` içinde); her derlemeden önce xtask çalıştırılır.
- xtask, UniFFI 0.33 Kotlin üreticisinin `message` adlı hata alanında ürettiği belirsiz `override` hatasını üretim sonrası düzeltir (`fix_kotlin_message`).
- `mobile:android` lisans metinlerini de uygulamaya koyar (`assets/LICENSES.txt`).
- `cargo xtask package:android <imzalı-sürüm.apk>` Gradle'ın ürettiği APK'yı denetleyip `dist/` altına koyar. Hata ayıklamaya açık APK reddedilir; geliştirme APK'sı için `cargo xtask audit:package --debug-apk` kullanılır.
- `minSdk 26`, `targetSdk 36`. `applicationId tr.edu.aybu.guide` yer tutucudur.

## Çalıştırma (geliştirme)

Mac'teki dev edge `https://127.0.0.1:8443` adresinde çalışır. Sunucu sertifikasının SAN alanında `10.0.2.2` olmadığı için emülatörde TLS gevşetilmez; bunun yerine port yönlendirilir:

```sh
adb reverse tcp:8443 tcp:8443   # emülatörde https://127.0.0.1:8443
adb push .guide-dev/data/pki/ca.crt /sdcard/Download/guide-ca.pem
```

`.crt` uzantılı dosyayı Android'in dosya seçicisi "CA yükle" diye Ayarlar'a yönlendirir. Bu yüzden dosyayı `.pem` uzantısıyla verin. Kurumlar da CA'yı `.pem` olarak dağıtmalıdır.

Kurulum adımları:
1. Kurum adresi.
2. CA dosyası (SAF ile seçilir).
3. Kayıt kodu.
4. Kullanıcı adı.
5. Parola.
6. Yönetici onayı: otomatik yoklanır. Yönetici, ekrandaki parmak izini panelde karşılaştırır.
7. Giriş.

## Güvenlik

- **Sır deposu (`KeystoreSecretStore`):**
  - Android Keystore'da üretilen, dışa aktarılamaz AES-256-GCM anahtarı kullanılır.
  - Şifreli veri `files/secrets/<sha256>.bin` altında tutulur.
  - AAD olarak `GUIDE/<profil>/<öğe>` bağlanır.
  - `set` atomiktir: önce geçici dosyaya yazılır, `fsync` yapılır, ardından `ATOMIC_MOVE` ile taşınır.
  - Telefon kilitliyken `Unavailable` döner. Anahtar kaybolduysa `Failed` döner ve uygulama yeniden kayıt önerir; okuma sırasında yeni anahtar üretilmez. Düz metin yedek yoktur.
- **Son uygulamalar ekranı:** Android 13 ve üstünde ekran görüntüsü alınmaz. Daha eski sürümlerde görünür.
- **Ekran kilidi:** telefonda ekran kilidi yoksa uygulama uyarır, engellemez.
- **Alınan dosya:** uygulama içinden silinebilir; dosya da kaydı da gider.
- **Çıkış:** mesajları ve alınan dosyaları silmek ayrı ayrı seçilir, ikisi de varsayılan olarak kapalıdır.
- **Yedekleme:** `allowBackup=false`. `dataExtractionRules` bulut yedeğini ve cihaz aktarımını tamamen dışlar.
- **Ağ:** `networkSecurityConfig` ile düz HTTP kapalıdır. TLS'yi çekirdek, yalnız kurum CA'sı ile doğrular.
- **Dosya paylaşımı:** `FileProvider` yalnız `files/received/` dizinini geçici okuma izniyle açar.
- **Giden dosya kopyası:** çekirdek yol istediği için seçilen dosya `files/outgoing/<uuid>/` altına kopyalanır. Kopya gönderim bitince (başarı, hata, vazgeçme) silinir; onay beklerken durur. Yarıda kalanlar uygulama açılışında silinir.
- **P2P ve FCM:** kapsam dışıdır. Bildirimler yalnız uygulama ön plandayken gösterilir (üst şerit ve Snackbar).

## Arayüz

- **Gezinme:**
  - Alt çubukta Sohbetler (açılış), Dosyalar, Kişiler ve Ayarlar sekmeleri var.
  - Üstte büyük başlık, Ayarlar dışında arama bulunur. Kişi araması indirilen dizin üzerinde yapılır.
  - Yeni sohbet ve dosya gönderme için FAB kullanılır.
- **Sohbet listesi:** baş harfli avatarlar, okunmamış rozeti, uzun basınca seçim (yalnız gruplar seçiliyse ayrılma), çekerek yenileme.
- **Sohbet ekranı:**
  - Balonlar: gönderilenler sağda ve lacivert, gelenler solda ve nötr renkte.
  - Gün ayırıcıları ve saat.
  - Gönderim durumu: tek tik "gönderildi", çift tik "teslim edildi", çift mavi tik "okundu".
  - Yazılan metin ve yanıt çubuğu gönderim başarılı olana kadar kalır.
  - Yanıtlama: balonu sağa kaydırarak ya da uzun basınca açılan menüden. Aynı menüde kopyalama da var; TalkBack özel eylemleriyle de yapılabilir.
  - Dosya kartı balonun içinde görünür. Gelen dosyada Kabul / Reddet, kayıttan sonra Aç / Paylaş düğmeleri çıkar.
- **Parmak izi onayı:** `TrustRequired` hatası bir ModalBottomSheet açar. Sayfada ad, 4'erli gruplanmış parmak izi ve "Doğruladım, gönder" düğmesi bulunur. Cihaz değiştiyse başlık "Parmak izi değişti" olur ve önceki iz de gösterilir. Dosya alırken gönderenin izi hiç onaylanmamışsa ya da değişmişse aynı sayfa açılır; dosya onaydan önce indirilmez. Değişen cihaz ayrı bir onay kutusu ister ve ana düğme göndermemek ya da almamaktır.
- **Dosyalar:** gelen ve giden sekmeleri, durum çipleri (metinler masaüstüyle aynı) ve ilerleme gösterilir. Giden aktarım sola kaydırılarak iptal edilir.
- **Çevrimdışı:** telefondaki sohbetler sunucu yokken de açılır. Gönderme ve dosyalar bağlantı ister.
- **Yarım gönderim:** duran yükleme "Devam et" ile sürdürülür.
- **Yeniden kayıt:** giriş ekranındaki "Bu cihazı yeniden kaydet". Eski cihaz anahtarları kod denetlenmeden silinir; kod reddedilirse yenisi gerekir.
- **Kayıt reddi:** kayıt kodu ekranına dönülür ve ret bilgisi orada gösterilir.
- **Kurulum:** her ekranda tek soru, büyük düğmeler ve ilerleme noktaları var. Arka planda koyu doku ve gece perdesi kullanılır, metinler beyazdır.
- **Görünüm ve erişilebilirlik:** koyu tema, edge-to-edge, predictive back (`enableOnBackInvokedCallback`), TalkBack etiketleri ve haptik geri bildirim.
- **Bağlantı:** bağlantı koptuğunda üstte ince "Bağlanıyor…" şeridi görünür.
- **İkon:** adaptive (gradyan arka plan, glif ön plan, monochrome) ve mipmap PNG'ler. Kaynak: `mobile/assets/icon/`.

## İmza ve Google Play için gerekenler

1. Bir yükleme anahtarı oluşturun: `keytool -genkeypair -keystore upload.jks -alias upload -keyalg RSA -keysize 4096 -validity 10000`. Anahtar depoda tutulmaz.
2. Sürüm derlemesi anahtarı dört ortam değişkeninden okur: `GUIDE_ANDROID_KEYSTORE` (dosya yolu), `GUIDE_ANDROID_KEYSTORE_PASSWORD`, `GUIDE_ANDROID_KEY_ALIAS`, `GUIDE_ANDROID_KEY_PASSWORD`. Biri eksikse APK imzasız kalır ve derleme eksik adı yazar. Play için `bundleRelease` ile AAB üretin ve Play App Signing'i açın.
3. Kesin `applicationId`'yi belirleyin (şu an yer tutucu). `versionCode` ve `versionName` değerlerini yönetin.
4. R8 (`isMinifyEnabled`) şu an kapalı. Açılırsa `proguard-rules.pro` içindeki JNA ve UniFFI kurallarıyla yeniden test edin.
5. Play Console'da şunlar gerekir: Veri güvenliği formu (şifreli dosya ve mesaj, toplanan veri yok), gizlilik politikası URL'si, hedef API 36 uyumu ve 16 KB sayfa uyumu (sağlandı).

## Emülatörde denenenler (17.12.2026, API 35 arm64)

- **Kurulum:** SAF ile CA seçimi, `configure`, gerçek kod ile `enroll` (Keystore'da anahtar) ve otomatik yoklama denendi. Yönetici onayı ekrandaki iz ile yapıldı (`field approve`). Ardından giriş yapıldı. Uygulama yeniden başlatılınca `restoreSession` oturumu Keystore'daki belirteçle sürdürdü.
- **Dosya gönderme (telefon → alice):** dosya SAF ile seçildi, alıcı seçildi ve parmak izi sayfası çıktı. "Doğruladım, gönder" sonrası alice (`guide-field`) dosyayı aldı. SHA-256 değerleri eşit çıktı.
- **Mesaj:** alice'in mesajı geldi ve telefondan yanıt gönderildi (grup cihazları için parmak izi sayfası çıktı). alice `agent sync` ile yeni mesajları aldı.
- **Duman testi:** `SmokeTest` (Compose, cihaz üstünde) geçti.

## Çekirdek düzeltmesinden sonra (17.12.2026, ikinci tur)

`publish.rs` artık `renameat2(RENAME_NOREPLACE)` yedeğini kullanıyor ve `find_published` güncellendi. Bu çekirdekle yeniden derlenip denendi.

- **Dosyalar sekmesinden alma:** alice (guide-field) 3 MB dosya gönderdi. Dosya kabul edildi ve SHA-256 eşit çıktı (`b2425d61…`). Edge durumu `DELIVERED`. İlk turda `link` reddiyle takılan aktarım da sonradan tamamlandı (SHA `02bd885c…` eşit).
- **Balon içinden alma:** iOS'tan sohbette paylaşılan dosya karttaki "Kabul et" ile alındı ve kart "Alındı · Aç · Paylaş" durumuna geçti (`android-21`, `android-22`). Bu deneme ilk düzeltmenin `.so`'suyla yapıldı; ikinci güncellemeden sonra Dosyalar yolu tekrarlandı.
- **logcat:** `avc: denied` sayısı 0.
- **Sohbette paylaşım (`shareFile`):**
  - Ataşla dosya seçildi ve parmak izi sayfası açıldı.
  - alice dosyayı aldı; SHA eşit (`aa294f85…`) ve balonda "Teslim edildi" görünüyor.
- **Uzun basma:** Yanıtla / Kopyala menüsü çalışıyor.
- **Sağa kaydırarak yanıt:** yanıt çubuğu açılıyor; gönderilen yanıt balonda alıntıyla görünüyor.
- **Bağlanıyor şeridi:** `dev:down` sonrası 5 sn içinde göründü, `dev:up` sonrası 5 sn içinde kayboldu (`android-28`).
  - Bu sırada bir hata bulundu ve düzeltildi: hatalı `SessionEnded` olayı kullanıcıyı çıkış ekranına atıyordu. Artık uygulama `restoreSession` ile artan aralıklarla yeniden bağlanıyor. Yalnız oturum geçersizse giriş ekranına dönülüyor.

## Bilinen eksikler

- **Okundu bilgisi:** giden balonda tek tik, çift tik ve çift mavi tik (okundu) gösteriliyor; ekran okuyucu etiketi "okundu" ya da grupta "n/m kişi okudu". Bildirim yalnız sohbet açıkken ve etkinlik ön plandayken (`onResume`/`onPause`) gidiyor. Ayarlar → Gizlilik → "Okundu bilgisi" anahtarı; kurum kapattıysa devre dışı ve "Kurumunuz kapattı". Emülatörde iki istemciyle elle denenmedi.
- **Dosyalar sekmesinden gönderim iki seçim:** iOS'taki gibi FAB → kişi → dosya; dosya seçilince gönderim başlar. Sohbet içinden de iki dokunuş: ataş ve dosya. Emülatörde elle denenmedi (yalnız `assembleDebug`).
- **Release APK:** anahtar verilmezse imzasızdır, R8 kapalıdır. Cihaza kurulmadı.
- **27.12.2026 değişiklikleri:** bu çalışmada Android SDK yoktu. Kod gerçek Gradle ile derlenmedi, emülatörde ve cihazda denenmedi. İlk gerçek derleme CI'dadır.
- **v0.1.1 ve öncesinin APK'sı** hata ayıklamaya açık geliştirme derlemesidir. 0.1.2'nin deneme APK'sı sürüm derlemesidir ve aynı geliştirme anahtarıyla imzalandığı için onun üzerine kurulur. Kurumun anahtarıyla imzalı APK onun üzerine kurulmaz; eski uygulama kaldırılır ve telefon yeniden kaydedilir.
- **Kurum adı ve sertifika ekranı:** yeni tasarımın ekran görüntüsü yok (cihaz kayıtlıyken yeniden kurulum gerekir).
