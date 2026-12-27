# GUIDE teslim raporu (kılavuz bölüm 12)

> **Güncelleme 28.12.2026.** Paket tablosu ve test sayıları v0.1.2 sürümüne göre yenilendi (değişiklikler: `docs/release/v0.1.2.md`), biten işler "Açık işler" tablosundan çıkarıldı. Tarihli bölümler (17.12.2026 sonuçları, "Son düzeltmeler", "Yayın", "Soak ve son Pi kurulumu") o günün kaydıdır.
> `artifacts/` yolları geliştirme makinesindeki ham kayıtları gösterir; yayımlanabilen bölümün temizlenmiş kopyaları depodaki `evidence/` klasöründedir (kapsam: `evidence/README.md`).

```text
GUIDE: sürüm 0.1.2, 28.12.2026, kabul koşusu 20261227T222002Z-local-1599 (ağaç özeti koşunun results.json dosyasında)
Yerel prototip  BAŞARISIZ (verify:release; zorunlu eksik yerel T13)  Hedef platformlar  BAŞARISIZ
Araştırma       ÇALIŞTIRILAMADI                                       Kurum pilotu       ÇALIŞTIRILAMADI (BLOKE)
```

`cargo xtask verify:release --scope local` exit 1 ile çıkar ve "Yerel prototip BAŞARISIZ" yazar. Bu katmandaki tek zorunlu eksik yerel T13'tür (bu Mac'te paket yakalama yok, KISMİ). T04, T05B ve T12 de yerel koşuda KISMİ'dir; yerel katmanda bunları kabul etmek A0'ın kararıdır. T13 Pi üzerinde nft sahip sayaçlarıyla GEÇTİ (`docs/research/field-pi5.md`), ama bu saha kanıtı yerel katmandaki T13 kaydının yerine geçirilmedi.

`--scope full` de exit 1 ile çıkar:
- **Yerel prototip:** BAŞARISIZ (T13).
- **Hedef platformlar:** BAŞARISIZ. Paketler imzasız, T12 KISMİ, T14 çalıştırılmadı, üç platformda kur/kaldır kanıtı yok.
- **Araştırma:** ÇALIŞTIRILAMADI. `bench --profile pi-full` hedef donanımı (8 GB + NVMe + LAN) ister; T16–T19 için verify kaydı yok. Pi 5 saha ölçümleri ve geçen 24 saatlik dayanıklılık koşusu (T19) bu kaydın yerine geçmez.
- **Kurum pilotu:** ÇALIŞTIRILAMADI (T15).

Kanıt: `artifacts/release/verify-local.json`, `artifacts/release/verify-full.json`. Pi kanıtı `artifacts/pi/evidence.json` (GEÇTİ; kapsam: kurulum ve çalıştırma, Pi 5 16 GB, Wi-Fi, SD kart). Bu davranış kılavuzun istediğidir: eksik katman başka katmanın başarısıyla kapatılmadı.

## Başlatma ve ilk giriş

- **Geliştirme:**
  - `cargo xtask doctor`
  - `cargo xtask dev:init`
  - `cargo xtask dev:up`
  - `cargo xtask dev:desktop --profile alice`
  - `cargo xtask dev:desktop --profile bob`
  - `cargo xtask dev:down`

  Ayrıntı: `README.md`.
- **Üretim (Pi):** `docs/ops/install.md`. Yönetici tarayıcı sertifikası: `docs/admin/browser-certificate.md`.
- **Panel:** `https://<edge>:8443/admin`. Yönetici sertifikası ve parola gerekir.

## Paketler (v0.1.1 sürümü, hepsi imzasız TEST PAKETİ)

Sürüm sayfasındaki `SHA256SUMS.txt` ile doğrulanır. Aynı özetler geliştirme makinesinde `dist/SHA256SUMS` dosyasındadır.

| Dosya | Platform | Boyut | SHA-256 |
|---|---|---|---|
| guide-edge_0.1.1_arm64.tar.gz | Pi 5, Raspberry Pi OS 64 bit, glibc ≥ 2.34 | 15,7 MB | cee145695d304bd5e9bcab8df4d483e569632b2416390cfe00c72634ac47be4f |
| guide-edge_0.1.1_amd64.tar.gz | Linux x86_64 sunucu | 16,5 MB | 7b2408a03091c6ba269d8c57e683b3bc7d2766effa0b2f7ae8882034dd9d66b7 |
| GUIDE_0.1.1_macos_arm64.dmg | macOS 11+, Apple silikon (ad-hoc imza) | 18,2 MB | 07169195a4d45f5f86e251e5830b98159dabae4e9195d44117d2007e382e3c15 |
| GUIDE_0.1.1_macos_arm64.zip | aynı, zip | 16,7 MB | ca59fe316e4a24ca6e359e736c5dec79f4a91a17fca4067b0153438d9c98caf2 |
| guide-desktop_0.1.1_amd64.deb | Debian/Ubuntu x64 | 19,4 MB | 9bd4635780399f5fab5d80aa7f3b6149433c5b32702cde70c9d6a5de54c58d40 |
| GUIDE_0.1.1_linux_x86_64.tar.gz | Linux x64 | 19,7 MB | 911648c3cd3668b13b6dbf59dd0e624fa255251c3b8eed9e20ed3ae18d09db36 |
| GUIDE_0.1.1_windows_x86_64.zip | Windows 10/11 x64 | 18,7 MB | 452514ae08ce9d5ae2997000d667eccadf44b9c7ef2fb88072bf1b0a9baae36f |
| GUIDE_0.1.1_windows_x86_64.msi | Windows 10/11 x64 (wixl ile üretildi; Windows'ta kurulumu denenmedi) | 17,8 MB | 3f2f80c1a8aaaef7b55256d8e09df315dd27cc401491299b26896f73f3162c15 |
| GUIDE_0.1.1_android_debug.apk (yalnız sürüm sayfasında) | Android 8+, deneme amaçlı debug derlemesi | 27,3 MB | e59ccd7723741400f7561ab6b048accf714fbf400db9f3d85c69324ef31a5163 |

`shasum -c` ve içerik denetimi geçti. Paketler 23.12.2026'da derlendi. Paket özeti zaman damgaları yüzünden her derlemede değişir. 23.12.2026'da yayımlanan 0.1.1 arm64 paketi root'suz ayrı kurulumda denendi: v0.1.0'dan yükseltme (000800 göçü), bekleyen dosyanın teslimi, önceki kodla derlenmiş istemcinin yeni sunucuyla çalışması, mesaj, şifreli yedek ve geri yükleme geçti. v0.1.0 paketlerinin özetleri kendi sürüm sayfasındadır.

Saha testleri (T04, T05, T13, T16–T18) eski bir edge derlemesiyle (`e3779e91…`) koşuldu ve bu paketlerle yinelenmedi.

Her pakette şunlar var:
- Lisans listesi: `dist/LICENSES/`
- CycloneDX SBOM: `dist/SBOM/`
- İçerik denetimi: CA ya da test anahtarı, `.env`, profil, veritabanı, log ve PDF yok.

Android APK dışındaki tüm paketler `dist/MANIFEST.json` dosyasında listeli.

## Testler

- **Çalışma alanı (`cargo test --workspace`):** 475 geçti, 0 başarısız, 4 yok sayıldı (28.12.2026) (mobil çekirdek testleri dahil). Clippy uyarısı 0.
- **xtask:** `test:unit`, `test:contracts`, `test:integration` ve `test:controls` güncel kaynakta geçti.
- **Site (`kvkkuyumlu-site`, `cargo test`):** 19 geçti (22.12.2026).
- **Kabul (`acceptance --suite local`):** koşu `evidence/runs/20261227T222002Z-local-1599` (28.12.2026, CI). 17 GEÇTİ, 4 KISMİ, 0 BAŞARISIZ.
  - GEÇTİ: T01, T02, T03, T05, T06, T07, T08, T09, T10, T11, M01–M06, D01
  - KISMİ: T04 (loopback), T05B, T12 (yerel iki düğüm provası), T13 (yerel; Mac'te pcap yok)
  - D01'deki önceki başarısızlık bir test sürücüsü hatasıydı: `/var` ile `/private/var` sembolik bağı yüzünden yol karşılaştırması yanlış sonuç veriyordu. Düzeltme `tests/system/src/desktop_cases.rs` içinde canonicalize ile yapıldı.
- **Pi 5 saha çalışması** (`docs/research/field-pi5.md`; Pi 5 16 GB, Debian 13, Wi-Fi, SD kart, kişisel bir VPN istemcisi açık):
  - Kanıt dizinleri: `artifacts/runs/20261217T021703Z-field-pi5/`, `artifacts/runs/20261217T043823Z-field-pi5-rerun/`, `artifacts/runs/20261217T025132Z-bench-remote-82670/`, `artifacts/runs/20261217T041634Z-bench-remote-90876/`
  - Uzak kayıt: GEÇTİ.
  - T04 (Mac↔Pi gerçek LAN): KISMİ. 10 MB ve 100 MB P2P host/host, edge'e giden parça 0, SHA eşit. İlk koşuda proton0 VPN adresi ICE adayı olarak kullanıldı; düzeltildi ve yeniden koşuda proton0'dan GUIDE paketi 0. Mac tarafında utun dışlaması paket düzeyinde gözlenmedi.
  - T05 gerçek ağ kolu: ilk koşu BAŞARISIZ (alıcı öldürüldü, gönderen 418 sn asılı kaldı; F-28). Düzeltmeden sonra yeniden koşu GEÇTİ: 17 sn'de RouteFallback, aynı transferId ile TCP, DELIVERED, SHA eşit. Tek gözlem.
  - T13 (Pi): nft sahip sayaçlarıyla GEÇTİ. GUIDE süreçleri için dış paket, DNS ve STUN 0.
  - T16/T18: KISMİ. 12 hücre, 350/350 teslim. 1 GB merkezi yol, 50 kullanıcı merkezi yol ve 100 MB çok kullanıcılı hücreler Wi-Fi yavaş olduğu için koşulmadı.
  - T17: GEÇTİ (sistem davranışı).
  - T19: ilk 24 saatlik koşu KESİLDİ. İkinci koşu 18.12.2026'da GEÇTİ: 24 saat, 1378/1378 aktarım (`docs/research/soak.md`).
  - Panel Pi verisiyle doğrulandı.
- **Çalıştırılamadı:**
  - T14: gerçek Windows ve Linux makinesi, iki Pi düğümü yok
  - T15: kurum yetkisi ve bağımsız değerlendirme yok
- **Ölçüm (önceki, aynı makinede):** `bench smoke` GEÇTİ (`artifacts/runs/20261216T223736Z-bench-smoke-13881`, tek tekrar):
  - 10 MB P2P: 1,2 sn
  - 10 MB TCP: 0,44 sn
  - 10 MB STORE: 0,42 sn
  - Enerji: null (ölçer yok)

## Mobil uygulamalar (ADR 0011)

Ortak Rust çekirdeği `crates/guide-mobile-core` (UniFFI 0.33) iOS SwiftUI (`mobile/ios`) ve Android Jetpack Compose (`mobile/android`) arayüzlerine açılır. Mobilde P2P ve anlık bildirim yoktur; aktarımlar edge üzerinden gider. Sırlar iOS Anahtar Zinciri'nde ve Android Keystore'da (AES-GCM, dışa aktarılamaz) tutulur. Arayüz iMessage/WhatsApp tarzıdır: Sohbetler, Dosyalar, Kişiler, Ayarlar; balon içi dosya kartı ve kabul; parmak izi doğrulama sayfası; "Bağlanıyor…" şeridi.

| | iOS | Android |
|---|---|---|
| Derleme | `cargo xtask mobile:ios`, `xcodebuild … build` (`docs/mobile/ios.md`) | `cargo xtask mobile:android`, `./gradlew assembleDebug` (`docs/mobile/android.md`) |
| Ortam | Simülatör, iPhone 17 Pro, iOS 26; gerçek dev edge | Emülatör, API 35 arm64; gerçek dev edge |
| Denenen | Kayıt, onay, giriş, iki yönlü dosya (SHA eşit), mesaj ve yanıt, koyu tema, büyük yazı | Kayıt, onay, giriş; dosya alma ve gönderme (SHA eşit, DELIVERED); sohbette paylaşım; uzun basma; kaydırarak yanıt; "Bağlanıyor…" şeridi |
| Otomatik test | `SmokeTests` (XCTest); canlı edge'e karşı XCUITest yok | `SmokeTest` (Compose, cihaz üstünde) geçti |
| Gerçek cihaz | denenmedi | denenmedi |
| İmza ve mağaza | imzasız (simülatörde ad-hoc), App Store'a yüklenmedi | release APK imzasız, Play'e yüklenmedi |
| Kanıt | `docs/mobile/screens/ios-*.png` | `docs/mobile/screens/android-*.png` |

Çekirdek testi: `crates/guide-mobile-core/tests/e2e_edge.rs` gerçek edge sürecine karşı kayıt, onay, giriş, parmak izi onaylı gönderme ve alma, mesaj, oturumu sürdürme ve çıkışı sınar; profil dosyalarında sır olmadığını denetler.

Mobil sırasında bulunup düzeltilen çekirdek hataları:
- Android'de SELinux hard link engeli: renameat2 NOREPLACE yedek yolu ve journal kimliğiyle kurtarma.
- Kurtarma taramasının arada silinmiş adda durması: dizin bir kez okunuyor, boyut da denetleniyor. Bu ikinci görüşle (Gemini) yakalandı.
- iOS'ta yeniden kurulumda Anahtar Zinciri temizliği.
- Alınan dosyaların iCloud yedeğinden hariç tutulması.
- iOS 17 dağıtım hedefi.

Eksikler: uygulama arka plandayken bağlantı kopar, QR ile kurulum yok. Okundu bilgisi sonradan eklendi (ADR 0003 eki, göç 000700).

Uygulama ikonu Gemini taslağından vektöre çevrildi (`mobile/assets/icon/README.md`). Kurulum sihirbazının arka planı Midjourney dokusudur ve yalnız mobilde kullanılır (`mobile/assets/KAYNAK.md`). Tanıtım sitesi sahip kararıyla Quiver çizimleri ve Midjourney görselleri kullanır.

## Son düzeltmeler (17.12.2026 akşamı)

- **F-29:** panel `Referrer-Policy` `same-origin` (gerçek tarayıcıda giriş reddi).
- **F-30:** Pi açılışında dinleme adresi en çok 120 sn bekleniyor; `StartLimit` ayarı `[Unit]`'e taşındı.
- **F-31:** `admin:create` / `admin:set-cert` tire ile başlayan parmak izini kabul ediyor.
- **Sinyal:** her `rtc.*` mesajında oturum denetimi; iptal penceresi 5 sn'den 0'a indi.

Ayrıntı: `docs/security/findings.md`.

## Dış ikinci görüş

Projenin geneli için Gemini'den ikinci görüş alındı. Geçerli bulunan noktalar `docs/security/threat-model.md` §4'te "bilinen kısıtlar" olarak duruyor; yeni F numarası açılmadı:
- İleri gizlilik ve ihlal sonrası güvenlik yok.
- Ara CA edge'de; edge ele geçirilirse dizin manipülasyonu mümkün.
- Yöneticiye güven gerekir (gizli cihaz onayı, F-01).
- Denetim zinciri ve kontrol noktası aynı düğümde.
- Mobilde arka plan bağlantısı ve bildirim yok.

Görüşün iddia edip kodda zaten sağlanan noktaları tehdit modeli §5'te doğrulandı. Kısa ürün karşılaştırması: `docs/research/karsilastirma.md` (ölçüm değil).

## H1–H4

| Hipotez | Karar | Gerekçe |
|---|---|---|
| H1 çevrimdışı teslim %100 | desteklenmedi | T17 (Pi, gerçek saat): 8/20 = %40. Payda bilerek dönmeyen ve reddeden alıcıları içeriyor; dönüp kabul edenlerde 8/8 |
| H2 P2P ile edge trafiği ≥ %80 azalma | dar koşulda desteklendi | %99,31–99,91, n = 5; P2P'nin iki ucu aynı Mac'te |
| H3 Pi 5'te 50 kullanıcı, p95 sınırları | yetersiz kanıt | CPU p95 ≤ %12,6, RSS ≤ 64 MiB; ama iki hücrede API p95 > 500 ms (525 ve 627 ms) ve eksik hücreler var |
| H4 güvenlik kontrol matrisi | yetersiz kanıt | Otomatik testler kapsamlı. Bağımsız değerlendirme ve kurumun hukuki kararı yok |

## Kanıtı olmayan ve açıkça ayrılan noktalar

- **Masaüstü arayüzünün uçtan uca akışı koşulmadı.** Kabul testleri `guide-client` kütüphanesini (test anahtar deposuyla) gerçek edge'e karşı sürer; masaüstü penceresi üzerinden kayıt, onay, gönderme, alma ve mesaj akışı otomatik olarak koşulmadı. Kanıt: yalnız ekran görüntüleri ve masaüstü birim testleri. Elle tekrar: `cargo xtask dev:init`, `cargo xtask dev:up`, `cargo xtask dev:desktop --profile alice`, `cargo xtask dev:desktop --profile bob`.
- **Panele gerçek bir tarayıcıdan başarılı girişin kanıtı yok.** İlk tarayıcı denemesi F-29'u ortaya çıkardı; düzeltmeden sonraki giriş sahibin denemesini bekliyor. Panel `curl --cert` ve testlerle sınandı; ekranlar `docs/admin/screens/` altında sunucunun gerçek HTML çıktısıdır. Elle tekrar: `docs/admin/browser-certificate.md`.
- **Üretim kipinde hazır denetimi:** boş alanı olan disk imajında 200 döndü (eşik %10). Bu Mac'in kendi diski %98 dolu olduğu için doğrudan bu diskte 503 döner; bu doğru davranıştır.
- **T13:** Bu Mac'te paket düzeyinde yakalama yapılamadı (yerel KISMİ). Pi'de nft sahip sayaçlarıyla GEÇTİ. Mac tarafında utun arayüzlerinin dışlanması paket düzeyinde gözlenmedi.
- **Saha koşullarının sınırı:** Pi 5 16 GB, Wi-Fi ve SD kartla çalıştı; kılavuzun hedefi 8 GB + NVMe + kablolu LAN'dır. H2 ölçümünde P2P'nin iki ucu aynı Mac'teydi. T05 düzeltmesi tek gözlemle doğrulandı.

## Sahibinin vermesi gereken kararlar

Verilen kararlar: kaynak kod EUPL-1.2 ile açıldı (17.12.2026; `LICENSE` resmî İngilizce metin, Türkçe not `LICENSE.tr.md`, telif "GUIDE proje ekibi", lisans dışı görseller `NOTICE.md`). Site künyesi dolduruldu, alan adı alındı, paketler GitHub sürüm sayfasında barındırılıyor.

Bekleyenler:

1. Midjourney dokularının, Quiver ikonlarının ve mobil uygulama ikonunun (Gemini taslağından) kurumsal dağıtımda kullanım hakkı (abonelik koşulları).
2. Saklama süreleri (`docs/security/retention.md`), `p2p_cidrs` ve `/mnt/guide-audit` bağlama noktası.
3. Mobil paket kimliği: iOS bundle kimliği ve Android `applicationId` (şu an `tr.edu.aybu.guide` yer tutucu).
4. Apple Developer Program ve Google Play Console hesapları (kurum adına), mobil imza anahtarları ve imzalama.

## Açık işler

| İş | Etki | Sorumlu | Bağımlılık | Tekrar komutu |
|---|---|---|---|---|
| Yerel T13 paket yakalama | Yerel prototip katmanı | A8 | root ve pcap olan makine | `cargo xtask acceptance --case T13`, ardından `docs/research/acceptance.md` T13 |
| Mobil gerçek cihaz denemesi | Hedef platform | A6 | Gerçek iPhone ve Android, imza | `docs/mobile/ios.md`, `docs/mobile/android.md` |
| Mobil imza ve mağaza | Dağıtım | Proje sahibi | Apple ve Google hesapları, paket kimliği | `docs/mobile/ios.md`, `docs/mobile/android.md` |
| Mobil eksikler (arka plan, QR kurulum) | Kullanılabilirlik | A6 | Ürün kararı (tehdit modeli §4 g) | `docs/adr/0011-mobil.md` |
| Pi üzerinde geri yükleme denemesi | Hedef platform | A7 | Pi | `docs/ops/install.md` |
| pi-full bench, eksik T16/T18 hücreleri | Araştırma | A7, A8 | Pi 5 8 GB, NVMe, kablolu LAN | `cargo xtask bench --profile pi-full` |
| T14 üç işletim sistemi | Hedef platform | A6 | Windows, Linux makineleri | `docs/ops/desktop-install.md` |
| İki gerçek düğüm geçişi (T12) | Hedef platform | A7 | İki Pi | `docs/ops/two-node.md` |
| Kod imzası, notarize | Dağıtım | A7 | Apple ve Authenticode sertifikası | `crates/guide-desktop/packaging/` |
| Açık bulgular (Orta 2 kısmi: F-06, F-10) | Pilot | A2, A6, A9 | Saklama süreleri kurum kararı (F-06), gerçek Windows/Linux (F-10) | `docs/security/findings.md` |
| Kurum pilotu (T15) | Pilot | Kurum | Veri sorumlusu kararı, bağımsız inceleme | `docs/security/pilot-readiness.md` |

## Kanıt dizinleri

- Depodaki temizlenmiş kopyalar: `evidence/` (kapsam: `evidence/README.md`)
- Kabul ve ölçüm koşuları: `artifacts/runs/`
- Sürüm doğrulama: `artifacts/release/verify-{local,full}.json`
- Pi kanıtı: `artifacts/pi/evidence.json`
- Saha raporu: `docs/research/field-pi5.md`
- Test kayıtları: `artifacts/tests/`
- Paketler: `dist/`
- Mobil ekranlar: `docs/mobile/screens/`
- Gereksinim eşlemesi: `docs/release/traceability.md`
- Durum tablosu: `docs/status.md`

## Yayın (17-18.12.2026 gecesi)

- **Kaynak kod:** https://github.com/tialkan/guide (EUPL-1.2, herkese açık). Yayımdan önce kişisel iz taraması yapıldı; 7 ekran görüntüsündeki makine adı maskelendi, ilk commit'e katıldı.
- **Sürüm:** https://github.com/tialkan/guide/releases/tag/v0.1.0 (ön sürüm, imzasız test paketleri, 9 paket + `SHA256SUMS.txt`, Android debug APK dahil). Commit `8849300`, CI geçti.
- **F-32:** CI'da yakalandı; `DB_CONNECTION` olmayan ortamda SQLite güvenlik ayarları devre dışı kalıyordu. Varsayılan bağlantı koda sabitlendi. Üretim etkilenmedi.
- **Site:** https://kurumici.com, Laravel for Rust 0.3 (önce axum), Coolify `localhost` sunucusu, Cloudflare proxy + Full (strict), GitHub push ile otomatik dağıtım. 19 site testi.
- **Olay:** Laravel for Rust'a geçişin ilk derlemesi (fat LTO) Coolify panelini de barındıran sunucuyu ~40 dk yanıtsız bıraktı (23:10-23:51 TSİ); sahip sunucuyu Hetzner'den yeniden başlattı. Derleme hafifletildi (thin LTO, `CARGO_BUILD_JOBS=2`, testler debug); sonraki derlemede sunucu ve diğer siteler ayakta kaldı. Ardından Docker temizliği, Coolify 4.7.11 → 4.7.12 ve proxy yeniden başlatma yapıldı. Traefik sürüm güncellemesi bekliyor (elle, planlı yapılmalı).
- **Öneri:** Siteyi Coolify panelinin sunucusundan ayırmak ya da imajı GitHub Actions'ta derleyip hazır imaj vermek.

## Soak ve son Pi kurulumu (18.12.2026)

- **T19 GEÇTİ:** 24 saat, 1378/1378 aktarım SHA eşit, 24/24 yeniden başlatmada 160-211 ms'de hazır, RSS sabit (~51 MiB, sızıntı yok), en çok 57,6 °C, kısma yok. Ayrıntı: `docs/research/soak.md` (Koşu 2), kanıt `artifacts/runs/20261217T132053Z-soak2-pi5/`.
- **Son sürüm Pi'de:** Kurulumda F-33 ve F-34 bulundu ve düzeltildi (bkz. `docs/security/findings.md`). Pi düzeltilmiş paketle çalışıyor; okundu bilgisi göçü (000700) uygulandı.
- **Pi temizliği:** soak birimi ve `~/guide-field` (parola dosyaları dahil) silindi; `soaka`/`soakb` GUIDE kullanıcıları DISABLED. `/etc/sudoers.d/90-guide-kurulum` sahibin onayıyla 19.12.2026'da kaldırıldı; Pi'de artık parolasız sudo yok. Kalan: Pi Chromium'undaki yönetici sertifikası (sahibin isteğine bağlı).

## Düzeltme notu (27.12.2026)

- "Paketler" bölümündeki "Her pakette şunlar var" cümlesi eksiktir. v0.1.1'in `.deb`, `.msi` ve `.apk` dosyalarının **içinde** üçüncü taraf lisans metinleri ve SBOM yoktu. 0.1.2'den itibaren bu paketler `LICENSES.txt` taşır, SBOM ayrı dosyadır.
- v0.1.1'in APK'sı hata ayıklamaya açık geliştirme derlemesidir; gerçek veriyle kullanılmaz.
- H2 yalnız doğrudan yol kurulduğunda geçerlidir. Masaüstü alıcısı bugün doğrudan yolu kullanmaz.
