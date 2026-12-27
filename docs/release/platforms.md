# Paketler: hedef mimari ve en düşük işletim sistemi (kılavuz 9)

Bu tablodaki "en düşük OS" değerleri ikililerden **ölçüldü**:
- Linux: ELF dosyasındaki en yüksek `GLIBC_` sembol sürümü (`objdump -T`; aynı değer `xtask` içinde baytlardan da okunur).
- macOS: `LC_BUILD_VERSION minos` (`otool -l`).
- Windows: PE başlığındaki sürüm alanları. Windows satırındaki "Windows 10+" değeri ölçüm değildir;
  Rust `x86_64-pc-windows-gnu` hedefinin destek koşuludur.

Her `cargo xtask package:*` çalıştırması değerleri `dist/MANIFEST.json` dosyasına yazar. Tablonun
kaynağı orasıdır.

| Paket | Platform | Mimari | Derleme hedefi | En düşük OS (ölçülen) | Bağlantılı kitaplıklar | İmza |
|---|---|---|---|---|---|---|
| `guide-edge_<v>_arm64.tar.gz` | Raspberry Pi OS 64 bit (bookworm) / Debian 12 arm64 | aarch64 | `aarch64-unknown-linux-gnu.2.36` (cargo zigbuild) | glibc ≥ 2.34 | libc.so.6, libm.so.6 | imzasız; SHA256SUMS |
| `guide-edge_<v>_amd64.tar.gz` | Debian 12 / Ubuntu 22.04+ (laboratuvar sunucusu) | x86_64 | `x86_64-unknown-linux-gnu.2.36` | glibc ≥ 2.34 | libc, libm, ld-linux-x86-64 | imzasız; SHA256SUMS |
| `GUIDE_<v>_macos_arm64.zip` / `.dmg` | macOS | arm64 (Apple silicon) | `aarch64-apple-darwin` | macOS 11.0 (minos) | sistem çerçeveleri | ad-hoc (`codesign -s -`), notarize edilmemiş — TEST PAKETİ |
| `GUIDE_<v>_linux_x86_64.tar.gz` | Debian 12 / Ubuntu 22.04+ | x86_64 | `x86_64-unknown-linux-gnu.2.35` | glibc ≥ 2.35 | libc, libm, ld-linux; GL/EGL, X11/Wayland, xkbcommon çalışma anında dlopen | imzasız — TEST PAKETİ |
| `guide-desktop_<v>_amd64.deb` | Debian 12 / Ubuntu 22.04+ | amd64 | aynı | `Depends: libc6 (>= 2.35)` | Recommends: libegl1 \| libgl1, libxkbcommon0, libx11-6, libwayland-client0, xdg-desktop-portal, gnome-keyring \| kwalletmanager | imzasız (dpkg-sig yok) — TEST PAKETİ |
| `GUIDE_<v>_windows_x86_64.zip` | Windows | x86_64 | `x86_64-pc-windows-gnu` (mingw-w64 14) | Windows 10+ (Rust hedefi); PE başlığı: OS 4.0 / alt sistem 5.2 (mingw varsayılanı) | Win32 sistem DLL'leri | Authenticode yok — TEST PAKETİ; SmartScreen uyarısı |
| `GUIDE_<v>_windows_x86_64.msi` (`crates/guide-desktop/packaging/windows/guide-desktop.wixl.wxs`) | Windows | x86_64 | aynı ikili; MSI `wixl` (msitools) ile üretilir | zip ile aynı | zip ile aynı | Authenticode yok, TEST PAKETİ; Windows'ta kurulumu denenmedi |
| Android sürüm APK'sı (0.1.2 ve sonrası, `cargo xtask package:android <apk>`) | Android 8.0+ | arm64 ve x86_64 | `cargo xtask mobile:android`, `./gradlew assembleRelease` | `docs/mobile/android.md` | sistem kitaplıkları | kurumun kendi anahtarı; anahtar yoksa imzasız ve kurulmaz |
| Android debug APK (yalnız v0.1.0 ve v0.1.1 GitHub sürümlerinde) | Android | arm64 ve x86_64 çekirdek | `cargo xtask mobile:android`, `./gradlew assembleDebug` | `docs/mobile/android.md` | sistem kitaplıkları | debug anahtarı; mağazada yok, `dist/MANIFEST.json` dışında |

## Ortak kurallar

- Paketlere şunlar **girmez**: CA özel anahtarı, test anahtarları, `.env`, profiller,
  veritabanları, loglar, PDF'ler, kanıt dizinleri.
  - `cargo xtask audit:package <arşiv>` her arşivi açar. Yasak dosya türlerini ve dizinleri, ayrıca
    içerikteki gerçek PEM özel anahtar bloklarını arar.
  - Ekilmiş `ca.key`, `.sqlite`, `.env` ve profil dizininin yakalandığı birim testi:
    `cargo test -p xtask` (`audit_rejects_planted_ca_key_db_env_and_profile`).
  - Gerçek bir arşivle sınandı: anahtar içeren `bad.tar.gz` dosyası çıkış kodu 1 ile reddedildi.
- Edge ikilisi panel varlıklarını gömülü taşır (ADR 0007). `package:edge`, `public/` altındaki her
  dosyanın baş ve son 256 baytının ikilide bulunduğunu doğrular (v0.1.0'da 96 varlık, `MANIFEST.json → embeddedPanelAssets`). Göçler de ikilinin içindedir.
- Lisanslar `dist/LICENSES/<paket>/THIRD-PARTY.md` altındadır; lisans metinleri crate kaynaklarından kopyalanır.
  `.deb`, `.msi` ve `.apk` bu metinleri tek dosyada taşır: `LICENSES.txt` (v0.1.0 ve v0.1.1'de yoktu).
  SBOM'lar `dist/SBOM/<paket>.cdx.json` altındadır (CycloneDX 1.5). İkisi de
  `cargo metadata --filter-platform <hedef>` çıktısından, yalnız normal bağımlılıklarla üretilir.
  Geliştirme bağımlılıkları (`ldap3_proto` gibi) ve başka platforma ait crate'ler (`windows-sys` gibi)
  ilgili pakete girmez.
- Yayımlanan dosyaların özetleri `dist/SHA256SUMS.txt` dosyasındadır.
- `cargo xtask audit:desktop-features` sistem panosu ve ekran okuyucu desteğinin üç masaüstü hedefinde derlemeye girdiğini denetler.
- `audit:package` lisansı olmayan paketi, konsol programı olarak derlenmiş Windows ikilisini ve hata ayıklamaya açık APK'yı reddeder.
- Kaynak ağaç özeti: `MANIFEST.json → sourceTree.valueNow` ve her paketin `treeDigestAtBuild` alanı
  (`tests/system` ile aynı yöntem). İki değer farklıysa paket eski kaynaktan derlenmiştir.

## Platform doğrulaması (22.12.2026)

| Hedef | Derleme | Çalıştırma |
|---|---|---|
| Pi 5 arm64 edge | geçti (çapraz derleme) | geçti: tek düğüm, Pi 5 16 GB, SD kart, Wi-Fi. `install.sh` ile kurulum, systemd, yükseltme ve 24 saatlik dayanıklılık (`evidence/pi/evidence.json`, `docs/research/soak.md`). Denenmedi: NVMe, kablolu ağ, ikinci düğüm, Pi'de geri yükleme |
| x86_64 edge | geçti | ÇALIŞTIRILAMADI: Linux yok |
| macOS arm64 masaüstü | geçti | Paketlenmiş `GUIDE.app` geçici bir profille (`--profile pkg-smoke`) açıldı. İlk kullanım penceresi yalnız pencere görüntüsüyle doğrulandı: `artifacts/desktop/pkg-smoke-macos-arm64.png`. Uygulama kapatıldı; geçici profil ve Anahtar Zinciri öğeleri temizlendi (öğe oluşmamıştı) |
| Linux x86_64 masaüstü | geçti | ÇALIŞTIRILAMADI |
| Windows x86_64 masaüstü (zip, MSI) | geçti | ÇALIŞTIRILAMADI: Windows makinesi yok |
| iOS uygulaması | geçti | simülatörde denendi (`docs/mobile/ios.md`); gerçek cihaz yok, paket dağıtılmıyor |
| Android uygulaması | geçti | emülatörde denendi (`docs/mobile/android.md`); gerçek cihaz yok |
