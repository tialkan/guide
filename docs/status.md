# GUIDE durum tablosu

## Güncel durum (23.12.2026; bulgular 27.12.2026)

| Konu | Durum |
|---|---|
| Sürüm | v0.1.1 ön sürümü yayımlandı: https://github.com/tialkan/guide/releases/tag/v0.1.1 (EUPL-1.2, imzasız test paketleri) |
| Site | https://kurumici.com yayında |
| Yerel kabul | `evidence/runs/20261222T233044Z-local-90717`: 17 GEÇTİ, 4 KISMİ (T04, T05B, T12, T13), 0 BAŞARISIZ |
| Sürüm doğrulama | `verify:release` yerel ve tam kapsamda sıfır dışı çıkar. Yerelde tek zorunlu eksik T13 paket yakalamasıdır; tam kapsamda imza, T14, hedef donanım ölçümü ve pilot da eksiktir |
| Pi 5 | Tek düğüm, 16 GB, SD kart, Wi-Fi: `install.sh`, systemd ve yükseltme denendi; F-33/F-34 düzeltmeli paket ve 000700 göçü kurulu. 23.12.2026'da yayımlanan 0.1.1 arm64 paketi root'suz ayrı kurulumda denendi: v0.1.0'dan yükseltme (000800 göçü), bekleyen dosyanın teslimi, önceki kodla derlenmiş istemcinin yeni sunucuyla çalışması, mesaj, şifreli yedek ve geri yükleme geçti. Pi'deki kalıcı kurulum v0.1.0'dadır. NVMe ve ikinci düğüm denenmedi |
| Dayanıklılık (T19) | GEÇTİ: 24 saat, 1378/1378 aktarım, 24/24 yeniden başlatma (`docs/research/soak.md`) |
| Güvenlik bulguları | 57 bulgu: 54'ü düzeltildi, 3'ü kısmi (F-06, F-10 Orta; F-22 Düşük); açık Yüksek yok. F-35 ve sonrası v0.1.1'den sonra düzeltildi, yayımlanan pakette yoktur (`docs/security/findings.md`) |
| Mobil | iOS simülatöründe ve Android emülatöründe denendi; gerçek cihaz yok. Okundu bilgisi var; arka plan bağlantısı, QR kurulum, P2P ve anlık bildirim yok |
| Kararlar | ADR 0001–0011 (`docs/adr/`) |
| Yapılmayanlar | Gerçek Windows/Linux kurulumu (T14), iki gerçek düğüm, kod imzası, bağımsız değerlendirme, kurum pilotu (T15) |

Paket özetleri ve açık işler: `docs/release/teslim-raporu.md`. Gereksinim eşlemesi: `docs/release/traceability.md`.

---

**Buradan sonrası tarihseldir.** Aşağıdaki tablolar 16–17.12.2026 koşularının kaydıdır; "bekliyor", "çalışıyor" ve "yayımlanmadı" gibi ifadeler o anı anlatır. Çelişkide yukarıdaki tablo geçerlidir. `artifacts/` yolları ham kayıtlardır; yayımlanabilen bölümün temizlenmiş kopyaları `evidence/` altındadır.

## İlk tablo (17.12.2026, sağlamlık turu)

> Baştan yazıldı: 17.12.2026, A2/A4/A6/A8/A9 sağlamlık turu. A5 (panel), A7 (işletim/xtask) ve masaüstü GUI satırları bu turun yazma alanı dışındadır; o satırlar koddaki testlerden okunmuştur, ilgili ajanın kendi raporu esastır.

| Görev | Yazma alanı | Gereksinim | Durum | Son çalıştırma (17.12.2026) | Kanıt |
|---|---|---|---|---|---|
| A0 İskelet | kök, docs/adr | G11 | geçti | `cargo test --workspace --exclude guide-desktop` | tümü geçti (aşağıda) |
| A1 Sözleşmeler | crates/guide-contracts | G05–G08 | geçti | aynı koşu | 3 test; ADR 0008 tipleri (`CertificateRecoverRequest`, `renewal_recover_bytes`) |
| A3 Kriptografi | crates/guide-crypto | G05, G06, G08 | geçti | aynı koşu | geçti (1 GB testi ignored) |
| A2+A4 Edge | src/ (panel hariç), database/, tests/, crates/guide-pki | G01, G02, G06–G08 | geçti (yerel) | `cargo test -p guide` → 75 geçti, 0 başarısız | Bu tur eklenen: tek yazıcı kilidi (`hardening::second_writer_is_refused_by_the_data_dir_lock`), yedek/geri yükleme (`hardening::backup_excludes_content_and_restore_fails_open_work_explicitly`), kesilmiş yenileme kurtarma (`issuing_ca::e06_lost_renewal_response_is_recovered_idempotently`), eşzamanlı kota (`transfers::concurrent_senders_get_the_last_quota_once`), yarım yazım (`transfers::half_written_chunk_is_discarded_and_requested_again`), DNS kod denetimi (`hardening::no_dns_resolution_outside_configured_hosts`), varlık içerik türü/önbellek (`hardening::assets_are_served_from_the_binary`) |
| A6 İstemci | crates/guide-client | G04, G05 | geçti (yerel) | `cargo test -p guide-client` → 34 geçti | `Guide::reenroll`, `guide enroll --reenroll`, `recover_renewal`; T05B gönderen-düşürme kancası (`sender_drop_hook_is_test_only`); `docs/desktop/client.md` |
| A6 Masaüstü | crates/guide-desktop | G04 | başka ajanda | bu turda koşulmadı (hariç) | — |
| A5 Yönetim paneli | resources/views, src/http/handlers/panel | G03 | başka ajanda; panel testleri `tests/guide/panel.rs` geçti | aynı `cargo test -p guide` | `panel::*` |
| A7 İşletim | ops/, docs/ops, xtask | G01, G02 | başka ajanda | — | — |
| A8 Sistem testi | tests/system, docs/research | G10 | kısmi: son koşu yarıda durduruldu (disk 5 GB altına indi) | `cargo run -p guide-system --bin acceptance -- --suite local --report` | `artifacts/runs/20261216T221525Z-local-75370/`: T01 T02 T03 T05 T06 T07 T08 T09 GEÇTİ, T04 T05B KISMİ (loopback); T10–T13, M01–M06 bu koşuda ÇALIŞTIRILMADI (önceki tam koşu: `artifacts/runs/20261216T213438Z-local-57181/results.json`, 15 GEÇTİ 5 KISMİ). Yeni kollar (T12 tek yazıcı + yedek/geri yükleme, T13 kurulum öncesi örnekleme + P2P/TCP, M05 TTL) derleniyor ama süreç içinde koşmadı. |
| A9 İnceleme | docs/security, tests/controls | G09 | güncellendi | koda göre yeniden değerlendirme | `docs/security/findings.md`: açık Yüksek 0, Orta 3 (F-06, F-07, F-10), Düşük 8; pilot BLOKE (kurum onayı/bağımsız değerlendirme yok) |

ADR: 0001–0008 (`docs/adr/0008-sertifika-yenileme-kurtarma-ve-tek-yazici.md` yeni).
Clippy: `cargo clippy --workspace --all-targets --exclude guide-desktop --exclude xtask` → yalnız `src/http/handlers/panel/mod.rs:85` (`is_multiple_of`, panel ajanının alanı) kaldı.

## Platform kanıtları

| Kanıt | Komut | Sonuç | Tarih |
|---|---|---|---|
| ARM64 çapraz derleme (Pi 5, Raspberry Pi OS bookworm glibc 2.36) | `CARGO_TARGET_DIR=<ayrı> cargo zigbuild --release -p guide --bin guide-edge --target aarch64-unknown-linux-gnu.2.36` | geçti: ELF 64-bit aarch64, 27,5 MB, sha256 `9ca2e1cef855de695386896de1bf7e67d3f83411d44fc56a3067420e687e2bd4` (zig 0.x + cargo-zigbuild 0.25) | 16.12.2026 |
| ARM64 ikilinin Pi üzerinde çalıştırılması | `./guide-edge migrate --force && ./guide-edge serve` (Pi 5 üzerinde) | ÇALIŞTIRILAMADI: Pi donanımı/Linux ortamı yok | — |

## Tarihsel: 17.12.2026 sabahı (A0)

| Kanıt | Komut | Sonuç |
|---|---|---|
| Çalışma alanı testleri | `cargo test --workspace` | 162 geçti, 0 başarısız, 2 bilerek atlandı |
| Yerel kabul | `cargo xtask acceptance --suite local --report` | `artifacts/runs/20261216T235618Z-local-46267`: 16 GEÇTİ, 4 KISMİ (T04, T05B, T12, T13), 0 BAŞARISIZ |
| Üretim kipinde hazır | install.md §3–§8, veri dizini boş alanı olan disk imajında | 200 `ready`, beş denetim true (eşik %10) |
| Paketler | `cargo xtask package:edge`, `package:desktop` | 7 paket, `dist/SHA256SUMS` `shasum -c` geçti, içerik denetimi geçti |
| Sürüm doğrulama | `cargo xtask verify:release --scope local` / `--scope full` | ikisi de sıfır dışı: yerel katmanda zorunlu eksik T13 (paket yakalama); hedef platform, araştırma ve pilot kanıtı yok |
| Site | `kvkkuyumlu-site`: `cargo test` | 17 geçti; yayımlanmadı |
| Güvenlik bulguları | `docs/security/findings.md` | açık Yüksek 0, Orta 4 (F-06, F-07, F-10, F-27), Düşük 8 |

Teslim raporu: `docs/release/teslim-raporu.md`. Gereksinim eşlemesi: `docs/release/traceability.md`.

## Tarihsel: 17.12.2026, saha sonrası

Bu bölüm yukarıdaki "sabahı" tablosunun yerine geçer.

| Kanıt | Komut | Sonuç |
|---|---|---|
| Çalışma alanı testleri | `cargo test --workspace` | o an 175 geçti, 0 başarısız, 2 yok sayıldı; güncel sayı aşağıda "17.12 akşam" bölümünde (179) |
| xtask test katmanları | `cargo xtask test:unit`, `test:contracts`, `test:integration`, `test:controls` | güncel kaynakta geçti |
| Yerel kabul | `cargo xtask acceptance --suite local --report` | `artifacts/runs/20261217T170541Z-local-20282`: 17 GEÇTİ, 4 KISMİ (T04 loopback, T05B, T12, T13 yerel), 0 BAŞARISIZ. D01 GEÇTİ (önceki başarısızlık sürücü hatasıydı: `/var` ↔ `/private/var`; `tests/system/src/desktop_cases.rs` canonicalize) |
| Sürüm doğrulama, yerel | `cargo xtask verify:release --scope local` | exit 1; tek zorunlu eksik yerel T13 KISMİ (`artifacts/release/verify-local.json`) |
| Sürüm doğrulama, tam | `cargo xtask verify:release --scope full` | exit 1; Yerel prototip BAŞARISIZ (T13), Hedef platformlar BAŞARISIZ (imzasız paketler, T12 KISMİ, T14 çalıştırılmadı, üç platform kur/kaldır kanıtı yok), Araştırma ÇALIŞTIRILAMADI (pi-full 8 GB + NVMe + LAN ister; T16–T19 verify kaydı yok), Kurum pilotu ÇALIŞTIRILAMADI (T15) (`artifacts/release/verify-full.json`) |
| Pi kanıtı | `artifacts/pi/evidence.json` | GEÇTİ; kapsam: kurulum ve çalıştırma, Pi 5 16 GB, Wi-Fi, SD kart |
| Paketler | `cargo xtask package:edge`, `package:desktop` | 8 paket (MSI dahil, wixl ile; Windows'ta denenmedi), hepsi imzasız; `shasum -c` ve içerik denetimi geçti. Pi'deki edge (`e3779e91…`) bir önceki arm64 paketi; edge kaynağı sonra değişmedi |
| Pi 5 saha | `docs/research/field-pi5.md` | Uzak kayıt GEÇTİ; T04 LAN KISMİ; T05 gerçek ağ kolu ilk koşu BAŞARISIZ, düzeltme sonrası GEÇTİ (tek gözlem); T13 GEÇTİ; T16/T18 KISMİ (12 hücre, 350/350); T17 GEÇTİ; panel doğrulandı |
| T19 soak | `docs/research/soak.md` | ÇALIŞIYOR, bitiş 2026-12-18T04:24:33Z |
| Hipotezler | `docs/research/field-pi5.md` | H1 desteklenmedi (8/20); H2 dar koşulda desteklendi (%99,31–99,91, n = 5, P2P iki ucu aynı Mac'te); H3 yetersiz kanıt; H4 yetersiz kanıt |
| Site | `kvkkuyumlu-site`: `cargo test` | 17 geçti; yayımlanmadı |
| Güvenlik bulguları | `docs/security/findings.md` | açık Yüksek 0, Orta 2 kısmi (F-06, F-10), Düşük 0; F-27 proton0 kapsamı ve F-28 (T05 asılı gönderen) düzeltildi, sahada doğrulandı |

Bu makinede yapılamayanlar ya da sahibinin işi olanlar: T14 (gerçek Windows/Linux, iki Pi düğümü), kod imzalama ve notarize, T15 kurum pilotu ve bağımsız değerlendirme, alan adı ve site yayını, soak sonucunun alınması ve ardından Pi'de `soaka`/`soakb` kullanıcıları ile `~/guide-field` temizliği, Pi üzerinde geri yükleme denemesi, sahip kararları (künye, Midjourney/Quiver hakları, saklama süreleri, `p2p_cidrs`, `/mnt/guide-audit` bağlama noktası). Kurulum bittiğinde `/etc/sudoers.d/90-guide-kurulum` dosyasının Pi'den kaldırılması önerilir.

Ek (17.12.2026 öğlen): F-29 panel girişi gerçek tarayıcıda reddediliyordu (`Referrer-Policy: no-referrer` → `Origin: null`). `same-origin` yapıldı, Pi'ye kuruldu (o an `278783db…`; Pi'de şimdi `47258d6b…` çalışıyor), tarayıcı deneyi `artifacts/runs/20261217T0800Z-F29-browser-origin/`. Son kabul koşusu `artifacts/runs/20261217T170541Z-local-20282` (17 GEÇTİ, 4 KISMİ, 0 BAŞARISIZ); clippy uyarısı 0; `verify:release --scope local` tek eksik yerel T13.

## Tarihsel: 17.12.2026 akşamı

Bu bölüm yukarıdaki "saha sonrası" tablosunu günceller; çelişkide bu bölüm geçerlidir.

| Kanıt | Komut | Sonuç |
|---|---|---|
| Çalışma alanı testleri | `cargo test --workspace` | 179 geçti, 0 başarısız, 2 yok sayıldı |
| Clippy ve xtask | `cargo clippy`, `cargo xtask test:unit`, `test:contracts`, `test:integration`, `test:controls` | clippy 0; dört katman geçti |
| Yerel kabul | `cargo xtask acceptance --suite local --report` | `artifacts/runs/20261217T170541Z-local-20282`: 17 GEÇTİ, 4 KISMİ, 0 BAŞARISIZ |
| Sürüm doğrulama | `cargo xtask verify:release --scope local` / `--scope full` | local exit 1 (tek eksik yerel T13); full exit 1 (önceki gibi) |
| Paketler | `cargo xtask package:edge`, `package:desktop` | 8 paket yeniden üretildi, `shasum -c` geçti; özetler `docs/release/teslim-raporu.md` içinde |
| Pi | `artifacts/pi/evidence.json` | `47258d6b…` paketi çalışıyor; F-31 ve sinyal değişikliği soak bitince kurulacak |
| T19 soak | `docs/research/soak.md` | Koşu 1 KESİLDİ; koşu 2 ÇALIŞIYOR, bitiş 2026-12-18T13:21:28Z |
| Mobil çekirdek | `crates/guide-mobile-core` (UniFFI 0.33), ADR 0011 | `tests/e2e_edge.rs` gerçek edge'e karşı geçti (çalışma alanı sayısına dahil) |
| iOS | `cargo xtask mobile:ios`, `xcodebuild` (`docs/mobile/ios.md`) | Simülatörde (iPhone 17 Pro, iOS 26) dev edge'e karşı kayıt, onay, giriş, iki yönlü dosya (SHA eşit), mesaj ve yanıt, koyu tema, büyük yazı denendi. Gerçek cihaz yok, imzasız |
| Android | `cargo xtask mobile:android`, `./gradlew assembleDebug` (`docs/mobile/android.md`) | Emülatörde (API 35) kayıt, onay, giriş, dosya alma ve gönderme (SHA eşit, DELIVERED), sohbette paylaşım, uzun basma, kaydırarak yanıt, "Bağlanıyor…" şeridi denendi. Gerçek cihaz yok, imzasız |
| Güvenlik bulguları | `docs/security/findings.md` | 31 bulgu; açık Yüksek 0, Orta 2 kısmi (F-06, F-10), Düşük 0. F-29 (panel Referrer-Policy), F-30 (Pi açılışında bind beklemesi, StartLimit), F-31 (tire ile başlayan parmak izi) düzeltildi. Sinyal: her `rtc.*` mesajında oturum denetimi, iptal penceresi 5 sn'den 0'a |
| Tehdit modeli | `docs/security/threat-model.md` | Yeniden yazıldı; §4 dış ikinci görüşten (Gemini) bilinen kısıtlar: ileri gizlilik yok, ara CA edge'de, yönetici güveni, denetim aynı düğümde, mobil bildirim |
| Site | `kvkkuyumlu-site`: `cargo test` | 17 geçti; mobil uygulama "test" durumuyla eklendi; yayımlanmadı |

Mobil sırasında bulunup düzeltilen çekirdek hataları: Android SELinux hard link engeli (renameat2 NOREPLACE yedek yolu, journal kimliğiyle kurtarma); kurtarma taramasının arada silinmiş adda durması (dizin bir kez okunuyor, boyut denetleniyor; ikinci görüşle yakalandı); iOS'ta yeniden kurulumda Anahtar Zinciri temizliği; alınan dosyaların iCloud yedeğinden hariç tutulması; iOS 17 dağıtım hedefi.

Mobil eksikler: okundu bilgisi yok, arka planda bağlantı kopar, QR ile kurulum yok, P2P ve anlık bildirim yok (ADR 0011).
