# İzlenebilirlik matrisi (kılavuz bölüm 12)

Sürüm 0.1.1 · 23.12.2026 · kabul koşusu `evidence/runs/20261222T233044Z-local-90717`: **17 GEÇTİ, 4 KISMİ, 0 BAŞARISIZ.** Pi 5 saha kanıtı: `docs/research/field-pi5.md`.
Durum değerleri: `geçti / kısmi / başarısız / çalıştırılamadı`. Yerel kanıt, hedef platform kanıtının yerine geçmez.
**27.12.2026 notu.** Tablo 0.1.1 koşusunu anlatır; 0.1.2 için yeni kabul koşusu bekleniyor. Uzman incelemesinden sonra `findings.md` 57 bulgu listeler: 54'ü düzeltildi, 3'ü kısmi (F-06, F-10, F-22).
H1 ve H2 sonuçları koşulludur: H1 (8/20) kurgulanmış, bir bölümü bilerek dönmeyen alıcılarla tek koşudur. H2 yalnız doğrudan yol **kurulduğunda** geçerlidir
ve masaüstü alıcısı bugün doğrudan yolu kullanmaz.
`artifacts/` yolları ham kayıtlardır; yayımlanabilen bölümün temizlenmiş kopyaları `evidence/` altındadır.

## Gereksinimler

| Kimlik | Gereksinim (özet) | Uygulama yolları | Testler ve kanıt | Durum | Kalan risk |
|---|---|---|---|---|---|
| G01 | Yalnız kurum LAN'ı, dışarı veri çıkışı yok | `src/edge.rs`, `src/services/auth.rs` (CIDR), `crates/guide-client/src/p2p.rs` (`ice_servers: []`, yerel aday süzgeci), ADR 0006, 0007 (gömülü varlıklar) | T01 GEÇTİ, T13 yerel KISMİ (Mac'te pcap yok), T13 Pi'de GEÇTİ (nft sahip sayaçları; dış paket, DNS, STUN 0), `hardening::no_dns_resolution_outside_configured_hosts` | kısmi | Yerel katmanda paket yakalama yok; Mac tarafında utun dışlaması paket düzeyinde gözlenmedi |
| G02 | Pi 5 uç düğümü, SQLite, gerçek zamanlı kanal, küme uyumu | `src/` (Laravel for Rust 0.3, ADR 0001), WebSocket `src/signaling/`, `node_lock.rs` (tek yazıcı) | ARM64 paketi Pi 5 üzerinde `install.sh` ile kuruldu, systemd altında çalıştı ve yükseltildi (`evidence/pi/evidence.json`, GEÇTİ), T19 24 saat GEÇTİ, T12 KISMİ (yerel iki düğüm provası), T16 KISMİ (12 hücre) | kısmi | Pi 16 GB, Wi-Fi, SD kart; hedef 8 GB + NVMe + LAN üzerinde koşulmadı; gerçek iki Pi geçişi yok; Pi'de geri yükleme denenmedi |
| G03 | Yönetim paneli (kullanıcı, log, gösterge, ayar) | `src/http/handlers/panel/`, `resources/views/admin/`, `public/assets/` | `tests/guide/panel.rs` 19/19, T10 GEÇTİ, `docs/admin/screens/`, panel Pi verisiyle doğrulandı | geçti (yerel, Pi) | Panel ekran okuyucuyla denenmedi |
| G04 | Windows, macOS, Linux masaüstü istemcisi (mobil: MB01–MB03) | `crates/guide-desktop`, `crates/guide-client`, `packaging/` | 21 masaüstü testi, D01 GEÇTİ, macOS paketi açıldı (`artifacts/desktop/pkg-smoke-macos-arm64.png`), Linux/Windows derlendi, MSI wixl ile üretildi | kısmi | T14 (üç işletim sisteminde kurulum ve çapraz aktarım) çalıştırılamadı; MSI Windows'ta denenmedi; imza yok |
| G05 | P2P, parça SHA-256, uyarlanabilir iletim, otomatik TCP yedeği | `crates/guide-client/src/p2p.rs`, `client/direct.rs`, `src/transfers/mod.rs` (zamanlayıcılar) | Yerel: T04 KISMİ, T05 GEÇTİ, T05B KISMİ, T08 GEÇTİ. Saha: T04 Mac↔Pi LAN KISMİ (10/100 MB host/host, edge parça 0, SHA eşit), T05 gerçek ağ kolu yeniden koşuda GEÇTİ (F-28 düzeltmesi sonrası, tek gözlem) | kısmi | Mac utun dışlaması paket düzeyinde gözlenmedi; T05 düzeltmesi tek gözlem |
| G06 | Çevrimdışı kalıcı kuyruk, AES-256-GCM, TTL ve imha | `crates/guide-crypto`, `src/transfers/{store,cleanup}.rs` | T06, T07, T09 GEÇTİ, `hardening::disposal_leaves_no_wrapped_key_on_disk` | geçti (yerel) | SSD/WAL fiziksel silme garantisi donanıma bağlı |
| G07 | TLS 1.3, JWT, API anahtarı, kullanıcı/cihaz/IP denetimi | `crates/guide-pki`, `src/edge.rs`, `src/services/{auth,identity,service_keys,pki_issuing}.rs`, ADR 0002, 0005, 0008 | T02, T11 GEÇTİ, E01–E06, L01–L07 | geçti (yerel) | Gerçek kurum LDAP'ında denenmedi |
| G08 | Karma zincirli denetim ve teslim kanıtı | `src/services/audit.rs`, imzalı makbuz (`guide-crypto`) | T10 GEÇTİ (kurcalama tespiti), `audit:verify` | geçti (yerel) | Kontrol noktalarını düğüm dışında bir yere bağlamak operatörün işidir (F-07 düzeltildi) |
| G09 | Tasarımdan mahremiyet, KVKK teknik tedbirleri, OWASP | `docs/security/*` | `docs/security/owasp-matrix.md`, `findings.md` (34 bulgu: 32'si düzeltildi, Orta 2 kısmi: F-06, F-10; açık Yüksek ve Düşük yok), `threat-model.md` §4 (dış ikinci görüşten bilinen kısıtlar) | kısmi | Bağımsız değerlendirme ve kurum hukuki kararı yok; pilot BLOKE |
| G10 | 10 MB / 100 MB / 1 GB, 50 kullanıcı, gecikme, CPU, RAM, ısı, enerji | `xtask/src/bench.rs` | `bench smoke` GEÇTİ (`artifacts/runs/20261216T223736Z-bench-smoke-13881`), Pi bench `artifacts/runs/20261217T025132Z-bench-remote-82670/`, `…/20261217T041634Z-bench-remote-90876/` (12 hücre, 350/350 teslim), T19 GEÇTİ (24 saat, 1378/1378, `docs/research/soak.md`) | kısmi | 1 GB merkezi yol, 50 kullanıcı merkezi yol ve 100 MB çok kullanıcılı hücreler koşulmadı; iki hücrede API p95 > 500 ms; pi-full verify kaydı yok |
| G11 | Gereksinim, mimari, veri şeması, tel kafes, pilot, tekrarlanabilir çıktı | `docs/design/*`, `docs/research/*`, `docs/status.md`, `README.md`, `cargo xtask` | Bu belge, `verify:release` kanıtları `artifacts/release/`, `docs/research/field-pi5.md` | kısmi | Pilot tutanağı yok; araştırma ölçümleri kısmi |

## Proje sahibinin eklediği kapsam

| Kimlik | Kapsam | Uygulama | Kanıt | Durum |
|---|---|---|---|---|
| M01–M06 | Kişisel ve grup mesajlaşması (ADR 0003) | `crates/guide-crypto/src/message.rs`, `src/services/messaging.rs`, istemci ve masaüstü Mesajlar sekmesi | M01–M06 GEÇTİ | geçti (yerel) |
| E01–E06 | Edge'de kısıtlı ara CA ile kayıt, yenileme, iptal, CRL (ADR 0005, 0008) | `crates/guide-pki`, `src/services/pki_issuing.rs` | `tests/guide/issuing_ca.rs`, T02 | geçti (yerel) |
| L01–L07 | LDAP / Active Directory girişi (ADR 0005) | `src/services/ldap.rs` | `tests/guide/ldap.rs` (gömülü LDAPS) | geçti (yerel) |
| MB01 | iOS uygulaması (ADR 0011) | `crates/guide-mobile-core` (UniFFI 0.33), `mobile/ios` (SwiftUI), Anahtar Zinciri | `crates/guide-mobile-core/tests/e2e_edge.rs`; simülatör (iPhone 17 Pro, iOS 26) dev edge'e karşı: kayıt, onay, giriş, iki yönlü dosya (SHA eşit), mesaj ve yanıt, koyu tema, büyük yazı; `docs/mobile/screens/ios-*.png` | kısmi (simülatör; gerçek cihaz yok, imzasız, mağazada yok) |
| MB02 | Android uygulaması (ADR 0011) | `crates/guide-mobile-core`, `mobile/android` (Jetpack Compose), Android Keystore | `SmokeTest` (Compose) geçti; emülatör (API 35) dev edge'e karşı: kayıt, onay, giriş, dosya alma ve gönderme (SHA eşit, DELIVERED), sohbette paylaşım, uzun basma, kaydırarak yanıt, "Bağlanıyor…" şeridi; `docs/mobile/screens/android-*.png` | kısmi (emülatör; gerçek cihaz yok, imzasız, Play'de yok) |
| MB03 | Mobilde P2P ve anlık bildirim yok (G01 ile uyum) | `guide-client` `default-features = false` (webrtc yok); APNs/FCM yok | ADR 0011; tehdit modeli §4 g | geçti (tasarım kararı); arka plan bağlantısı ve QR kurulum yok; okundu bilgisi var (ADR 0003 eki) |
| W01 | Tanıtım ve indirme sitesi https://kurumici.com | `../kvkkuyumlu-site` | 19 site testi | yayında |

## Kabul testleri

| Test | Durum | Not |
|---|---|---|
| T01–T03, T05–T11, M01–M06, D01 | geçti | Gerçek süreçler, TLS, disk ve şifreleme (yerel koşu) |
| T04 | kısmi | Yerel: loopback. Saha (Mac↔Pi LAN): KISMİ, Mac utun dışlaması paket düzeyinde gözlenmedi |
| T05 (gerçek ağ kolu) | geçti (saha, tek gözlem) | İlk koşu BAŞARISIZ (F-28); düzeltme sonrası yeniden koşu GEÇTİ |
| T05B | kısmi | Aynı makinede |
| T12 | kısmi | Yerel iki düğüm provası; gerçek iki Pi değil |
| T13 | kısmi (yerel) / geçti (Pi) | Mac'te pcap yok; Pi'de nft sahip sayaçlarıyla dış paket, DNS, STUN 0 |
| T14 | çalıştırılamadı | Gerçek Windows ve Linux makine, iki Pi düğümü yok |
| T15 | çalıştırılamadı | Kurum yetkisi ve bağımsız inceleme yok |
| T16/T18 | kısmi | Pi 5 16 GB, Wi-Fi, SD kart; 12 hücre; verify kaydı yok |
| T17 | geçti (sistem davranışı) | H1 desteklenmedi (8/20) |
| T19 | geçti (Pi) | İlk koşu kesildi; ikinci koşu 24 saat, 1378/1378 aktarım. Pi 5 16 GB, SD kart, Wi-Fi; verify kaydı yok |

Tekrar komutları: `cargo xtask acceptance --suite local --report`, `cargo xtask verify:release --scope local|full`, Pi için `docs/ops/install.md`, iki düğüm için `docs/ops/two-node.md`.
