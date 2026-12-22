# Gereksinim matrisi

> **Tarihsel belge.** Bu matris 16.12.2026'daki ilk durumu gösterir ve güncellenmez; "eksik", "kısmi" ve "çalıştırılmadı" ifadeleri o güne aittir. Güncel durum: `docs/release/traceability.md`.

> **Kaynak:** kılavuz §1 (G01–G11) ve ADR 0003 (M01–M06). Tarih 16.12.2026.
>
> **Durum değerleri:**
> - **uygulandı (yerel):** kod var ve test kaynakta mevcut. Test A0 koşusunda geçti, A9 yeniden çalıştırmadı.
> - **kısmi:** gereksinimin bir bölümü var.
> - **eksik:** kod yok.
> - **çalıştırılamadı:** donanım veya platform gerektiriyor.
>
> **ADR 0001 ile değişen teknoloji adları:** Node.js → Rust/Laravel for Rust, Socket.IO → WebSocket, React → MiniJinja, Electron → Rust masaüstü. İşlevsel şartlar aynı kalır.
>
> Kabul testleri (T01–T19) sürücüsü A8'in işidir ve yazılmadı. Aşağıdaki "Test" sütunu yalnız mevcut birim ve entegrasyon testlerini gösterir.

## G satırları

| No | Gereksinim | Uygulama yolu | Test (mevcut) | Kabul testi | Durum | Sorumlu |
|---|---|---|---|---|---|---|
| G01 | Kurum LAN'ında yerel çalışma, dış servise veri çıkışı yok | Tek ikili, yerel SQLite, yerel yazı tipleri (`public/assets/fonts`). Kod taramasında dış servise çağrı görülmedi (proje dışı çalışma notları). Not: `api/*` için CORS tüm kökenlere açık (F-19); bu dış çıkış değil, tarayıcı erişim politikasıdır. | Doğrudan test yok | T01, T13: çalıştırılmadı | kısmi (ağ gözlemi yok, `.env` kalıntısı F-21) | A7, A0 |
| G02 | Pi 5 8 GB, 7/24 uç düğüm, SQLite, gerçek zamanlı kanal, küme uyumu | `src/`, SQLite WAL, `/api/v1/ws`, `GUIDE_NODE_ID` | `tests/guide/identity.rs::migrations_run_twice_without_loss`, `tests/guide/transfers.rs::startup_reconciliation_health_and_dashboard` | T01, T12, T16: çalıştırılmadı | kısmi (ARM64 derlemesi, Pi ve iki düğüm yok; SIGTERM yok, F-03) | A2, A7 |
| G03 | Web panelinde kullanıcı, log, gösterge ve ayar yönetimi | API uçları var (`/admin/*`, `src/services/*`). Panel sayfaları yok (`src/routes/web.rs` boş). | API düzeyinde: `tests/guide/identity.rs::authorization_matrix_rejections` | T02, T10: çalıştırılmadı | eksik (arayüz) | A5 |
| G04 | Windows, macOS ve Linux için kurulabilir masaüstü istemci | `crates/guide-client` ve `guide` CLI. Grafik arayüz yok. Anahtar deposu yalnız macOS'ta. | `crates/guide-client/src/tests.rs::roundtrip_boundary_sizes`, `::journal_resume_is_idempotent`, `::tofu_trust_store` | T03, T14: çalıştırılmadı | eksik (GUI, paket, Win/Linux) | A6, A7 |
| G05 | WebRTC P2P, parça bazında SHA-256, uyarlanabilir iletim, otomatik TCP yedeği | Parça SHA-256 ve TCP yedek durum geçişi edge'de var. WebRTC motoru yok (`transport.rs`). | `tests/guide/transfers.rs::online_route_signaling_and_fallback`, `::direct_route_delivery_without_edge_chunks` (yalnız durum ve kira), `::corrupt_or_misframed_chunks_are_rejected` | T04, T05, T08 | kısmi (P2P eksik) | A4, A6 |
| G06 | Çevrimdışı alıcı için kalıcı kuyruk, alıcıya özel AES-256-GCM, ayarlanabilir TTL ve imha | `src/transfers/*`, `crates/guide-crypto` | `tests/guide/transfers.rs::offline_store_delivery_survives_restart_and_is_cleaned`, `::ttl_boundary_with_injected_clock`, `::queue_quota_exhaustion_is_507_without_false_acceptance`, `crates/guide-crypto/tests/protocol.rs::positive_vectors` | T06–T09, T12 | uygulandı (yerel, edge düzeyi). İstemciyle uçtan uca yok. Fiziksel imha kanıtı F-02. | A3, A4 |
| G07 | TLS 1.3, JWT, API anahtarı, her erişimde kullanıcı, cihaz ve IP denetimi | `src/edge.rs`, `src/services/auth.rs`, `src/services/service_keys.rs` | `tests/guide/identity.rs::tls_12_clients_are_refused`, `::authorization_matrix_rejections`, `::enrollment_approval_login_refresh_rotation` | T02, T11 | uygulandı (yerel). Açık bulgular F-01, F-04, F-05. | A2 |
| G08 | Dosya hareketlerinin karma zincirli denetimi ve teslim kanıtı | `src/services/audit.rs`, `receipts`, `guide_crypto::verify_receipt` | `tests/guide/identity.rs::audit_verify_detects_tampering`, `::audit_verify_detects_truncation`, `crates/guide-crypto/tests/protocol.rs::receipts` | T06, T10 | uygulandı (yerel). F-07, F-08 açık. | A2, A3 |
| G09 | Tasarımdan itibaren mahremiyet, KVKK teknik tedbirleri, OWASP incelemesi | `docs/security/*` (bu teslim) | `tests/controls/README.md` eşlemesi | T10, T11, T15 | kısmi (iç inceleme var; bağımsız değerlendirme ve kurum kararı yok) | A9 |
| G10 | 10 MB, 100 MB, 1 GB, 50 kullanıcı; gecikme, CPU, RAM, ısı ve enerji analizi | `bench/` yok. Panelde sensör okuma var (`health::dashboard`). | `crates/guide-crypto/tests/protocol.rs::envelope_limit_at_1gb` (yalnız zarf boyutu). `stream_1gb` `#[ignore]`. | T16–T19 | eksik | A8 |
| G11 | Gereksinimler, mimari, veri şeması, tel kafesler, pilot, tekrarlanabilir araştırma çıktısı | `docs/design/*` (bu teslim), `docs/crypto`, `docs/adr` | — | Teslim dizini | kısmi (OpenAPI/olay şeması, `docs/research`, `docs/release/traceability.md` yok) | A0, A1, A8 |

## Mesajlaşma (ADR 0003)

Sunucuda mesaj tablosu, rotası ve WebSocket olayı **yoktur**. Mevcut olan yalnız kripto katmanıdır: `crates/guide-crypto/src/message.rs` (`seal_message`, `verify_message`, `open_message`).

| No | Gereksinim | Uygulama yolu | Test (mevcut) | Durum | Sorumlu |
|---|---|---|---|---|---|
| M01 | Kişisel mesajın çevrimiçi ve çevrimdışı teslimi | — | — | eksik | A2, A6 |
| M02 | Grup mesajı (3 üye, 4 cihaz) | Kripto: cihaz başına sarma | `crates/guide-crypto/src/message.rs::group_roundtrip_and_tamper` (yalnız kripto) | kısmi (kripto) | A2, A6 |
| M03 | Üye çıkarıldıktan sonra yeni mesaj ona sarılmaz | Edge'in alıcı kümesi denetimi planlı | — | eksik | A2 |
| M04 | Bozuk imza, özet veya alıcı kümesi reddedilir | Kripto: imza ve özet doğrulaması. Alıcı kümesi denetimi edge'de planlı. | `::group_roundtrip_and_tamper`, `::rejects_empty_and_oversize` | kısmi (kripto) | A2, A3 |
| M05 | TTL ve tüm onaylar sonrası temizlik ve imha kaydı | — | — | eksik | A2 |
| M06 | Yönetici mesaj içeriğine erişemez | Tasarım gereği E2E | — | eksik (sunucu yok) | A2, A5 |
