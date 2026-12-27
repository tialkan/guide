# Kontrol matrisi ve otomatik test eşlemesi (A9)

> **Ne var:** Bu dizinde henüz ayrı bir kontrol testi yok. Aşağıdaki tablo, kontrollerin **mevcut** testlerle nasıl doğrulandığını gösterir.
>
> **Test sonucu:** Bu tablo yalnız eşlemeyi gösterir, koşu sonucu tutmaz. Güncel sonuç için aşağıdaki komutlar çalıştırılır; kayıtlı koşular `evidence/` altındadır.
>
> **Kılavuz komutu:** `cargo xtask test:controls` (kılavuzdaki `pnpm test:controls` karşılığı; bkz. README).
>
> **İlgili belgeler:** bulgular `docs/security/findings.md`, OWASP eşlemesi `docs/security/owasp-matrix.md`.

## Çalıştırma

```bash
cargo test -p guide --test guide        # tests/guide/*.rs (kimlik, aktarım)
cargo test -p guide-crypto              # protokol, vektörler, mesaj
cargo test -p guide-pki
cargo test -p guide-client
cargo test -p guide-contracts
python3 docs/crypto/verify_vectors.py crates/guide-crypto/tests/vectors
```

## Eşleme

**Durum değerleri:**
- **otomatik:** kontrol mevcut bir testle doğrudan sınanıyor.
- **kısmi:** testin bir bölümü sınanıyor.
- **yok:** test yok.

| Kontrol | Gereksinim | Test (dosya::test) | Durum | İlgili bulgu |
|---|---|---|---|---|
| Göç iki kez kayıpsız | G02, T01 | `tests/guide/identity.rs::migrations_run_twice_without_loss` | otomatik | — |
| İlk yönetici yalnız bir kez | §4.1.2 | `tests/guide/identity.rs::first_admin_only_once` | otomatik | — |
| Kayıt, onay, giriş, yenileme rotasyonu, yeniden kullanım | G07, T02 | `tests/guide/identity.rs::enrollment_approval_login_refresh_rotation` | otomatik | F-01 |
| Parmak izi olmadan veya yanlış izle cihaz onayı reddedilir | §4.1.3 | `tests/guide/panel.rs::device_approval_requires_the_key_fingerprint` | otomatik | F-01 |
| Kayıt kodu tek kullanımlık, sınama sertifikaya bağlı | §4.1.3 | `tests/guide/identity.rs::enrollment_code_is_single_use_and_proof_is_bound_to_certificate` | otomatik | — |
| Yetki matrisi: sertifikasız erişim, çalınmış belirteç, rol, servis anahtarı, son yönetici, kilitleme, cihaz iptali, CIDR, hata gövdesi | G07, T02, T11 | `tests/guide/identity.rs::authorization_matrix_rejections` | otomatik | F-05 (boş liste), F-14 |
| Yalnız TLS 1.3, yabancı CA reddi | G07, T11 | `tests/guide/identity.rs::tls_12_clients_are_refused` | otomatik | — |
| Denetim değişikliğinin tespiti | G08, T10 | `tests/guide/identity.rs::audit_verify_detects_tampering` | otomatik | F-07 |
| Denetim kesilmesinin tespiti | G08, T10 | `tests/guide/identity.rs::audit_verify_detects_truncation` | otomatik | F-07 (yalnız son kontrol noktası) |
| Hatalı parola kilidi | §4.1.4 | `tests/guide/identity.rs::repeated_bad_passwords_lock_the_account` | otomatik | F-04 |
| Oluşturma sözleşmesi ve idempotency (aynı anahtar ve gövde; farklı gövdede 409) | §7 | `tests/guide/transfers.rs::create_transfer_contract_example` | otomatik | — |
| Çevrimdışı teslim, edge yeniden başlatma, makbuz, temizlik, imha kaydı | G06, G08, T06 | `tests/guide/transfers.rs::offline_store_delivery_survives_restart_and_is_cleaned` | otomatik (edge düzeyi, 3 parça) | F-02 |
| Bozuk veya yanlış çerçeveli parça reddi | G05, T08 | `tests/guide/transfers.rs::corrupt_or_misframed_chunks_are_rejected` | otomatik | — |
| TTL sınırı (öncesi, eşitlik, sonrası) | G06, T07 | `tests/guide/transfers.rs::ttl_boundary_with_injected_clock` | otomatik | — |
| Eşzamanlı kira, iptal ve makbuz yarışı | T09 | `tests/guide/transfers.rs::concurrent_leases_and_cancel_receipt_race` | otomatik | F-11, F-12 |
| Çevrimiçi rota, sinyal aktarımı, TCP yedeği, oturum iptalinde soket kapanması | G05, T05, §4.1.5 | `tests/guide/transfers.rs::online_route_signaling_and_fallback` | kısmi (WebRTC yok) | F-13 |
| Kota aşımında 507, sahte kuyruk onayı yok | G06, T12 | `tests/guide/transfers.rs::queue_quota_exhaustion_is_507_without_false_acceptance` | otomatik | — |
| Açılış uzlaştırması, hazır olma, gösterge, denetim maskesi | T01, T12 | `tests/guide/transfers.rs::startup_reconciliation_health_and_dashboard` | otomatik | F-16, F-25 |
| P2P durum yolu, edge'e parça uğramaması | G05, T04 | `tests/guide/transfers.rs::direct_route_delivery_without_edge_chunks` | kısmi (gerçek veri kanalı yok) | — |
| Kira düştükten sonra makbuzun kabulü | §6.1 Yarışlar | `tests/guide/transfers.rs::receipt_after_lapsed_lease_is_accepted` | otomatik | F-11 |
| Soket, erişim belirteci süresinden uzun yaşar; HTTP yaşamaz | §4.1.5 | `tests/guide/transfers.rs::websocket_survives_token_expiry_but_http_does_not` | otomatik | — |
| Çatı hataları sözleşme gövdesiyle döner, yol ve yığın sızmaz | §7, A10 | `tests/guide/transfers.rs::framework_errors_use_the_contract_body` | otomatik | — |
| Kripto pozitif ve negatif vektörler | G05, G06, T08 | `crates/guide-crypto/tests/protocol.rs::positive_vectors`, `::negative_vectors` + `docs/crypto/verify_vectors.py` | otomatik (iki profil) | — |
| Mühürleme kuralları, rastgele gidiş-dönüş, makbuz | G06, G08 | `crates/guide-crypto/tests/protocol.rs::sealer_rules`, `::random_roundtrip_and_keys`, `::receipts` | otomatik | — |
| 1 GB'ta zarf boyutu | §5.5 | `crates/guide-crypto/tests/protocol.rs::envelope_limit_at_1gb` | otomatik | — |
| 1 GB akış | G10 | `crates/guide-crypto/tests/protocol.rs::stream_1gb` | **atlanıyor (`#[ignore]`)** | — |
| Nonce düzeni, base64url kesinliği, JCS, denetim zinciri, dosya adı süzgeci | §5 | `crates/guide-crypto/src/lib.rs::nonce_layout`, `::b64_strict`, `::jcs_sorts_keys`, `::audit_chain`, `::file_names` | otomatik | — |
| Mesaj kriptosu (grup, bozulma, boyut) | M02, M04 | `crates/guide-crypto/src/message.rs::group_roundtrip_and_tamper`, `::rejects_empty_and_oversize` | kısmi (sunucu yok) | — |
| PKI: sertifika verme, bozuk CSR, CA anahtarının izni ve üzerine yazılmaması | §4.1.1 | `crates/guide-pki/src/lib.rs::issues_server_and_device_certificates`, `::rejects_garbage_csr`, `::ca_key_is_private_and_not_overwritten` | otomatik | F-09, F-20 |
| Sözleşme: parça hesabı, durum gidiş-dönüşü, bilinmeyen alan reddi | §7 | `crates/guide-contracts/src/lib.rs::chunk_math`, `::state_roundtrip`, `::create_request_rejects_unknown_fields` | otomatik | — |
| İstemci: sınır boyutlar (0, 1, 1 MiB−1, 1 MiB, 1 MiB+1) | T03 | `crates/guide-client/src/tests.rs::roundtrip_boundary_sizes` | otomatik (yerel, ağsız) | — |
| İstemci: bozuk parçada yayım yok | T08 | `crates/guide-client/src/tests.rs::corrupt_chunk_publishes_nothing` | otomatik | — |
| İstemci: 1 GB+1 reddi, hazırlık sırasında değişen dosya | T03 | `crates/guide-client/src/tests.rs::one_gb_plus_one_rejected_at_preparation`, `::file_changed_during_preparation_rejected` | otomatik | — |
| İstemci: günlükten sürdürme tekrarlanabilir | §5.8 | `crates/guide-client/src/tests.rs::journal_resume_is_idempotent` | otomatik | — |
| İstemci: atomik yayın, üzerine yazmama, hatalı ad reddi, sembolik bağlantının izlenmemesi | §5.8, T03 | `crates/guide-client/src/publish.rs::names`, `::publish_never_overwrites_and_rejects_bad_names`, `::symlink_target_not_followed` | otomatik | — |
| İstemci: yeniden bağlanma bekleme çizelgesi | §6.1 | `crates/guide-client/src/backoff.rs::schedule` | otomatik | — |
| İstemci: API istemcisi ve hata biçimleri | §7 | `crates/guide-client/src/api.rs::client_builds_with_preconfigured_tls`, `::list_shapes_and_errors` | otomatik | — |
| İstemci: TOFU güven deposu | §5.1 | `crates/guide-client/src/tests.rs::tofu_trust_store` | otomatik | F-01 |
| İstemci: anahtar deposu arayüzü, yalnız TLS 1.3 yapılandırması | §5.1 | `crates/guide-client/src/tests.rs::keystore_trait_roundtrip`, `crates/guide-client/src/tls.rs::tls13_only_config_with_generated_ca` | kısmi (gerçek depo sınanmıyor) | F-10 |
| İstemci ile edge uçtan uca | K2, T06 | `crates/guide-mobile-core/tests/e2e_edge.rs::mobile_core_against_a_real_edge`; `tests/system` (`cargo xtask acceptance`) | otomatik | — |
| Alıcının açık reddi ve kapanan zarfa erişim | — | `tests/guide/hardening.rs::reject_reason_and_terminal_envelope_is_gone` | otomatik | — |
| CIDR varsayılanı ve açık sokette yeniden denetim | T11 | `tests/guide/hardening.rs::cidr_default_socket_recheck_and_console_recovery` | otomatik | F-05 |
| İmhadan sonra diskte sarılmış anahtar kalmaması | T07 | `tests/guide/hardening.rs::disposal_leaves_no_wrapped_key_on_disk` | otomatik | F-02 |
| Retlerin denetime yazılması | T10 | `tests/guide/hardening.rs::refusals_and_admin_probes_are_audited` | otomatik | F-08 |
| Sessiz ve sertifikasız bağlantılar cihazların yerini alamaz | F-03 | `tests/guide/listener.rs::silent_connections_do_not_keep_devices_out`, `::the_address_limit_applies_only_without_a_certificate`, `::a_connection_without_a_certificate_is_short_lived`; `src/edge.rs::tests` | otomatik | F-03 |
| `GUIDE_ALLOWED_CIDRS` dışındaki adres TLS'ten önce kapanır ve denetime yazılır | T11 | `tests/guide/listener.rs::an_outside_address_is_closed_before_tls` | otomatik | F-05, F-08 |
| Yarım form gövdesi, metot değiştirme başlığı, yavaş parça yükleme | §7 | `tests/guide/listener.rs::a_half_sent_form_does_not_hold_a_connection`, `::a_header_cannot_turn_a_post_into_a_delete`, `::a_slow_chunk_upload_outlives_the_default_route_limit` | otomatik | — |
| Süresi geçen rotada sinyal iletilmez | §6.1 | `tests/guide/listener.rs::signaling_applies_expired_route_timers_before_relaying` | otomatik | F-13 |
| Yeniden başlatma oturumu bitirmez, yalnız soketi kapatır | §6.1 | `tests/guide/listener.rs::a_restart_closes_sockets_without_revoking_sessions` | otomatik | F-03 |
| Eksik göç, açık `APP_DEBUG` ve boş `APP_KEY` ile sunucu açılmaz | G02 | `tests/guide/listener.rs::serve_refuses_an_unfinished_schema_and_unsafe_settings` | otomatik | — |
| Panel retlerinin denetime yazılması | T10 | `tests/guide/listener.rs::refused_panel_requests_are_audited` | otomatik | F-08 |
| Kilitlenen kullanıcının açık aktarımlarının durdurulması | §4.1.3 | `tests/guide/findings.rs::locking_a_user_fails_their_open_transfers` | otomatik | F-17 |
| Mesajlaşma M01–M06 | ADR 0003 | `tests/guide/messaging.rs::m01_…`–`::m06_…`; `tests/system/src/msgcases.rs` | otomatik | — |

## Testi olmayan kontroller (eklenmeli)

| Kontrol | Önerilen test | Sorumlu |
|---|---|---|
| Saklama süreleri (oturum, sınama, kayıt kodu, üst veri) | Zaman yolculuğu testleri | A2 (F-06) |
| Dış ağa istek yok (T13) | Ağ ad alanında paket yakalama | A8 |
