# Kontrol matrisi ve otomatik test eşlemesi (A9)

> **Ne var:** Bu dizinde henüz ayrı bir kontrol testi yok. Aşağıdaki tablo, kontrollerin **mevcut** testlerle nasıl doğrulandığını gösterir.
>
> **Test sonucu:** Testlerin geçtiği bilgisi A0'ın 16.12.2026 koşusundan gelir (`cargo test --workspace`: 54 geçti, 0 başarısız, 2 bilerek atlandı). **A9 testleri çalıştırmadı.**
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
| Kayıt, onay, giriş, yenileme rotasyonu, yeniden kullanım | G07, T02 | `tests/guide/identity.rs::enrollment_approval_login_refresh_rotation` | otomatik | F-01 (parmak izi olmadan onay sınanmıyor) |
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
| İstemci ile edge uçtan uca | K2, T06 | `crates/guide-client/tests/e2e_edge.rs::send_receive_one_mib_plus_one` | **atlanıyor (`#[ignore]`, taslak)** | — |

## Testi olmayan kontroller (eklenmeli)

| Kontrol | Önerilen test | Sorumlu |
|---|---|---|
| Parmak izi olmadan cihaz onayı reddedilir | `identity.rs`: `approve` gövdesinde iz yoksa 400, yanlışsa 409 | A2 (F-01) |
| Alıcının açık reddi (REJECTED) | `transfers.rs`: `POST /reject` ve ardından erişimin kapanması | A4 |
| Boş CIDR listesiyle üretimde açılışın reddi; açık sokette CIDR değişikliği | `identity.rs` | A2 (F-05) |
| WAL'da sarılmış anahtar kalmaması | `transfers.rs`: temizlikten sonra `-wal` dosyasında arama | A2 (F-02) |
| Saklama süreleri (oturum, sınama, kayıt kodu, üst veri) | Zaman yolculuğu testleri | A2 (F-06) |
| Retlerin denetime yazılması | `identity.rs` | A2 (F-08) |
| Kilitlenen kullanıcının açık aktarımlarının durdurulması | `transfers.rs` | A2 (F-17) |
| Dış ağa istek yok (T13) | Ağ ad alanında paket yakalama | A8 |
| Mesajlaşma M01–M06 | Sunucu yazıldıktan sonra | A2, A6 |
