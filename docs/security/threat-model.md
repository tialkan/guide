# GUIDE tehdit modeli (A9)

> **Kapsam.** Bu belge 17.12.2026 tarihli kaynak ağacını modeller (16.12 sürümünün yerine geçer). Kapsamdakiler: edge sunucusu (`src/`), yönetim paneli (`src/http/middleware/panel.rs`, `resources/views/`), edge'deki kısıtlı ara CA ve LDAP girişi (ADR 0005), mesajlaşma sunucusu (ADR 0003), WebRTC P2P (`crates/guide-client/src/p2p.rs`, ADR 0009), istemci kütüphanesi ve CLI (`crates/guide-client`), masaüstü arayüzü (`crates/guide-desktop`), mobil çekirdek (`crates/guide-mobile-core`, ADR 0011), PKI (`crates/guide-pki`) ve kripto protokolü (`crates/guide-crypto`).
>
> **Önceki "PLANLI" etiketleri.** 16.12 sürümünde panel, masaüstü arayüzü, P2P ve mesajlaşma sunucusu "PLANLI" idi. Hepsi yazıldı; aşağıda gerçek durumları yazılıdır.
>
> **Test kanıtı.** Aşağıdaki her test adı 17.12.2026'da kaynakta `grep` ile arandı ve bulundu. Geçtikleri bilgisi `findings.md` güncellemelerindeki `cargo test --workspace --exclude guide-desktop` koşusundan gelir; A9 bu güncellemede testleri yeniden çalıştırmadı.
>
> **Saha kanıtı.** Raspberry Pi 5 sahası: `docs/research/field-pi5.md`, soak: `docs/research/soak.md`, teslim: `docs/release/teslim-raporu.md`.
>
> **Güncelleme 27.12.2026.** B1, B4, B5, B6, B9 ve B10, ilgili tablo satırları ve §4 i, j, k uzman kurulu incelemesinden sonraki koda göre yenilendi. Yeni test adları kaynakta arandı ve bulundu; bu güncellemede test çalıştırılmadı.
>
> **Bulgular.** Bulgu numaraları `findings.md` dosyasındadır. Mimari çizim için `docs/design/architecture.md` dosyasına bakın.

## 1. Güven sınırları

| No | Sınır | Güvenilen taraf | Güvenilmeyen taraf | Sınırı koruyan kontrol |
|---|---|---|---|---|
| B1 | **Kullanıcı ↔ cihaz** | Kullanıcının kendi oturumu | Cihazı ele geçiren başka biri | Platform anahtar deposu: macOS Anahtar Zinciri; Windows Credential Manager ve Linux Secret Service (`keystore::Parted`, gerçek OS koşusu yok, F-10); iOS Anahtar Zinciri (`AfterFirstUnlockThisDeviceOnly`), Android Keystore ile mühürlü depo (ADR 0011). Açık metin dosya yedeği yok. Cihaz kilidi kurum politikasına bırakılmıştır. |
| B2 | **Cihaz ↔ edge (LAN, TLS)** | Kurum CA'sına zincirli, onaylı cihaz sertifikası | Aynı LAN'daki herhangi bir düğüm | TLS 1.3, istemci sertifikası, CIDR denetimi (ADR 0006), sertifikaya bağlı JWT |
| B3 | **Anahtar dizini** | Yöneticinin onayladığı cihaz anahtarları | Kayıt olmaya çalışan saldırgan; dizini değiştiren kötü niyetli edge veya yönetici | Kayıt kodu, parola, sahiplik kanıtı, parmak izi zorunlu yönetici onayı (F-01 düzeltildi). İstemcide TOFU: yeni ve değişen cihaz ayrı bildirilir. |
| B4 | **Yönetici ↔ sistem (panel ve yönetim API'si)** | ADMIN rolü, yönetici tarayıcı sertifikası, panel oturumu | İçeriğe erişmek isteyen yönetici | Yönetici içeriği çözemez (E2E). Panel: mTLS yönetici sertifikası, çerezli oturum, CSRF ve Origin denetimi (F-23, F-29). `/api/v1/admin` de aynı yönetici tarayıcı sertifikasıyla açılan oturumu ister; kayıtlı cihaz oturumu ADMIN rolü taşısa bile reddedilir (F-42). Yönetim işlemleri denetim izine yazılır. |
| B5 | **Edge ↔ kalıcı kuyruk (disk)** | Edge servis hesabı | Disk erişimi olan operatör veya fiziksel hırsız | Parçalar E2E şifreli, 0600 izinli, sunucunun ürettiği adlarla saklanır. `secure_delete` ve WAL kesme (F-02). **GUIDE diski şifrelemez, kurulum betiği de disk şifrelemesi açmaz.** Üst veri, hesaplar ve sunucu anahtarları diskte açıktır; ayrıntı §4 i. |
| B6 | **Edge ↔ yedek** | Yetkili yedek ortamı | Yedek medyasına erişen kişi | `ops/backup.sh`; yedek ve denetim arşivi aynı anahtarla şifreli; kuyruk, panel oturumları ve giriş izleri yedeğe girmez (F-50), kayıp parça açılışta `FAILED/CHUNK_LOST` olur. |
| B7 | **Denetim ↔ operatör** | Düğüm dışında saklanan kontrol noktası | DB'ye yazabilen operatör veya saldırgan | Özet zinciri, ekleme-yalnız tetikleyici, imzalı kontrol noktası, `audit:checkpoint --export-dir` ve `audit:verify --checkpoint-dir` (F-07). Dış bağlama (`/mnt/guide-audit`) operatörde; bkz. §4 e. |
| B8 | **Gönderen ↔ alıcı (P2P)** | Alıcı cihaz | LAN üzerindeki gözlemci, sinyal yolunu değiştiren edge | DTLS ve uygulama katmanında E2E (parçalar imzalı zarftaki şifreli özetlere karşı denetlenir). Yalnız host adayları; aday ve seçili çift = özel adres, tünel arayüzü değil, politika listesinde (F-27, ADR 0009). Sinyal edge üzerinden. Kesintide TCP'ye geçiş (F-28). Mobilde P2P derlemede yok. |
| B9 | **Mesajlaşma** | Konuşmanın onaylı cihazları | Edge, çıkarılan üye | `guide.message.v1`: mesaj başına anahtar, her cihaza ayrı sarma, imza. Edge alıcı kümesini konuşmanın o anki etkin cihaz kümesiyle karşılaştırır (ADR 0003). İstemci yeni ve değişen gönderen cihazını bildirir, sohbetin kişilerini kendi cihazında sabitler ve yabancı cihazda gönderimi durdurur (F-40). Mesaj sırası ve eksiği için §4 j. |
| B10 | **Kök CA ↔ edge ara CA** | Çevrimdışı kök CA | Edge'i ele geçiren saldırgan | Kök anahtar edge'de yok. Edge'deki ara CA: `pathLen=0`, ad kısıtı, yalnız istemci EKU, en çok 1 yıl, anahtar veri dizini dışında (`GUIDE_ISSUING_CA_KEY`, `serve` aksi halde açılmaz). CRL `/pki/crl` (ADR 0005, F-09). |
| B11 | **Edge ↔ LDAP** | Kurum dizini (ldaps veya StartTLS) | Ağdaki gözlemci, filtre enjeksiyonu | Düz `ldap://` reddi, RFC 4515 kaçışı, en az yetkili servis hesabı, parola saklanmaz (ADR 0005 Karar 2). |

## 2. Varlık, risk, kontrol tablosu

| Varlık | Risk (tehdit) | Kontrol | Test (dosya::test) | Kalan risk |
|---|---|---|---|---|
| Dosya içeriği (açık) | Edge, yönetici veya disk hırsızının içeriği okuması | E2E AES-256-GCM. DEK alıcının RSA-3072 OAEP anahtarıyla sarılır. Edge özel anahtar görmez. | `crates/guide-crypto/tests/protocol.rs::positive_vectors`, `::negative_vectors`; `tests/guide/transfers.rs::offline_store_delivery_survives_restart_and_is_cleaned` | Bağımsız inceleme yok. `rsa` sabit zamanlı değil (körleme var). İleri gizlilik yok (§4 c). Uç noktadaki açık kopya. |
| Dosya bütünlüğü | Parçanın değiştirilmesi, yeniden sıralanması, kesilmesi | §5'te doğrulanan bağlamalar: AAD = başlık + sıra + uzunluk, nonce = önek + sıra, zarfla sabitlenmiş şifreli ve açık özetler, eksik parça denetimi, atomik yayın | `tests/guide/transfers.rs::corrupt_or_misframed_chunks_are_rejected`, `crates/guide-client/src/tests.rs::corrupt_chunk_publishes_nothing`, `crates/guide-crypto/tests/protocol.rs::negative_vectors` | Düşük |
| Teslim doğruluğu | Yanlış kişiye teslim | Alıcı cihaz zarfta sabit. İndirme kirası cihaza bağlı. Parmak izi zorunlu onay (F-01). | `tests/guide/identity.rs::authorization_matrix_rejections`, `tests/guide/transfers.rs::concurrent_leases_and_cancel_receipt_race`, `tests/guide/panel.rs::device_approval_requires_the_key_fingerprint` | Kötü niyetli yönetici veya ele geçirilmiş edge (§4 a, b). TOFU yalnız uyarır. |
| Teslim kanıtı (makbuz) | Sahte "teslim edildi" | Alıcının Ed25519 imzası, `kind` ayrımı, zarf özeti, cihaz denetimi. Görüşme sırasında makbuz reddi (F-11). Gönderen istemci makbuzu alıcının anahtarıyla kendisi de doğrular (F-41). | `crates/guide-crypto/tests/protocol.rs::receipts`, `tests/guide/transfers.rs::receipt_after_lapsed_lease_is_accepted`, `tests/guide/hardening.rs::receipt_during_negotiation_is_refused`, `crates/guide-client/src/client/tests.rs::delivered_means_the_recipient_signed_it` | v0.1.1 ile gönderilen ve doğrudan (P2P) giden dosyada makbuz gönderen cihazda doğrulanmaz, arayüz bunu yazar. Ele geçirilmiş cihaz geçerli makbuz üretebilir. Makbuz hukuki inkâr edilemezlik sağlamaz. |
| Cihaz özel anahtarları (masaüstü) | Çalınma | macOS Anahtar Zinciri; Windows ve Linux `keystore::Parted` üzerinden OS deposu; depo yoksa `KeyStoreUnavailable` (açık metne düşmez). `Zeroizing`. Anahtar yenilemeyi sunucu destekler (`POST /devices/me/keys`), hiçbir istemci çağırmaz (F-22 kısmi). | `crates/guide-client/src/tests.rs::keystore_trait_roundtrip`, `crates/guide-client/src/keystore.rs::parted_store_replaces_and_removes_secrets_of_any_length`, `::a_failed_replacement_keeps_the_old_secret`, `tests/guide/hardening.rs::device_key_rotation_keeps_pending_transfers` | Windows ve Linux'ta gerçek depo koşusu yok (F-10, T14). Takas alanı ve çekirdek dökümü platforma bağlı. |
| Cihaz özel anahtarları (mobil) | Çalınma, yedekten başka cihaza taşınma | iOS Anahtar Zinciri `AfterFirstUnlockThisDeviceOnly`, Android Keystore ile mühür; dosya yedeği yok; profil dosyalarında sır yok | `crates/guide-mobile-core/tests/e2e_edge.rs::mobile_core_against_a_real_edge` (`assert_no_secret_on_disk`), `crates/guide-mobile-core/src/store.rs::platform_errors_reach_the_client` | Testler sahte `SecretStore` kullanır; gerçek iOS/Android deposu koşusu bu belgede kanıtlanmadı. |
| Kullanıcı kimliği (parola, LDAP) | Kaba kuvvet, kimlik doldurma, filtre enjeksiyonu | Argon2id; kaynak başına kilit, tek tip yanıt (F-04). LDAP: ldaps/StartTLS, kaçış, grup denetimi, devre dışı hesap eşitlemesi | `tests/guide/identity.rs::repeated_bad_passwords_lock_the_account`, `tests/guide/hardening.rs::login_lockout_is_per_source_and_uniform`, `tests/guide/ldap.rs::l02_wrong_password_is_indistinguishable_and_throttled`, `::l03_user_outside_the_group_is_refused`, `::l05_sync_closes_sessions_of_disabled_accounts`, `::l06_plain_ldap_is_refused_and_filters_are_escaped` | LDAP servis hesabı parolası edge'de dosyada. LDAP erişilemezse LDAP kullanıcıları giriş yapamaz. |
| Oturum ve belirteç | Çalınan belirtecin başka cihazda kullanılması, yenileme tekrarı | JWT `cnf` sertifika bağı, dönen yenileme belirteci (kaybolan yanıt için 10 sn içinde, aynı sertifikayla ve ardıl kullanılmadıysa aynı ardıl yeniden verilir; bunun dışındaki tekrar oturumu bitirir). İptal her HTTP isteğinde DB'den okunur; açık sokette 5 sn aralıkla yeniden denetlenir (`signaling::still_allowed`). | `tests/guide/identity.rs::authorization_matrix_rejections`, `::enrollment_approval_login_refresh_rotation`, `tests/guide/transfers.rs::websocket_survives_token_expiry_but_http_does_not`, `tests/guide/hardening.rs::cidr_default_socket_recheck_and_console_recovery` | Sertifika ve belirteç birlikte çalınırsa koruma yok. Sokette en çok 5 sn gecikme. |
| Cihaz dizini | Sahte anahtar ekleme, dizin sızıntısı | Tek kullanımlık özetli kayıt kodu, sertifikaya bağlı sınama, parmak izi zorunlu onay; `directory_scope=same_group` (F-14) | `tests/guide/identity.rs::enrollment_code_is_single_use_and_proof_is_bound_to_certificate`, `tests/guide/findings.rs::same_group_scope_refuses_recipients_outside_the_group` | §4 a, b. Varsayılan kapsam `all`. |
| Ara CA anahtarı (edge) | Sahte cihaz sertifikası | Kısıtlı ara CA, anahtar veri dizini dışında, onaydan önce sertifika yok, CRL | `tests/guide/issuing_ca.rs::e01_csr_enrollment_without_certificate_until_approval`, `::e03_issuing_ca_status_and_foreign_chain`, `::e04_revoked_device_is_refused_and_listed_in_crl`, `::e05_renewal_over_mtls`, `tests/guide/hardening.rs::pki_commands_and_test_clock_guard` | Edge ele geçirilirse anahtar da ele geçer (§4 a). |
| Kök CA özel anahtarı | Sahte sunucu veya ara CA sertifikası | Edge dışında, 0600, CSR'den yalnız açık anahtar, EKU ve ad CA'ca belirlenir, 128 bit seri | `crates/guide-pki/src/lib.rs::ca_key_is_private_and_not_overwritten`, `::rejects_garbage_csr`, `::issues_server_and_device_certificates`, `::serials_are_random_and_positive` | Çevrimdışı saklama işletim sorumluluğunda. |
| Yönetim işlevleri (panel) | Yetkisiz yönetim, CSRF, oturum çalma | Panel yalnız yönetici tarayıcı sertifikasıyla; Strict, Secure, HttpOnly çerez; CSRF + Origin; boşta ve mutlak süre; ayar sürüm denetimi; ADMIN rolü her istekte DB'den | `tests/guide/panel.rs::without_certificate_even_the_login_page_is_refused`, `::a_certificate_that_is_not_the_admin_browser_certificate_is_refused`, `::every_post_needs_the_csrf_token_and_the_same_origin`, `::login_sets_a_strict_secure_httponly_cookie_and_logout_ends_it`, `::an_idle_panel_session_expires`, `::every_screen_renders_with_security_headers`, `tests/guide/identity.rs::first_admin_only_once` | Gerçek tarayıcıda giriş F-29 düzeltmesinden sonra sahibin denemesini bekliyor. Kötü niyetli yönetici (§4 b). |
| P2P yerelliği | Doğrudan bağlantının kurum dışına, VPN veya tünel arayüzüne kurulması; dış STUN/DNS | Yalnız host adayı; aday süzgeci ve seçili çift = özel adres ∧ tünel değil ∧ politika listesinde; politika her denemede taze; alınamazsa TCP | `crates/guide-client/src/p2p.rs::policy_filter_tests`, `::tunnel_filter_tests`, `crates/guide-client/src/tests.rs::p2p_engine::pair_outside_the_policy_is_connect_failed`, `tests/guide/findings.rs::me_carries_the_p2p_policy_and_it_only_narrows`, `tests/guide/hardening.rs::no_dns_resolution_outside_configured_hosts` | Saha T13: GUIDE süreçlerinden kurum dışı 0 paket, DNS 0, STUN 0 (Pi). Mac'te utun dışlaması paket düzeyinde gözlenmedi. |
| P2P sürekliliği | Eş kaybolunca gönderenin asılı kalması | `DIRECT_STALL_SECS` zaman aşımı, sınırlı kapanış (F-28), sunucu görüşme ve ilerlemesizlik zamanlayıcıları (F-13) | `tests/guide/hardening.rs::negotiation_and_stall_timers_fall_back_to_tcp`, `tests/guide/transfers.rs::online_route_signaling_and_fallback`, `::direct_route_delivery_without_edge_chunks` | Saha T05: ilk koşu BAŞARISIZ (418 sn asılı), düzeltme sonrası 17 sn'de TCP'ye geçiş, DELIVERED, SHA eşit. Tek gözlem. |
| Mesaj içeriği | Edge veya çıkarılan üyenin okuması | `guide.message.v1`; alıcı kümesi edge'de konuşma cihaz kümesiyle eşlenir; çıkarılan üyeye sarma yapılmaz; tam onay veya TTL sonrası temizlik | `crates/guide-crypto/src/message.rs::group_roundtrip_and_tamper`, `::rejects_empty_and_oversize`, `tests/guide/messaging.rs::m01_direct_message_online_and_offline`, `::m03_removed_member_is_not_wrapped`, `::m04_integrity_and_sender_checks`, `::m05_purge_after_full_ack_and_ttl`, `::m06_admin_cannot_read_content`, `crates/guide-client/src/messaging.rs::group_tofu_reports_every_pending_device_and_binds_fingerprints` | İleri gizlilik ve ihlal sonrası güvenlik yok (§4 c). Edge grup üyeliğine cihaz ekleyebilir; istemci yalnız uyarır. Grup başlığı açık. |
| Kalıcı kuyruk | Sahte kuyruk onayı, disk dolması, yarım yazım | Kota ve %10 serbest alan, fsync ve atomik taşıma, açılışta uzlaştırma | `tests/guide/transfers.rs::queue_quota_exhaustion_is_507_without_false_acceptance`, `::startup_reconciliation_health_and_dashboard` | T12 KISMİ. İki düğüm yedekliliği denenmedi (§4 f). |
| Süre ve imha | TTL sonrası erişim, iz kalması | `now >= expiresAt` anında kapanış, doğrulanmış silme, `secure_delete` + WAL kesme, imha kaydı | `tests/guide/transfers.rs::ttl_boundary_with_injected_clock`, `tests/guide/hardening.rs::disposal_leaves_no_wrapped_key_on_disk` | SD kart ve SSD'de ortam düzeyinde silme kanıtlanmaz. Saklama süreleri kurum kararı (F-06). |
| Denetim izi | Kayıt silme, değiştirme, kesme | Özet zinciri, tetikleyici, imzalı kontrol noktası, dış dizine aktarım ve küme doğrulaması, retlerin kaydı (F-08) | `tests/guide/identity.rs::audit_verify_detects_tampering`, `::audit_verify_detects_truncation`, `tests/guide/findings.rs::checkpoints_are_exported_off_node_and_verified_as_a_set`, `tests/guide/hardening.rs::audit_checkpoints_all_verified_and_keys_not_regenerated`, `::refusals_and_admin_probes_are_audited` | §4 e. |
| Yerel ağ (LAN) | Dinleme, ortadaki adam, sürüm düşürme | TLS 1.3, kurum CA'sı, yabancı CA reddi | `tests/guide/identity.rs::tls_12_clients_are_refused` | Saha T13 GEÇTİ (Pi, paket düzeyi). |
| Hizmet sürekliliği | Bağlantı seli, kaynak tükenmesi, kapanma | Ayrı bağlantı havuzları: el sıkışma, sertifikasız (kısa ömürlü, adres başına sınırlı), sertifikalı (F-38); mesaj kotası ve hız sınırı (F-43); saat bekçisi (F-44); SIGTERM boşaltma (F-03), kullanıcı başına 8 soket (F-18), WebSocket 50 mesaj/sn, açılışta adres bekleme (F-30) | `tests/guide/hardening.rs::shutdown_drains_within_the_grace_period`, `tests/guide/listener.rs::silent_connections_do_not_keep_devices_out`, `tests/guide/messaging.rs::the_message_quota_is_507_and_an_ack_releases_it`, `tests/guide/transfers.rs::a_clock_jump_while_running_deletes_nothing`, `tests/guide/findings.rs::websocket_connections_are_limited_per_user` | Tek düğüm (§4 f). 24 saatlik soak: 1. koşu kesildi, 2. koşu GEÇTİ (1378/1378 aktarım, tek Pi 5, SD kart, Wi-Fi; `soak.md`). |
| Üst veri | Edge veya yöneticinin iletişim grafiğini çıkarması | Panelde toplu sayı ve maskeli görünüm; dosya adı şifreli manifestte | `tests/guide/panel.rs::transfers_are_masked_labelled_filtered_and_paged`, `::the_audit_view_is_masked_and_cursor_paged` | §4 h. |
| Mobil istemci | Hücresel ağ veya VPN üzerinden doğrudan bağlantı, dış push sağlayıcısına sızıntı | P2P derlemede yok (`default-features = false`), APNs/FCM yok, yalnız edge yolu | `crates/guide-mobile-core/tests/e2e_edge.rs::mobile_core_against_a_real_edge`, `tests/guide/hardening.rs::no_dns_resolution_outside_configured_hosts` (mobil çekirdeği de tarar) | Arka planda bağlantı yok (§4 g). |

## 3. Kılavuz §3'ün istediği kalan riskler

| Risk | Değerlendirme |
|---|---|
| Ele geçirilmiş istemci | O cihaza giden tüm içerik açılır ve geçerli makbuz üretilebilir. Çare: cihaz iptali; iptal açık aktarımları `FAILED` yapar (`fail_open_for_device`), sertifika izi reddedilir ve CRL'ye girer (`issuing_ca::e04_revoked_device_is_refused_and_listed_in_crl`). Geçmiş içerik için §4 c. |
| Yöneticinin kötüye kullanımı | İçeriği çözemez. Parmak izi karşılaştırmasını atlayarak (ya da kendi cihazının izini girerek) gizli cihaz onaylayabilir; bkz. §4 b. Politikayı değiştirebilir; değişen alanlar denetime girer (F-08). |
| Dizin anahtarı değişikliği | Sunucuda anahtar yenileme ucu var, istemciler henüz kullanmıyor (F-22). Bir kişinin anahtarı bugün ancak yeniden kayıtla değişir. İstemci TOFU değişimde açık onay ister (`crates/guide-client/src/tests.rs::tofu_trust_store`, `FINGERPRINT_CHANGED`). |
| Uç noktadaki kopyalar | Edge TTL'si bunları silmez. Kurum cihaz politikasına tabidir. |
| Zaman ve boyut üst verisi | §4 h. |

## 4. Bilinen mimari kısıtlar ve gelecek çalışma

Bu bölüm 17.12.2026'da alınan dış ikinci görüşün geçerli bulunan noktalarını kaydeder. Bunlar bulgu değil mimari kısıtlardır; `findings.md`'de yeni F numarası açılmadı.

### a) Edge ele geçirilirse ara CA anahtarı da ele geçer

- **Mevcut durum.** ADR 0005 ile ara CA anahtarı edge makinesindedir (`GUIDE_ISSUING_CA_KEY`, veri dizini dışında, 0600). Kök CA çevrimdışıdır. Edge aynı zamanda anahtar dizinini ve grup üyeliğini tutar.
- **Etki.** Edge'de kök yetkisi alan saldırgan geçerli cihaz sertifikası üretebilir, DB'de onay durumunu yazabilir ve dizinde bir kullanıcıya ait anahtarı kendi anahtarıyla değiştirebilir. Sonraki gönderimler saldırganın anahtarına sarılır (MITM). Geçmiş içerik açılmaz, çünkü edge hiçbir özel sarma anahtarı görmez.
- **Hafifletme.** İstemcideki TOFU: daha önce görülmüş cihazın parmak izi değişirse `FINGERPRINT_CHANGED` ile gönderim durur ve açık onay ister; daha önce görülmemiş cihaz "yeni" olarak gösterilir (mesajlaşmada `SenderTrust::New`/`Changed`, gönderimde `TrustDecision`). Kayıtta parmak izi ayrı kanaldan karşılaştırılır (F-01). Kısıtlı ara CA sunucu sertifikası imzalayamaz.
- **Sınır.** TOFU ilk temasta koruma vermez; kullanıcı uyarıyı onaylayabilir. Denetim izi de edge'dedir.
- **Gelecek.** Anahtar şeffaflığı (dizin değişikliklerinin istemcilerin denetleyebildiği ekleme-yalnız bir günlükte yayımlanması); ara CA'yı HSM'e (ör. TPM veya USB HSM) ya da edge'den ayrı bir imza düğümüne taşımak.

### b) Kötü niyetli yönetici gizli cihaz onaylayabilir (F-01)

- **Mevcut durum.** F-01 parmak izini zorunlu kıldı; ancak karşılaştırmayı yapan yöneticidir. Kendi ürettiği bir cihazı bir kullanıcı adına kaydettirip onaylayan yönetici, o kullanıcıya sonraki gönderimlerin bir kopyasını (gruplarda) ya da yanlış hedefi (tek alıcıda, gönderen o cihazı seçerse) elde edebilir.
- **Hafifletme.** Gönderen istemcide yeni cihaz "yeni" olarak işaretlenir; grup mesajında bekleyen her yeni cihaz raporlanır (`crates/guide-client/src/messaging.rs::group_tofu_reports_every_pending_device_and_binds_fingerprints`). Onay `admin` denetim olayı olarak zincire yazılır.
- **Sınır.** Kullanıcıya ait cihazların listesi kullanıcının kendisine gösterilmiyor: `src/routes/guide.rs` içinde kullanıcı için "kendi cihazlarım" ucu yok; cihaz listesi yalnız panelde (`src/routes/web.rs` `/devices`).
- **Gelecek.** Cihaz onayında dört göz (iki yönetici); kullanıcının kendi cihaz listesini görmesi, yeni cihaz eklenince mevcut cihazlarına bildirim ve itiraz akışı.

### c) İleri gizlilik (FS) ve ihlal sonrası güvenlik (PCS) yok

- **Mevcut durum.** Dosya DEK'i ve mesaj anahtarı alıcı cihazın statik RSA-3072 OAEP-SHA256 anahtarıyla sarılır (`crates/guide-crypto/src/lib.rs`, `WRAP_KEY_BITS = 3072`; `message.rs`). Cihaz anahtarı istemcide düzenli yenilenmez (F-22); yenilense bile yeni sürüm eski sarılmış kayıtları korumaz.
- **Etki.** Bir cihazın sarma anahtarı ele geçirilirse, o cihaza sarılmış ve saldırganın elinde olan (ör. edge kuyruğundan ya da yedekten kopyalanmış) tüm geçmiş içerik açılır. Ele geçirmeden sonra anahtar değişene kadar yeni içerik de açılır.
- **Geçiş yolu (kodda kontrol edildi).**
  - Dosya başlığında `protocol: u32` var (`guide_contracts::Header`, `PROTOCOL_VERSION = 1`); `validate_header` farklı sürümü reddeder. Mesaj başlığında da `protocol` var ve `message.rs` aynı denetimi yapar.
  - Başlık `deny_unknown_fields` taşır ve AAD'ye tümüyle girer; yeni alan (ör. KEM türü, kapsülleme) ancak yeni protokol sürümüyle eklenebilir, sessizce eklenemez. Bu sürüm düşürmeye karşı iyidir.
  - İmza baytlarında `kind` dizgesi sürüm taşır (`guide.envelope.v1`, `guide.receipt.v1`, `guide.enroll.v1`, `guide.message.v1`); `v2` bağlamı mevcut imzalarla karışmaz.
  - Cihaz anahtarlarında `sender_key_version`/`recipient_key_version` var; yeni anahtar türü yeni anahtar sürümüyle yayımlanabilir.
  - **Eksikler:** ayrı bir algoritma alanı yok; `verify_envelope` `wrappedKey` uzunluğunu sabit 384 bayt bekler; istemci bir sürüm pazarlığı yapmaz, alıcının hangi sürümü desteklediğini bilmenin yolu yok. Yani geçiş mümkündür ama bir protokol sürümü artışı, dizinde anahtar türü bildirimi ve bir geçiş dönemi gerektirir.
- **Gelecek.** Dosya anahtarı sarmada HPKE (RFC 9180, DHKEM X25519, ve sık dönen cihaz ön anahtarları); mesajlarda MLS (RFC 9420) ile grup FS ve PCS; hibrit PQC (X25519 + ML-KEM-768) için protokol v2 başlığına KEM türü alanı.

### d) Cihaz kaybı

- **Masaüstü.** macOS'ta Anahtar Zinciri. Windows ve Linux'ta OS deposu bağdaştırıcısı yazıldı (`keystore::Parted`, `OsKeyring`), Windows için `cargo check` geçti, gerçek Credential Manager / Secret Service koşusu yok (F-10 kısmi, T14 çalıştırılmadı). Depo yoksa açık metne düşülmez.
- **Mobil.** iOS'ta `ThisDeviceOnly` öznitelik ile yedekten başka cihaza dönüş yok; ilk kilit açılmadan okunamaz. Android'de dışa aktarılamaz Keystore anahtarı.
- **Kaybedilen cihazın reddi.** Yönetici cihazı iptal eder. HTTP isteklerinde iptal her istekte DB'den okunur (`active_identity`); sertifika izi reddedilir ve CRL'de yayımlanır (`issuing_ca::e04_*`); açık aktarımlar `FAILED` olur.
- **P2P'de iptal (kodda kontrol edildi).** P2P sinyali yalnız edge WebSocket'i üzerinden akar (`src/signaling/mod.rs`); iki istemci birbirini doğrudan bulamaz. Sinyal iletiminde edge aktarımın `NEGOTIATING`/`DIRECT` durumda olduğunu ve iletenin aktarımın tarafı olduğunu denetler. İptal her `rtc.*` sinyal mesajında `session_alive` ile (17.12 akşamı eklendi; önceden yalnız 5 sn'lik soket denetimiyle, en çok 5 sn gecikmeyle) ve ayrıca sokette 5 sn aralıkla `still_allowed` (CIDR + oturum) ile denetlenir; iptal edilmiş oturumun soketi `session.revoked` ve 4001 ile kapanır. Kurulmuş bir DTLS kanalını edge doğrudan kesemez; ancak iptal aktarımı `FAILED` yapar ve makbuz kabul edilmez. İçerik zaten o cihaza sarılmıştır, dolayısıyla iptal edilen alıcının iptalden hemen önce başlamış bir P2P aktarımı tamamlaması içerik açısından yeni bir sızıntı değildir.
- **Gelecek.** Uzaktan silme kurum MDM'ine bırakılır; T14 gerçek Windows ve Linux koşusu.

### e) Denetim zinciri ve kontrol noktası aynı düğümde (F-07)

- **Mevcut durum.** İmza anahtarı varsayılan olarak edge veri dizinindedir; `GUIDE_AUDIT_KEY` ile başka yola alınabilir (`src/services/audit.rs::audit_key`). Kontrol noktaları `audit:checkpoint --export-dir` ile dış dizine yazılır; `ops/systemd/guide-audit-export.{service,timer}` `/mnt/guide-audit` bağlama noktası değilse çalışmaz (`AssertPathIsMountPoint`).
- **Etki.** Bağlama kurulmamışsa ya da aynı diske bağlanmışsa düğüme kök erişimi olan biri zinciri ve imzayı yeniden yazabilir. Son dış kontrol noktasından sonraki değişiklik yakalanamaz.
- **Gelecek.** Ayrı makineye veya yalnız eklemeye izin veren paylaşıma (WORM) aktarım; imza anahtarının ayrı yetkili hesapta ya da HSM'de tutulması; kontrol noktası özetinin kâğıda ya da ayrı sisteme periyodik kaydı.

### f) Tek düğüm ve SD kart

- **Mevcut durum.** Pi 5 sahası SD kart üzerindeki loop imajda (NVMe yok) ve Wi-Fi ile (güç tasarrufu açık, kablolu değil) yapıldı (`field-pi5.md`). Önerilen donanım NVMe ve kablolu ağdır. İki düğüm yedekliliği (T14 kapsamı, iki Pi) denenmedi; T12 yalnız yerel iki düğüm provasıyla KISMİ. Güç kesintisinde edge kendiliğinden döndü, veri kaybı gözlenmedi (F-30, tek gözlem).
- **Etki.** Edge tek arıza noktasıdır: düştüğünde çevrimdışı teslim, dizin ve mesajlaşma durur (aynı LAN'da P2P de sinyal için edge'e muhtaçtır). SD kart yıpranması ve ani güç kesintisinde bozulma riski NVMe'den yüksektir; SD kartta ortam düzeyinde silme kanıtlanmaz.
- **Gelecek.** NVMe + kablolu ağ + UPS ile soak tekrarı (≥ 7 gün önerisi `soak.md`'de); yedekten geri dönüş tatbikatı; iki düğüm sıcak yedek denemesi.

### g) Mobil: arka plan ve bildirim

- **Mevcut durum.** Çekirdek arka plan hizmeti değildir; iOS askıya aldığında bağlantı kopar, ön plana dönünce `restore_session()` ile sürer. Anlık bildirim yok (APNs/FCM kurum dışı sağlayıcı olduğu için bilinçli olarak yok, ADR 0011).
- **Etki.** Kullanıcı uygulamayı açana kadar yeni dosya veya mesajdan haberdar olmaz; WhatsApp/iMessage benzeri anlık deneyim yoktur.
- **Gelecek.** Android'de kullanıcı onaylı ön plan hizmeti ya da kurum içi UnifiedPush dağıtıcısı (ntfy gibi, edge ile aynı LAN'da). iOS'ta üçüncü taraf uygulama APNs dışında güvenilir arka plan uyandırması alamaz; seçenekler APNs'e yalnız içeriksiz "uyan" bildirimi göndermek (kurum dışı üst veri sızıntısı, kurum kararı gerektirir) ya da yerel ağ uzantılarıdır (kısıtlı). Bu bir ürün kararıdır, teknik olarak çözülmüş değildir.

### h) Üst veri

- **Mevcut durum.** Edge kim kime, ne zaman, kaç parça (dolayısıyla yaklaşık boyut) bilgisini açık görür; grup başlığı açıktır. Dosya adı ve özetleri şifreli manifesttedir. Dolgu yoktur: son parça gerçek uzunluğundadır ve `sizeBytes` başlıkta açıktır.
- **Etki.** Edge'i ya da yöneticiyi gözetleyen biri iletişim grafiğini ve dosya boyutlarını çıkarabilir. Panel yalnız maskeli gösterir ama DB'de veri tamdır.
- **Gelecek.** Boyutu kovalara yuvarlayan dolgu (ör. 2'nin kuvvetleri); üst veri saklama süresinin kısaltılması (F-06 kapsamında kurum kararı).

### i) Edge diski şifresiz

- **Mevcut durum.** Dosya ve mesaj gövdeleri uçtan uca şifrelidir. Hesaplar, iletişim üst verisi ve sunucu anahtarları (`server.key`, ara CA anahtarı, denetim anahtarı) ise diskte yalnız dosya izniyle korunur. Yedek anahtarı da varsayılan olarak aynı makinededir.
- **Etki.** Diski ya da kartı ele geçiren kişi üst veriyi okur. `server.key` çalınırsa, sertifikası bitene kadar (en çok 397 gün) ağda araya girebilen biri sunucu gibi görünebilir. İçerik yine açılmaz, ama anahtar dizini kötüye kullanılabilir (§4 a).
- **Kurumun yapacağı.** Disk şifrelemesi (açılışta parola ya da ağdaki anahtar sunucusu), kilitli dolap ya da yazılı risk kabulü. Yedek anahtarı makinenin dışında da saklanır.

### j) Sunucu mesajı geciktirebilir ya da saklayabilir

- **Mevcut durum.** Her mesaj ayrı ayrı imzalıdır. Edge içeriği değiştiremez ve başkası adına mesaj yazamaz. Mesajlarda gönderen sayacı ya da önceki mesaja bağ yoktur.
- **Etki.** Ele geçirilmiş bir edge bir mesajı hiç iletmezse, geciktirirse ya da sırasını değiştirirse alıcı bunu fark etmez. Gösterilen saat sunucunun alma saatidir; gönderenin saati beş dakikadan fazla farklıysa uygulama not düşer.
- **Gelecek.** Mesaj protokolü v2: gönderen sayacı, önceki mesajın özeti ve imzalı üyelik (ADR 0003, v2 koşulları).

### k) Çıkıştan sonra yerel geçmiş

- **Mevcut durum.** Uygulama çıkıştan sonra mesaj geçmişini göstermez. Kullanıcı çıkarken geçmişi silmeyi seçebilir; varsayılan silmemektir.
- **Sınır.** Silinmeyen geçmiş cihazda şifreli kalır, anahtarı da işletim sisteminin anahtar deposundadır. Ekranın kapanması kriptografik bir koruma değildir: aynı işletim sistemi hesabına erişen biri için koruma cihaz kilididir.

## 5. Dış görüşün iddia edip kodda zaten sağlanan noktalar (doğrulandı)

| İddia | Durum | Kanıt (dosya, fonksiyon) |
|---|---|---|
| Parça AAD'si başlığı, sırayı ve uzunluğu bağlar | Doğrulandı | `crates/guide-crypto/src/lib.rs::record_aad` = UTF8(JCS({header, index, plainLength})); `RecordKey::seal` ve `RecordKey::open` her kayıtta çağırır. Başlık alıcı, gönderen, anahtar sürümleri, boyut, parça sayısı ve son geçerlilik tarihini içerir. |
| Nonce = önek + sıra | Doğrulandı | `record_nonce`: 8 bayt rastgele önek (`Header.noncePrefix`) ‖ u32 büyük uçlu sıra; sıra u32'yi aşarsa `Order` hatası. DEK aktarım başına rastgeledir. |
| Kesme ve eksik parça denetimi | Doğrulandı | Gönderen: `seal_chunk` sırayı ve uzunluğu (`plain_chunk_len`) zorlar, `finish` tüm parçalar mühürlenmeden `Incomplete` döner. Alıcı: `open_chunk` sırayı, imzalı zarftaki şifreli özeti ve manifestteki açık özeti denetler; `finish` parça sayısı, toplam boyut ve tüm dosya özeti eşleşmeden `Incomplete`/`FileHash` döner. `validate_header` `chunkCount`'ı boyuttan yeniden hesaplar; `verify_envelope` özet listesinin uzunluğunu denetler. Manifest kayıt 0 olarak aynı AAD ile mühürlüdür. |
| İmzalarda `kind` ile bağlam ayrımı | Doğrulandı | `envelope_signing_bytes` (`guide.envelope.v1`), makbuz (`guide.receipt.v1`, doğrulamada `kind` denetimi), kayıt sınaması (`guide.enroll.v1`), mesaj (`guide.message.v1`, `message.rs`). Hepsi JCS ile kanonik; bir bağlamdaki imza diğerinde geçmez. |

Doğrulanamayanlar bu tabloya yazılmadı. Bağımsız kriptografik inceleme yapılmadı; bu tablo yalnız kodun okunmasına dayanır.
