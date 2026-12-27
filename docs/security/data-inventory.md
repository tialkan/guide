# GUIDE veri envanteri (A9)

> **Kaynak:** `database/migrations/*.rs`, `src/transfers/store.rs`, `src/services/support.rs` ve `crates/guide-client/src/*`. İlk sürüm 16.12.2026; 22.12.2026'da 000200–000700 göçlerine ve bugünkü koda göre güncellendi. 27.12.2026'da 000900 ve 001000 göçleri, oturum temizliği ve istemci dosyaları eklendi.
>
> **Kişisel veri:** KVKK anlamında ilgili kişiyi doğrudan ya da dolaylı belirleyebilen veridir.
> - Kullanıcıya bağlı UUID'ler, sertifika izleri ve oturum kimlikleri **takma kimliktir**, anonim veri değildir.
> - Zaman, boyut ve iletişim grafiği (kim kime ne zaman gönderdi) üst verisi de kişisel veridir.
>
> **Şifreli:** Veri sunucuda uçtan uca şifreli mi (E2E), yalnız özet olarak mı saklanıyor (özet), yoksa açık mı?
>
> **Saklama sütunu iki şeyi ayırır:**
> - *Kodda:* bugünkü davranış.
> - *Öneri:* kurum kararına bağlı süre (`retention.md`).

## 1. SQLite tabloları

### `users` (`0001_01_01_000000_create_users_table.rs`)

| Alan | Açıklama | Kişisel | Şifreli/özet | Saklama (kodda) |
|---|---|---|---|---|
| id | UUID | Evet (takma kimlik) | Açık | Süresiz, silme yok |
| username | Kullanıcı adı, benzersiz | Evet | Açık | Süresiz |
| display_name | Görünen ad | Evet | Açık | Süresiz |
| password_hash | Argon2id PHC dizisi | Evet (kimlik doğrulama verisi) | Özet (Argon2id, 16 bayt tuz) | Süresiz |
| roles | JSON rol listesi | Evet | Açık | Süresiz |
| status | ACTIVE/LOCKED/DISABLED | Evet | Açık | Süresiz |
| failed_logins, locked_until | Eski kilitleme sayacı; kilit artık `login_failures` tablosundadır (§1, sonraki göçler) | Evet | Açık | Hesapla birlikte |
| auth_source, ldap_dn, ldap_guid | Hesabın kaynağı (`local`/`ldap`) ve dizin kimliği | Evet | Açık | Süresiz |
| directory_group | Dizin görünürlüğü grubu | Evet | Açık | Süresiz |
| read_receipts | Okundu bilgisi tercihi (bkz. §3b) | Evet | Açık | Süresiz |
| admin_cert_fingerprint | Yönetici tarayıcı sertifikasının SHA-256 izi | Evet (takma kimlik) | Özet | Süresiz |
| admin_cert_not_after | Yönetici tarayıcı sertifikasının bitişi, uyarı için (000900) | Evet | Açık | Süresiz |
| disabled_by | Hesabı dizin kapattıysa `ldap` (000900) | Evet | Açık | Hesap açılınca boşalır |
| created_at, updated_at | ms UTC | Evet | Açık | Süresiz |

### `sessions` (framework web oturumu, yalnız yönetim paneli)

| Alan | Kişisel | Not |
|---|---|---|
| id, user_id, payload, last_activity | Evet | Panel bu tabloyu kullanır (`src/app.rs`, database sürücüsü). `payload` GUIDE oturumunun ve kullanıcının kimliğini tutar, belirteç tutmaz. Oturum 10 dakika boşta kalınca geçersizdir; süresi geçen satırları temizlik işçisi siler. Yedeğe girmez. `user_id` sütunu çerçevenin kendi giriş mekanizması içindir, panel onu kullanmaz. |
| **ip_address**, **user_agent** | Evet | Ham IP ve tarayıcı bilgisi saklar. Kılavuz §4.3 ham IP'yi *denetim* kaydına yasaklar. Bu tabloda değerler oturum satırıyla birlikte silinir; maskeleme kararı kurumundur (`privacy-register.md` R-04). |

### `cache`, `cache_locks`, `jobs`, `failed_jobs`, `job_batches`, `job_batch_jobs`

- Bu tablolar `laravel::cache::tables!()` ve `laravel::queue::tables!()` makrolarıyla oluşturulur. Tablo adları crate belgesinden doğrulandı: `cache`, `cache_locks`, `jobs`, `failed_jobs`, `job_batches`, `job_batch_jobs`.
- Sütunları makro içindedir ve A9 tarafından ayrıca okunmadı.
- GUIDE kodu bu tablolara yazmaz: aktarım işleri `outbox` tablosundadır.
- `failed_jobs` genelde istisna metni saklar. Kullanılmaya başlanırsa envantere eklenmelidir.

### Kimlik ve cihaz dizini (`2026_12_16_000100_create_guide_tables.rs`)

| Tablo | Alanlar | Kişisel | Şifreli/özet | Saklama (kodda) |
|---|---|---|---|---|
| devices | id, user_id, name, status, cert_fingerprint, current_key_version, created_at, approved_at, approved_by, revoked_at | Evet. Cihaz adı kişiyi tanımlayabilir. İz takma kimliktir. | İz özet, diğerleri açık | Süresiz. İptalde satır kalır. |
| device_keys | device_id, version, sign_public_key, wrap_public_key, fingerprint, created_at, approved_at, revoked_at | Evet (kullanıcıya bağlı açık anahtar) | Açık anahtar. **Özel anahtar yok.** | Süresiz |
| enrollments | id, user_id, code_hash, expires_at, used_at, device_id, created_by, created_at | Evet | Kod yalnız SHA-256 özeti olarak saklanır | Süresiz (F-06) |
| challenges | id, challenge, cert_fingerprint, expires_at, used_at, created_at | Evet (iz; sertifikasız kayıtta `nocert:` + düğüm anahtarıyla alınan IP özeti) | Sınama açık, tek kullanımlık | Süre bitiminden 1 gün sonra silinir. Yedeğe girmez |
| auth_sessions | id, user_id, device_id, cert_fingerprint, refresh_hash, created_at, expires_at, rotated_at, revoked_at, revoke_reason | Evet | Yenileme belirtecinin yalnız özeti | Süresi ya da iptalinden 30 gün sonra silinir |
| refresh_tokens | token_hash, session_id, created_at, used_at | Evet (oturuma bağlı) | Özet | Oturum bitince silinir |
| service_keys | id, name, key_hash, scope, cert_fingerprint, created_by, created_at, expires_at, revoked_at | Dolaylı (oluşturan yönetici) | Anahtarın yalnız özeti; anahtar bir kez gösterilir | Süresiz |
| settings | version, ttl_secs, user_quota_bytes, node_quota_bytes, allowed_cidrs, message_ttl_secs, p2p_cidrs, p2p_allow_mdns, audit_retention_days, disposal_retention_days, receipt_retention_days, directory_scope, read_receipts_enabled, updated_by, updated_at | Dolaylı (updated_by) | Açık | Tek satır, üzerine yazılır. Geçmiş yalnız denetim olayıdır. |

### Aktarım

| Tablo | Alanlar | Kişisel | Şifreli/özet | Saklama (kodda) |
|---|---|---|---|---|
| transfers | id, sender_user_id, sender_device_id, sender_key_version, recipient_user_id, recipient_device_id, recipient_key_version, size_bytes, chunk_count, state, route, version, reason, created_at, expires_at, updated_at, terminal_at, cleanup_state, direct_at | **Evet: iletişim grafiği, boyut, zaman** | Açık üst veri. **Dosya adı yok.** | Süresiz (F-06) |
| envelopes | transfer_id, envelope_hash, body, created_at, purged_at | `body` gizli tanımı (dosya adı, özetler) ve sarılmış DEK'i içerir | `body` E2E şifreli bölümler içerir. Başlık (taraf kimlikleri, boyut) açıktır. | `body` temizlikte NULL yapılır. Özet satırı süresiz kalır. `secure_delete` ve WAL kırpma uygulanır (F-02). |
| chunks | transfer_id, idx, cipher_len, cipher_hash, object_key, verified, created_at | Dolaylı | Parça içeriği diskte E2E şifreli. Tabloda yalnız özet ve uzunluk var. | Temizlikte satırlar silinir (`src/transfers/cleanup.rs`). |
| reservations | transfer_id, user_id, bytes, created_at, released_at | Evet | Açık | Serbest bırakılır, satır silinmez. |
| leases | id, transfer_id, kind, device_id, transfer_version, expires_at, active, created_at | Evet | Açık | Pasifleştirilir, satır kalır. |
| receipts | transfer_id, envelope_hash, recipient_device_id, key_version, receipt, received_at | Evet (teslim kanıtı) | İmzalı makbuz. Açık dosya özeti veya sarılmış anahtar içermez. | `receipt_retention_days` (varsayılan 1095 gün), sonra işçi siler |
| idempotency | actor, operation, idem_key, request_hash, status, response, transfer_id, created_at | Evet (`actor` = user:device) | `response` aktarım görünümünü açık JSON olarak saklar | Aktarımın temizliğinde silinir (`src/transfers/cleanup.rs`). |
| outbox | id, kind, transfer_id, payload, state, attempts, last_error, created_at, updated_at, done_at | Dolaylı (payload'da cihaz kimlikleri) | Açık | Tamamlanan `notify` satırları 1 saat sonra silinir; `cleanup` satırları süresiz (F-06) |

### Denetim ve imha

| Tablo | Alanlar | Kişisel | Şifreli/özet | Saklama (kodda) |
|---|---|---|---|---|
| audit_events | seq, at, type, transfer_ref, actor_ref, event (JCS: seq, at, type, result, nodeId, actorRef, deviceRef, transferRef, reasonCode), prev_hash, hash | Evet (takma kimlik: tam UUID'ler) | Açık. Zincir özetli. Dosya adı, ham IP, anahtar ve belirteç yazılmaz. | Ekleme-yalnız. `audit_retention_days` (varsayılan 1095 gün) dolunca imzalı dönem kapanışıyla `<data_dir>/audit-archive/` altına taşınır (ADR 0010). |
| checkpoints | seq, head_hash, signature, key_id, created_at | Hayır | İmzalı | Süresiz. Ayrıca `<data_dir>/checkpoints/*.json` dosyalarına yazılır. |
| disposal_records | subject_kind (`transfer`/`message`), transfer_id, message_id, method, objects, bytes, verified, result, physical_method, physical_verified, created_at | Dolaylı (aktarım ya da mesaj kimliği) | Açık | `disposal_retention_days` (varsayılan ve alt sınır 1096 gün), sonra işçi siler. Kayıt silmeyle aynı işlemde yazılır; fiziksel kanıt alanları WAL kesmesinden sonra bir kez tamamlanır (göç 000800). Alt sınır kurumla doğrulanacak (Yönetmelik m.7/3). |
| audit_periods | first_seq, last_seq, last_hash, archive_sha256, signature, key_id, closed_at | Hayır | İmzalı | Ekleme-yalnız, süresiz |
| retention_permits | kind, cutoff | Hayır | Açık | Yalnız süre temizliği sırasında var olan izin satırı |
| purge_counts | class, day, count | Hayır | Açık | Günün silme sayıları; ertesi gün denetim olayına yazılıp silinir (001000) |

### Kimlik ve sertifika: sonraki göçler (000200, 000400, 000500, 000900)

| Tablo | Alanlar | Kişisel | Şifreli/özet | Saklama (kodda) |
|---|---|---|---|---|
| login_failures | username, source_hash, failures, refused, locked_until, updated_at | Evet (kullanıcı adı; kaynak yalnız özet) | Kaynak, düğüm anahtarıyla alınan HMAC özetidir; ham IP yok | Son güncellemeden 1 gün sonra, kilit bittiyse silinir. Yedeğe girmez |
| csr_enrollments | id, device_id, csr_pem, csr_fingerprint, poll_secret_hash, state, certificate_pem, chain_pem, created_at, updated_at | Evet (cihaza bağlı) | Yoklama sırrının yalnız özeti; özel anahtar yok | Süresiz |
| device_certificates | fingerprint, device_id, serial_hex, not_after, issued_at, revoked_at, issuer_fingerprint | Evet (takma kimlik) | İz özet | Süresiz (CRL için gerekir) |
| certificate_renewals | device_id, csr_fingerprint, cert_fingerprint, certificate_pem, issued_at | Evet (takma kimlik) | İz özet | Süresiz |
| ldap_state | last_sync_at, last_error_code | Hayır | Açık | Tek satır |

## 2. Dosya sistemi (edge)

| Yol | İçerik | Kişisel | Koruma | Saklama |
|---|---|---|---|---|
| `<data_dir>/queue/objects/<transfer>/<uuid>` | Şifreli parça (`ciphertext‖tag`) | İçerik kişisel veri olabilir; E2E şifreli | 0600, sunucunun ürettiği ad, istemcinin verdiği ad yol olmaz (`store.rs`) | Terminal durumda silinir. Silme `unlink` ve `fsync` ile yapılır, fiziksel yok etme değildir (F-02). |
| `<data_dir>/queue/tmp/*` | Yazım sırasında geçici parça | Aynı | 0600 | Açılışta `clear_tmp` ile silinir |
| `<data_dir>/keys/jwt.key`, `audit.key` | 32 bayt sır | Hayır (güvenlik sırrı) | 0600 | Süresiz. Bu varsayılan geliştirme içindir; üretimde denetim anahtarı veri dizini dışında olmak zorundadır (`GUIDE_AUDIT_KEY`, F-07). |
| `<data_dir>/pki/server.key`, `server.crt`, `ca.crt` | Sunucu TLS | Hayır | Anahtar 0600 | Sertifika süresince |
| Kök CA özel anahtarı | Edge'de bulunmaz; çevrimdışı CA dizinindedir (`docs/ops/install.md`) | Hayır | 0600 | Kurumun çevrimdışı ortamı |
| `/etc/guide/pki/issuing-ca.key` (`GUIDE_ISSUING_CA_KEY`) | Kısıtlı ara CA anahtarı (ADR 0005) | Hayır | 0600, üretimde veri dizini dışında olmak zorunda | Ara CA sertifikası süresince |
| `<data_dir>/audit-archive/period-*.jsonl` | Kapanan denetim dönemleri | Evet (takma kimlik) | İmzalı dönem kaydına bağlı | Kurum kararı; düğüm dışına kopyalanmalı |
| `<data_dir>/checkpoints/*.json` | İmzalı zincir başı | Hayır | 0600 | Düğüm dışına kopyalanmalı |
| `<data_dir>/clock-last-seen` | Temizliğin son gördüğü saat, açılıştan beri geçen süre ve makinenin açılış kimliği | Hayır | 0600 | Üzerine yazılır |
| `/var/lib/guide/backups/guide.sqlite.rolledback-*` | `rollback.sh --restore-pre-migration` ile kenara alınan veritabanı | Evet | Yedek anahtarıyla şifreli; şifreleme başarısızsa düz kopya kalır (çıkış 24) | 30 gün |
| `/var/lib/guide/backups/` altındaki göç öncesi yedekler | Şifreli yönetim yedeği | Evet | Yedek anahtarıyla şifreli | 30 gün; en son kayıtlı olan kalır |
| SQLite `guide.sqlite` (geliştirmede `database.sqlite`), `-wal`, `-shm` | Tüm tablolar | Evet | Dosya izinlerini kurulum belirler (`docs/ops/install.md`) | `secure_delete` ve WAL kırpma uygulanır; SD kart ve SSD'de ortam düzeyinde silme kanıtlanmaz (F-02) |

## 3. İstemci cihazı (`crates/guide-client`)

| Konum | İçerik | Kişisel | Koruma | Saklama |
|---|---|---|---|---|
| macOS Anahtar Zinciri `GUIDE/<profil>` | Cihaz özel anahtarları (Ed25519 ve RSA-3072), TLS anahtarı, yenileme belirteci | Evet | İşletim sisteminin korumalı deposu. Windows Kimlik Bilgisi Yöneticisi ve Linux gizli deposu için kod var, gerçek makinede denenmedi (F-10). | Profil silinene kadar |
| iOS Anahtar Zinciri, Android Keystore ile mühürlü kayıt | Mobil cihaz anahtarları ve yenileme belirteci | Evet | Yalnız o cihazda, yedeğe girmez (ADR 0011) | Profil silinene kadar |
| `profiles/<ad>/config.json` | Edge adresi, CA yolu, kullanıcı adı, kullanıcı ve cihaz kimliği | Evet | Dizin 0700, dosya 0600 (`docs/desktop/client.md`) | Profil ömrü |
| `profiles/<ad>/trust.json` | TOFU alıcı parmak izleri ve görünen adlar | Evet (başkalarına ait) | 0600 | Profil ömrü |
| `profiles/<ad>/journal.json` | transferId, hedef dizin, aşama, imzalı makbuz. Alım sürerken dosya adı, yolu ve özeti de **açık** durur; teslim bitince bunlar şifreli yerel depoya geçer | Evet | 0600, içerik şifresiz | Profil ömrü |
| `profiles/<ad>/peers.json` | Sohbetlerin bu cihazda sabitlenen kişileri (kullanıcı kimlikleri) | Evet (başkalarına ait) | 0600, şifresiz | Profil ömrü |
| `profiles/<ad>/cursors.json` | Sohbet başına son okunan yer | Dolaylı | 0600, şifresiz | Profil ömrü |
| `profiles/<ad>/cert-renewal` | Sertifika yenilemenin son deneme zamanı | Hayır | 0600 | Üzerine yazılır |
| `profiles/<ad>/local.enc` | Açılmış mesajlar, dosya ve kişi adları gibi yalnız yerel veriler | Evet | AES-256-GCM ile şifreli, 0600; anahtarı işletim sisteminin anahtar deposunda | Profil ömrü |
| `profiles/<ad>/local.enc.bozuk-<tarih>` | Bozulan yerel deponun kenara alınmış hali | Evet | `local.enc` ile aynı | Yerel geçmiş silinene kadar |
| Gönderici şifreli geçici alanı (`spool`) | Şifreli parçalar | İçerik | 0600 | Kuyruk onayı veya terminal durumdan sonra silinir (`remove_spool`) |
| Alınan dosya (masaüstü) | Açık içerik | Evet | Kullanıcının seçtiği dizin | Edge TTL'si bu kopyayı silmez (§6.2.5). Kullanıcının sorumluluğundadır. |
| Alınan dosya (Android) | Açık içerik, `files/received/` | Evet | Uygulamaya özel alan, yedeğe girmez | Uygulama içinden ya da çıkışta silinir |
| Alınan dosya (iOS) | Açık içerik, `Documents/Gelen` | Evet | Dosyalar uygulamasında görünür, yedeğe girmez | Dosyalar uygulamasından silinir |

## 3b. Okundu bilgisi (ADR 0003 ek, `2026_12_17_000700_read_receipts.rs`)

| Tablo / alan | Alanlar | Kişisel | Şifreli/özet | Saklama (kodda) |
|---|---|---|---|---|
| message_reads | message_id, user_id, device_id, read_at (edge zamanı) | **Evet: kimin hangi mesajı ne zaman okuduğu** (iletişim üst verisi). İçerik yok. | Açık | Mesajın TTL'si; temizlik işçisi siler. Kurum politikası kapatılınca tümü silinir. |
| users.read_receipts | Kullanıcının "okundu bilgisi gönder" tercihi (varsayılan 1) | Evet (tercih) | Açık | Hesapla birlikte (süresiz) |
| settings.read_receipts_enabled | Kurum politikası (varsayılan 1) | Hayır | Açık | Tek satır; değişiklik `admin.settings.update` olayında |

Okundu bilgisi yalnız konuşmanın şu anki üyelerine ve yalnız sayı olarak (okuyan/alıcı kullanıcı sayısı) gösterilir. Yönetici bu tabloyu panelde görmez.

## 4. Mesajlaşma (ADR 0003, `2026_12_16_000300_create_messaging_tables.rs`)

| Tablo | Alanlar | Kişisel | Şifreli/özet | Saklama (kodda) |
|---|---|---|---|---|
| conversations | id, kind (`DIRECT`/`GROUP`), title, direct_key, version, created_by, created_at, updated_at, last_message_at | **Evet: kimin kiminle yazıştığı** | Açık. Grup başlığı da **açık metindir**. | Süresiz |
| conversation_members | conversation_id, user_id, role (`OWNER`/`MEMBER`), joined_at | Evet (üyelik) | Açık | Üye çıkarılınca ya da ayrılınca satır silinir; diğerleri süresiz |
| messages | id, conversation_id, sender_user_id, sender_device_id, conversation_version, message_hash, body, size_bytes, received_at, expires_at, purged_at, purge_reason | **Evet: iletişim grafiği, boyut, zaman** | `body` E2E şifreli (en çok 262.144 karakter); diğer sütunlar açık | `body` tüm etkin cihazlar onaylayınca ya da TTL dolunca NULL olur (`message_ttl_secs`, varsayılan 30 gün) ve imha kaydı yazılır. Üst veri satırı süresiz. |
| message_deliveries | message_id, device_id, user_id, key_version, acked_at | Evet (teslim zamanı) | Açık | Süresiz |

Yönetim yedeği mesaj gövdelerini içermez. Süresiz kalan üst veri için süre **KURUM KARARI BEKLİYOR** (`retention.md`).

## 5. Sunucuya hiç gelmeyen veriler

Edge'e ulaşmayan veriler:
- Açık dosya içeriği.
- Açık dosya adı (yalnız E2E şifreli tanımda bulunur).
- Açık dosya özeti.
- DEK'in açık hali.
- Cihaz özel anahtarları.

Kanıt:
- `src/transfers/mod.rs` yalnız `ciphertext‖tag`, zarf ve makbuz kabul eder.
- `docs/crypto/protocol.md` §5–§8 bu sınırı tanımlar.
- `tests/guide/transfers.rs::create_transfer_contract_example` istek gövdesinde dosya adı olmadığını gösterir.
