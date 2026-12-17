# GUIDE veri envanteri (A9)

> **Kaynak:** `database/migrations/*.rs`, `src/transfers/store.rs`, `src/services/support.rs` ve `crates/guide-client/src/*`. Tarih 16.12.2026.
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
| failed_logins, locked_until | Kilitleme sayacı | Evet | Açık | Başarılı girişte sıfırlanır |
| admin_cert_fingerprint | Yönetici tarayıcı sertifikasının SHA-256 izi | Evet (takma kimlik) | Özet | Süresiz |
| created_at, updated_at | ms UTC | Evet | Açık | Süresiz |

### `sessions` (framework web oturumu, panel için; bugün kullanılmıyor)

| Alan | Kişisel | Not |
|---|---|---|
| id, user_id, payload, last_activity | Evet | Panel yazılınca dolacak (A5). Not: `user_id` sütunu BIGINT, `users.id` ise TEXT (UUID). A5 bu uyumsuzluğu gidermeli. |
| **ip_address**, **user_agent** | Evet | Ham IP ve tarayıcı bilgisi saklar. Kılavuz §4.3 ham IP'yi *denetim* kaydına yasaklar. Bu tablo için saklama süresi ve maskeleme kararı gerekir (`privacy-register.md` R-04). |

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
| enrollments | id, user_id, code_hash, expires_at, used_at, device_id, created_by, created_at | Evet | Kod yalnız SHA-256 özeti olarak saklanır | Süresiz (süresi geçen satır silinmez, F-06) |
| challenges | id, challenge, cert_fingerprint, expires_at, used_at, created_at | Evet (iz) | Sınama açık, tek kullanımlık | Süresiz (F-06) |
| auth_sessions | id, user_id, device_id, cert_fingerprint, refresh_hash, created_at, expires_at, rotated_at, revoked_at, revoke_reason | Evet | Yenileme belirtecinin yalnız özeti | Süresiz (F-06) |
| refresh_tokens | token_hash, session_id, created_at, used_at | Evet (oturuma bağlı) | Özet | Süresiz (F-06) |
| service_keys | id, name, key_hash, scope, cert_fingerprint, created_by, created_at, expires_at, revoked_at | Dolaylı (oluşturan yönetici) | Anahtarın yalnız özeti; anahtar bir kez gösterilir | Süresiz |
| settings | version, ttl_secs, user_quota_bytes, node_quota_bytes, allowed_cidrs, updated_by, updated_at | Dolaylı (updated_by) | Açık | Tek satır, üzerine yazılır. Geçmiş yalnız denetim olayıdır. |

### Aktarım

| Tablo | Alanlar | Kişisel | Şifreli/özet | Saklama (kodda) |
|---|---|---|---|---|
| transfers | id, sender_user_id, sender_device_id, sender_key_version, recipient_user_id, recipient_device_id, recipient_key_version, size_bytes, chunk_count, state, route, version, reason, created_at, expires_at, updated_at, terminal_at, cleanup_state | **Evet: iletişim grafiği, boyut, zaman** | Açık üst veri. **Dosya adı yok.** | Süresiz (F-06) |
| envelopes | transfer_id, envelope_hash, body, created_at, purged_at | `body` gizli tanımı (dosya adı, özetler) ve sarılmış DEK'i içerir | `body` E2E şifreli bölümler içerir. Başlık (taraf kimlikleri, boyut) açıktır. | `body` temizlikte NULL yapılır. Özet satırı süresiz kalır. WAL kalıntısı için bkz. F-02. |
| chunks | transfer_id, idx, cipher_len, cipher_hash, object_key, verified, created_at | Dolaylı | Parça içeriği diskte E2E şifreli. Tabloda yalnız özet ve uzunluk var. | Temizlikte satırlar silinir (`cleanup.rs:130`). |
| reservations | transfer_id, user_id, bytes, created_at, released_at | Evet | Açık | Serbest bırakılır, satır silinmez. |
| leases | id, transfer_id, kind, device_id, transfer_version, expires_at, active, created_at | Evet | Açık | Pasifleştirilir, satır kalır. |
| receipts | transfer_id, envelope_hash, recipient_device_id, key_version, receipt, received_at | Evet (teslim kanıtı) | İmzalı makbuz. Açık dosya özeti veya sarılmış anahtar içermez. | Süresiz (teslim kanıtı) |
| idempotency | actor, operation, idem_key, request_hash, status, response, transfer_id, created_at | Evet (`actor` = user:device) | `response` aktarım görünümünü açık JSON olarak saklar | Aktarımın temizliğinde silinir (`cleanup.rs:132`). |
| outbox | id, kind, transfer_id, payload, state, attempts, last_error, created_at, updated_at, done_at | Dolaylı (payload'da cihaz kimlikleri) | Açık | Süresiz (F-06) |

### Denetim ve imha

| Tablo | Alanlar | Kişisel | Şifreli/özet | Saklama (kodda) |
|---|---|---|---|---|
| audit_events | seq, at, type, transfer_ref, actor_ref, event (JCS: seq, at, type, result, nodeId, actorRef, deviceRef, transferRef, reasonCode), prev_hash, hash | Evet (takma kimlik: tam UUID'ler) | Açık. Zincir özetli. Dosya adı, ham IP, anahtar ve belirteç yazılmaz. | Ekleme-yalnız, süresiz. Dönem kapatma yok (F-06, F-07). |
| checkpoints | seq, head_hash, signature, key_id, created_at | Hayır | İmzalı | Süresiz. Ayrıca `<data_dir>/checkpoints/*.json` dosyalarına yazılır. |
| disposal_records | transfer_id, method, objects, bytes, verified, result, created_at | Dolaylı (aktarım kimliği) | Açık | Süresiz. Kurumla doğrulanacak alt sınır en az 3 yıl (Yönetmelik m.7/3). |

## 2. Dosya sistemi (edge)

| Yol | İçerik | Kişisel | Koruma | Saklama |
|---|---|---|---|---|
| `<data_dir>/queue/objects/<transfer>/<uuid>` | Şifreli parça (`ciphertext‖tag`) | İçerik kişisel veri olabilir; E2E şifreli | 0600, sunucunun ürettiği ad, istemcinin verdiği ad yol olmaz (`store.rs`) | Terminal durumda silinir. Silme `unlink` ve `fsync` ile yapılır, fiziksel yok etme değildir (F-02). |
| `<data_dir>/queue/tmp/*` | Yazım sırasında geçici parça | Aynı | 0600 | Açılışta `clear_tmp` ile silinir |
| `<data_dir>/keys/jwt.key`, `audit.key` | 32 bayt sır | Hayır (güvenlik sırrı) | 0600 | Süresiz. Aynı dizinde (F-07). |
| `<data_dir>/pki/server.key`, `server.crt`, `ca.crt` | Sunucu TLS | Hayır | Anahtar 0600 | Sertifika süresince |
| `storage/ca/ca.key` (varsayılan) | CA özel anahtarı | Hayır | 0600 | Edge dışında olmalı (F-09) |
| `<data_dir>/checkpoints/*.json` | İmzalı zincir başı | Hayır | 0600 | Düğüm dışına kopyalanmalı |
| SQLite `database.sqlite`, `-wal`, `-shm` | Tüm tablolar | Evet | Dosya izinleri işletimde belirlenecek (A7) | WAL'da silinmiş sayfa kalıntısı olabilir (F-02) |

## 3. İstemci cihazı (`crates/guide-client`)

| Konum | İçerik | Kişisel | Koruma | Saklama |
|---|---|---|---|---|
| macOS Anahtar Zinciri `GUIDE/<profil>` | Cihaz özel anahtarları (Ed25519 ve RSA-3072), TLS anahtarı, yenileme belirteci | Evet | İşletim sisteminin korumalı deposu. Diğer platformlarda yok (F-10). | Profil silinene kadar |
| `profiles/<ad>/config.json` | Edge adresi, CA yolu, kullanıcı adı, kullanıcı ve cihaz kimliği | Evet | Dizin 0700, dosya 0600 (`docs/desktop/client.md`) | Profil ömrü |
| `profiles/<ad>/trust.json` | TOFU alıcı parmak izleri ve görünen adlar | Evet (başkalarına ait) | 0600 | Profil ömrü |
| `profiles/<ad>/journal.json` | transferId, hedef dizin, aşama, imzalı makbuz | Evet | 0600 | Silme kuralı belgelenmemiş (A6) |
| Gönderici şifreli geçici alanı (`spool`) | Şifreli parçalar | İçerik | 0600 | Kuyruk onayı veya terminal durumdan sonra silinir (`remove_spool`) |
| Alınan dosya | Açık içerik | Evet | Kullanıcının seçtiği dizin | Edge TTL'si bu kopyayı silmez (§6.2.5). Kullanıcının sorumluluğundadır. |

## 3b. Okundu bilgisi (ADR 0003 ek, `2026_12_17_000700_read_receipts.rs`)

| Tablo / alan | Alanlar | Kişisel | Şifreli/özet | Saklama (kodda) |
|---|---|---|---|---|
| message_reads | message_id, user_id, device_id, read_at (edge zamanı) | **Evet: kimin hangi mesajı ne zaman okuduğu** (iletişim üst verisi). İçerik yok. | Açık | Mesajın TTL'si; temizlik işçisi siler. Kurum politikası kapatılınca tümü silinir. |
| users.read_receipts | Kullanıcının "okundu bilgisi gönder" tercihi (varsayılan 1) | Evet (tercih) | Açık | Hesapla birlikte (süresiz) |
| settings.read_receipts_enabled | Kurum politikası (varsayılan 1) | Hayır | Açık | Tek satır; değişiklik `admin.settings.update` olayında |

Okundu bilgisi yalnız konuşmanın şu anki üyelerine ve yalnız sayı olarak (okuyan/alıcı kullanıcı sayısı) gösterilir. Yönetici bu tabloyu panelde görmez.

## 4. Mesajlaşma (ADR 0003): PLANLI, tablo yok

Sunucuda mesaj tablosu yok. Yalnız kripto formatı tanımlı: `crates/guide-crypto/src/message.rs`. ADR'ye göre edge'de saklanması planlanan veriler:

- Konuşma türü ve üyeleri.
- Grup başlığı (**açık metin**).
- Üyelik sürümü.
- Mühürlü mesaj: alıcı cihaz listesi, sarılmış anahtarlar, şifreli içerik.
- Cihaz başına teslim durumu.

Gerçekleştiğinde bu bölüm göçten yeniden üretilmelidir (A2).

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
