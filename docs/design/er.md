# Veri modeli (ER) ve veri sözlüğü

> **Kaynak:** `database/migrations/0001_01_01_000000_create_users_table.rs` ve `2026_12_16_000100_create_guide_tables.rs`. Diyagram bu iki göçü gösterir (16.12.2026). Sonraki göçlerin eklediği tablo ve sütunlar aşağıda "Sonraki göçler" bölümündedir.
>
> **Kapsam dışı tablolar:**
> - `cache` ve `jobs` göçleri framework makrolarıyla (`laravel::cache::tables!()`, `laravel::queue::tables!()`) oluşturulur ve GUIDE tarafından kullanılmaz.
> - Mesajlaşma tabloları (ADR 0003) diyagrama alınmadı; "Sonraki göçler" bölümünde listelidir.
>
> **Gösterim kuralları:**
> - Zamanlar Unix milisaniye (`INTEGER`, UTC). API'de ISO 8601 olarak gösterilir.
> - Kimlikler UUID metnidir.
> - Göçte tanımlı yabancı anahtarlar düz çizgiyle gösterilir.
> - Yalnız mantıksal ilişkiler (göçte `REFERENCES` yok) diyagramda ayrıca "mantıksal" etiketi taşır.

```mermaid
erDiagram
    users ||--o{ devices : "user_id"
    users ||--o{ enrollments : "user_id"
    users ||--o{ auth_sessions : "user_id"
    devices ||--o{ device_keys : "device_id"
    devices ||--o{ auth_sessions : "device_id (yönetici tarayıcısında NULL)"
    auth_sessions ||--o{ refresh_tokens : "session_id"
    users ||--o{ transfers : "sender_user_id / recipient_user_id"
    devices ||--o{ transfers : "sender_device_id / recipient_device_id"
    transfers ||--o| envelopes : "transfer_id"
    transfers ||--o{ chunks : "transfer_id"
    transfers ||--o| reservations : "transfer_id"
    transfers ||--o{ leases : "transfer_id"
    transfers ||--o| receipts : "transfer_id"
    transfers ||--o{ outbox : "transfer_id (mantıksal)"
    transfers ||--o{ idempotency : "transfer_id (mantıksal)"
    transfers ||--o{ disposal_records : "transfer_id (mantıksal)"
    audit_events ||--o{ checkpoints : "seq (mantıksal)"

    users {
        TEXT id PK
        TEXT username UK
        TEXT display_name
        TEXT password_hash
        TEXT roles
        TEXT status
        INTEGER failed_logins
        INTEGER locked_until
        TEXT admin_cert_fingerprint UK
        INTEGER created_at
        INTEGER updated_at
    }
    sessions {
        TEXT id PK
        BIGINT user_id
        TEXT ip_address
        TEXT user_agent
        TEXT payload
        TIMESTAMP last_activity
    }
    devices {
        TEXT id PK
        TEXT user_id FK
        TEXT name
        TEXT status
        TEXT cert_fingerprint UK
        INTEGER current_key_version
        INTEGER created_at
        INTEGER approved_at
        TEXT approved_by
        INTEGER revoked_at
    }
    device_keys {
        TEXT device_id PK
        INTEGER version PK
        TEXT sign_public_key
        TEXT wrap_public_key
        TEXT fingerprint
        INTEGER created_at
        INTEGER approved_at
        INTEGER revoked_at
    }
    enrollments {
        TEXT id PK
        TEXT user_id FK
        TEXT code_hash UK
        INTEGER expires_at
        INTEGER used_at
        TEXT device_id
        TEXT created_by
        INTEGER created_at
    }
    challenges {
        TEXT id PK
        TEXT challenge
        TEXT cert_fingerprint
        INTEGER expires_at
        INTEGER used_at
        INTEGER created_at
    }
    auth_sessions {
        TEXT id PK
        TEXT user_id FK
        TEXT device_id FK
        TEXT cert_fingerprint
        TEXT refresh_hash UK
        INTEGER created_at
        INTEGER expires_at
        INTEGER rotated_at
        INTEGER revoked_at
        TEXT revoke_reason
    }
    refresh_tokens {
        TEXT token_hash PK
        TEXT session_id FK
        INTEGER created_at
        INTEGER used_at
    }
    service_keys {
        TEXT id PK
        TEXT name
        TEXT key_hash UK
        TEXT scope
        TEXT cert_fingerprint
        TEXT created_by
        INTEGER created_at
        INTEGER expires_at
        INTEGER revoked_at
    }
    settings {
        INTEGER id PK
        INTEGER version
        INTEGER ttl_secs
        INTEGER user_quota_bytes
        INTEGER node_quota_bytes
        TEXT allowed_cidrs
        TEXT updated_by
        INTEGER updated_at
    }
    transfers {
        TEXT id PK
        TEXT sender_user_id FK
        TEXT sender_device_id FK
        INTEGER sender_key_version
        TEXT recipient_user_id FK
        TEXT recipient_device_id FK
        INTEGER recipient_key_version
        INTEGER size_bytes
        INTEGER chunk_count
        TEXT state
        TEXT route
        INTEGER version
        TEXT reason
        INTEGER created_at
        INTEGER expires_at
        INTEGER updated_at
        INTEGER terminal_at
        TEXT cleanup_state
    }
    envelopes {
        TEXT transfer_id PK
        TEXT envelope_hash
        TEXT body
        INTEGER created_at
        INTEGER purged_at
    }
    chunks {
        TEXT transfer_id FK
        INTEGER idx
        INTEGER cipher_len
        TEXT cipher_hash
        TEXT object_key UK
        INTEGER verified
        INTEGER created_at
    }
    reservations {
        TEXT transfer_id PK
        TEXT user_id
        INTEGER bytes
        INTEGER created_at
        INTEGER released_at
    }
    leases {
        TEXT id PK
        TEXT transfer_id FK
        TEXT kind
        TEXT device_id
        INTEGER transfer_version
        INTEGER expires_at
        INTEGER active
        INTEGER created_at
    }
    receipts {
        TEXT transfer_id PK
        TEXT envelope_hash
        TEXT recipient_device_id
        INTEGER key_version
        TEXT receipt
        INTEGER received_at
    }
    idempotency {
        TEXT actor
        TEXT operation
        TEXT idem_key
        TEXT request_hash
        INTEGER status
        TEXT response
        TEXT transfer_id
        INTEGER created_at
    }
    outbox {
        INTEGER id PK
        TEXT kind
        TEXT transfer_id
        TEXT payload
        TEXT state
        INTEGER attempts
        TEXT last_error
        INTEGER created_at
        INTEGER updated_at
        INTEGER done_at
    }
    audit_events {
        INTEGER seq PK
        INTEGER at
        TEXT type
        TEXT transfer_ref
        TEXT actor_ref
        TEXT event
        TEXT prev_hash
        TEXT hash
    }
    checkpoints {
        INTEGER id PK
        INTEGER seq
        TEXT head_hash
        TEXT signature
        TEXT key_id
        INTEGER created_at
    }
    disposal_records {
        INTEGER id PK
        TEXT transfer_id
        TEXT method
        INTEGER objects
        INTEGER bytes
        INTEGER verified
        TEXT result
        INTEGER created_at
    }
```

## Sonraki göçler (000200'den 001000'e)

| Göç | Değişiklik |
|---|---|
| `2026_12_16_000200_harden_edge.rs` | Yeni tablo `login_failures` (PK `username, source_hash`). `transfers.direct_at`, `settings.message_ttl_secs`. `disposal_records` yeniden kuruldu: `subject_kind`, `message_id`, `physical_method`, `physical_verified` eklendi; `transfer_id` ve `message_id` alanlarından tam biri doludur. |
| `2026_12_16_000300_create_messaging_tables.rs` | `conversations`, `conversation_members`, `messages`, `message_deliveries`. |
| `2026_12_16_000400_issuing_ca_and_ldap.rs` | `csr_enrollments`, `device_certificates`, `ldap_state`. `users.auth_source`, `users.ldap_dn`, `users.ldap_guid`. |
| `2026_12_17_000500_certificate_renewals.rs` | `certificate_renewals` (PK `device_id, csr_fingerprint`). |
| `2026_12_17_000600_retention_and_p2p_policy.rs` | `audit_periods`, `retention_permits`. `settings`: `p2p_cidrs`, `p2p_allow_mdns`, `audit_retention_days`, `disposal_retention_days`, `receipt_retention_days`, `directory_scope`. `users.directory_group`. |
| `2026_12_17_000700_read_receipts.rs` | `message_reads` (PK `message_id, user_id`). `settings.read_receipts_enabled`, `users.read_receipts`. |
| `2026_12_23_000800_transfer_user_index_and_disposal_evidence.rs` | `transfers` için gönderen ve alıcı kullanıcı indeksleri. `disposal_records` satırı silmeyle aynı işlemde yazılır; fiziksel kanıt alanları sonradan bir kez doldurulabilir, diğer değişiklikler reddedilir. |
| `2026_12_28_000900_ldap_disable_source.rs` | `users.disabled_by` (`'ldap'`: hesabı dizin kapattı), `users.admin_cert_not_after`, `device_certificates.issuer_fingerprint`, `login_failures.refused`. |
| `2026_12_28_001000_cleanup_indexes.rs` | Yeni tablo `purge_counts` (PK `class`; `day`, `count`). Temizlik ve kota sorguları için indeksler. `settings.disposal_retention_days` en az 1096 yapılır. |

Mesajlaşma ilişkileri: `conversations` 1–n `conversation_members` ve `messages`; `messages` 1–n `message_deliveries` ve `message_reads`. Alanların anlamı ve saklama süreleri: `docs/security/data-inventory.md`.

## Kısıtlar ve indeksler

| Tablo | Kısıt veya indeks | Anlamı |
|---|---|---|
| users | `status IN ('ACTIVE','LOCKED','DISABLED')`, `username UNIQUE`, `admin_cert_fingerprint UNIQUE` | |
| devices | `status IN ('PENDING','ACTIVE','REVOKED')`, `cert_fingerprint UNIQUE`, indeks `(user_id, status)` | Bir sertifika tek cihaza bağlanır |
| device_keys | PK `(device_id, version)` | Sürümlü anahtar. Özel anahtar sütunu yok. |
| enrollments | `code_hash UNIQUE` | Kod yalnız özet olarak saklanır |
| challenges | indeks `(cert_fingerprint, created_at)` | Hız sınırı sorgusu için |
| auth_sessions | `refresh_hash UNIQUE`, indeks `(user_id, revoked_at)` | |
| service_keys | `key_hash UNIQUE`, `scope IN ('metrics:read')` | |
| settings | `id = 1` | Tek satır. Göç varsayılanları: TTL 86400 sn, kullanıcı kotası 5 GB, düğüm kotası 50 GB, CIDR `[]` |
| transfers | indeksler `(recipient_device_id, state, expires_at)`, `(state, expires_at)`, `(sender_device_id, state)` | Kılavuz §6.2'deki alıcı+durum+süre ve durum+süre indeksleri |
| chunks | `UNIQUE (transfer_id, idx)`, `object_key UNIQUE` | Aynı sıra tek parça |
| leases | `kind IN ('direct','download')`. Kısmi benzersiz indeks `leases_one_active (transfer_id, device_id) WHERE active = 1` | Transfer ve cihaz başına tek etkin kira (kılavuzdan sapma, F-12, ADR 0004) |
| receipts | PK `transfer_id` | Transfer başına tek makbuz |
| idempotency | `UNIQUE (actor, operation, idem_key)` | |
| outbox | `kind IN ('cleanup','notify')`, `state IN ('PENDING','RUNNING','DONE','RETRY')`, indeks `(state, kind)` | |
| audit_events | Tetikleyiciler `audit_events_no_update` ve `audit_events_no_delete` (`RAISE(ABORT)`), indeks `(type, at)` | Ekleme-yalnız. Silme yalnız kapanmış denetim dönemi için geçer (000600). |
| checkpoints, audit_periods | Güncelleme ve silme tetikleyicileri (`RAISE(ABORT)`) | Ekleme-yalnız |
| disposal_records, receipts | Güncelleme tetikleyicisi; silme yalnız `retention_permits` içindeki süre sınırından eski satırlar için | Süresi dolmadan silinemez |
| conversations | `kind IN ('DIRECT','GROUP')`, `direct_key UNIQUE` | Aynı iki kişi için tek kişisel konuşma |
| messages | `length(body) <= 262144`, indeksler `(conversation_id, received_at, id)`, `(purged_at, expires_at)` | |

## Veri sözlüğü

| Alan | Tablo | Açıklama |
|---|---|---|
| `roles` | users | JSON dizi: `"USER"`, `"ADMIN"`. `"SERVICE"` insan hesabına verilemez (`valid_roles`). |
| `admin_cert_fingerprint` | users | Yönetici tarayıcı sertifikasının SHA-256 izi (base64url, 43 karakter). Cihazsız yönetici girişi buna bağlıdır. |
| `cert_fingerprint` | devices, auth_sessions, challenges, service_keys | TLS istemci sertifikası (DER) SHA-256, base64url |
| `current_key_version` | devices | Yeni aktarımların kullanacağı anahtar sürümü. Yenileme: `POST /devices/me/keys` (F-22). |
| `fingerprint` | device_keys | `b64(SHA-256(signPub32 ‖ wrapSpkiDer))`, kriptografik anahtar parmak izi (`docs/crypto/protocol.md` §2) |
| `sign_public_key`, `wrap_public_key` | device_keys | Ed25519 32 bayt ve RSA-3072 SPKI DER, base64url |
| `code_hash` | enrollments | `SHA-256(büyük harfli kod)`. Kod 12 karakter, 31 harfli alfabeden. |
| `refresh_hash`, `token_hash` | auth_sessions, refresh_tokens | `SHA-256("grt_…")` |
| `key_hash` | service_keys | `SHA-256("gsk_…")` |
| `allowed_cidrs` | settings | JSON dizi. Boş dizi yalnız yerleşik özel ağ aralıklarına izin verir (F-05, ADR 0006). |
| `state` | transfers | `PREPARING, NEGOTIATING, DIRECT, UPLOADING, QUEUED, DOWNLOADING, DELIVERED, EXPIRED, CANCELLED, REJECTED, FAILED` |
| `route` | transfers | `NONE, P2P, TCP, STORE` |
| `version` | transfers | Her geçişte +1. Koşullu yazım için kullanılır. |
| `reason` | transfers | Gerekçe kodu, ör. `RECIPIENT_OFFLINE`, `CONNECT_FAILED`, `TTL_EXPIRED`, `RECEIPT`, `DEVICE_REVOKED`, `USER_LOCKED`, `CHUNK_LOST`, `LEASE_EXPIRED`, `NO_CAPACITY`, `RESTORED_WITHOUT_DATA` |
| `cleanup_state` | transfers | `NONE, PENDING, RUNNING, DONE` |
| `body` | envelopes | İmzalı zarf JSON'u (başlık, sarılmış DEK, şifreli tanım, şifreli özetler). Temizlikte NULL yapılır. |
| `object_key` | chunks | `<transferId>/<uuid>`. Sunucu üretir, yalnız onaltılık karakter ve tire içerir. |
| `cipher_len`, `cipher_hash` | chunks | Açık uzunluk + 16. `SHA-256(ciphertext‖tag)`. |
| `bytes` | reservations | Şifreli toplam (`size + 16 × parça`) |
| `kind` | leases | `direct` (P2P izni) veya `download` (indirme kirası), 15 sn |
| `receipt` | receipts | İmzalı `guide.receipt.v1` JSON'u |
| `actor` | idempotency | `<userId>:<deviceId>` |
| `response` | idempotency | İlk yanıtın JSON'u. Tekrarda aynen döner. |
| `event` | audit_events | JCS olay gövdesi: `seq, at, type, result, nodeId`, isteğe bağlı `actorRef, deviceRef, transferRef, reasonCode` |
| `prev_hash`, `hash` | audit_events | `hn = SHA-256(h(n-1) ‖ UTF8(JCS(event)))`, base64url |
| `signature`, `key_id` | checkpoints | Ed25519 imzası `JCS({kind:"guide.audit.checkpoint.v1",seq,headHash})` üzerinde. `key_id` denetim açık anahtarıdır. |
| `method`, `verified`, `result` | disposal_records | İmha yöntemi metni. Doğrulama bayrağı mantıksal silmeyi gösterir, fiziksel silmeyi değil (F-02). |
