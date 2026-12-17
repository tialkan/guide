# GUIDE mimarisi

> **Kaynak:** kılavuz §3, ADR 0001–0003 ve kaynak kod (16.12.2026).
>
> **Durum etiketleri:**
> - **UYGULANDI:** kodda var, testi kaynakta bulunuyor.
> - **KISMİ:** kodda bir bölümü var.
> - **PLANLI:** kodda yok.
>
> Testlerin geçtiği bilgisi A0 koşusundan gelir. A9 testleri yeniden çalıştırmadı.

## 1. Bileşenler

| Bileşen | Yol | Görev | Durum |
|---|---|---|---|
| Edge sunucusu (`guide`) | `src/` | Laravel for Rust 0.3 (Tokio + Axum) uygulaması. Kimlik, cihaz dizini, yetki, aktarım durum makinesi, kalıcı kuyruk, temizlik işçisi, WebSocket sinyali, denetim. | UYGULANDI (yerel) |
| TLS dinleyicisi | `src/edge.rs`, `src/console/serve.rs` | Uygulama içinde rustls ile TLS 1.3. İstemci sertifikası el sıkışmada isteğe bağlı, uygulamada zorunlu. Sertifika izi ve IP isteğe sunucu tarafından eklenir (ADR 0002). | UYGULANDI. SIGTERM yok (F-03). |
| PKI | `crates/guide-pki` | Laboratuvar CA, sunucu ve cihaz sertifikası, TLS yapılandırmaları | UYGULANDI. CRL yok (F-09). |
| Sözleşmeler | `crates/guide-contracts` | API ve olay tipleri, sabitler | KISMİ. OpenAPI/JSON şema üretimi yok. Bazı tipler kök crate'te (F-24). |
| Kripto | `crates/guide-crypto` | Zarf, parça, makbuz, denetim özeti, `guide.message.v1` | UYGULANDI. Bağımsız inceleme yok. |
| İstemci kütüphanesi ve CLI | `crates/guide-client` | Profil, anahtar deposu (macOS), TLS, gönderme (spool), alma (doğrula → atomik yayın), makbuz, günlük, TOFU | KISMİ. Uçtan uca test `#[ignore]`. Windows/Linux anahtar deposu yok. |
| P2P (WebRTC) | `crates/guide-client/src/transport.rs` | Doğrudan veri kanalı | PLANLI (yalnız arayüz) |
| Yönetim paneli | `src/routes/web.rs`, `resources/views` | MiniJinja ile sunucu tarafında üretilen panel | PLANLI. Rotalar boş. Tasarım önizlemesi var: `docs/design/panel-onizleme.html`. |
| Masaüstü uygulaması | `crates/guide-desktop` | Rust grafik arayüzü | PLANLI |
| Mesajlaşma sunucusu | — | Konuşma, üyelik, mühürlü mesaj kuyruğu (ADR 0003) | PLANLI |
| SQLite | `storage/app/database.sqlite` (geliştirme) | WAL, `synchronous=full`, `busy_timeout=5000`, `foreign_keys=ON` | UYGULANDI |
| Şifreli kuyruk | `<data_dir>/queue/objects` | Parça başına bir dosya, 0600 | UYGULANDI |

## 2. Güven sınırları

Kısaltmalar B1–B10, `docs/security/threat-model.md` içindeki sınırlarla aynıdır.

```mermaid
flowchart LR
    subgraph U1["Gönderen cihaz (B1)"]
        S_UI["Masaüstü arayüzü (PLANLI)"]
        S_LIB["guide-client<br/>şifreleme + spool"]
        S_KS[("Anahtar Zinciri<br/>Ed25519 + RSA + TLS anahtarı")]
        S_UI --> S_LIB --> S_KS
    end
    subgraph U2["Alıcı cihaz (B1)"]
        R_LIB["guide-client<br/>doğrula + atomik yayın + makbuz"]
        R_KS[("Anahtar Zinciri")]
        R_LIB --> R_KS
    end
    subgraph ADM["Yönetici tarayıcısı (B4)"]
        A_UI["Panel (PLANLI)<br/>yönetici sertifikası"]
    end
    subgraph LAN["Kurum LAN (B2): TLS 1.3 + mTLS + CIDR"]
        direction TB
        subgraph EDGE["Pi 5 / GUIDE Edge (güvenilen: yetki ve dizin; içerik görmez)"]
            API["HTTP API /api/v1"]
            WS["WebSocket /api/v1/ws<br/>sinyal + ipucu"]
            DIR["Cihaz anahtar dizini (B3)"]
            SM["Aktarım durum makinesi"]
            AUD["Denetim zinciri (B7)"]
            CLN["Temizlik işçisi 30 sn"]
            DB[("SQLite WAL")]
            Q[("Şifreli kuyruk (B5)<br/>queue/objects")]
            KEYS[("keys/jwt.key<br/>keys/audit.key")]
            API --> SM --> DB
            API --> DIR --> DB
            SM --> Q
            SM --> AUD --> DB
            AUD -.imza.-> KEYS
            CLN --> Q
            CLN --> DB
        end
    end
    CA[("CA özel anahtarı (B10)<br/>edge dışında olmalı, F-09")]
    OFF[("Düğüm dışı kontrol noktaları<br/>(operatör kopyalar)")]
    BK[("Yönetim yedeği (B6)<br/>kuyruk hariç, PLANLI")]

    S_LIB -- "HTTPS: zarf, şifreli parça" --> API
    R_LIB -- "HTTPS: zarf, kiralı parça, makbuz" --> API
    S_LIB <-- "WSS" --> WS
    R_LIB <-- "WSS" --> WS
    A_UI -- "HTTPS (yönetici sertifikası)" --> API
    S_LIB <-. "WebRTC DataChannel (B8, PLANLI)" .-> R_LIB
    CA -. "CSR imzası (çevrimdışı)" .-> U1
    CA -. "CSR imzası" .-> U2
    AUD -. "checkpoints/*.json" .-> OFF
    DB -. "PLANLI" .-> BK
```

## 3. Kontrol düzlemi ve veri düzlemi

| Düzlem | İçerik | Taşıyan | Edge'in gördüğü |
|---|---|---|---|
| Kontrol | Kayıt (`/devices/challenge`, `/devices/enroll`), oturum (`/auth/*`), dizin, aktarım oluşturma, rota, kira, commit, makbuz, iptal ve ret, yönetim uçları, sağlık ve ölçüm | HTTPS `/api/v1` (TLS 1.3, mTLS) | Taraflar, cihazlar, boyut, parça sayısı, durum, zaman, makbuz. Dosya adı yok. |
| Sinyal ve ipucu | `presence.ready`, `rtc.offer/answer/ice/failed` (yalnız iki taraf arasında aktarılır); `transfer.available/changed`, `session.revoked`, `policy.changed` | WSS `/api/v1/ws`, aynı TLS portu | RTC yükü (SDP/ICE), denetime yazılmaz. Dosya parçası bu kanaldan gitmez. |
| Veri: kuyruk ve TCP yedeği | `PUT/GET /transfers/{id}/chunks/{n}`: `ciphertext‖tag` | HTTPS | Yalnız şifreli bayt ve özet |
| Veri: doğrudan (PLANLI) | Aynı şifreli parçalar | WebRTC DataChannel (DTLS/SCTP) | Hiçbir parça. Yalnız kira ve durum. |

**Teslim kuralı.** "Teslim edildi" (DELIVERED) yalnız alıcının imzaladığı `guide.receipt.v1` makbuzu edge tarafından doğrulandıktan sonra yazılır (`post_receipt`). Alıcı bu makbuzu dosyayı diske yazıp tüm özetleri doğruladıktan sonra üretir (`crates/guide-client/src/recv.rs`).

## 4. Kod düzeyinde akış

1. **Oluşturma.** `POST /transfers` → `transfers::create`. Gönderen kimliği oturumdan alınır. Alıcı etkin olmalı ve anahtar sürümü eşleşmeli. TTL burada sabitlenir.
2. **Zarf.** `PUT /transfers/{id}/envelope` → `put_envelope`. Başlık rezervasyonla eşleşmeli, imza doğrulanmalı. Zarf bir kez sabitlenir. Rota P2P ya da STORE seçilir.
3. **Yükleme ve onay.** `PUT …/chunks/{n}` → `put_chunk`. Uzunluk ve özet zarfla karşılaştırılır. Parça önce geçici dosyaya yazılır, sonra `fsync` ve atomik taşıma yapılır. Ardından `commit` → QUEUED ve `transfer.available` bildirimi.
4. **İndirme.** `POST …/lease` (download) → DOWNLOADING. `GET …/chunks/{n}` yalnız kiralı hedef cihaza açıktır. Okunan parça yeniden özetlenir.
5. **Makbuz ve temizlik.** `POST …/receipt` → DELIVERED. Ardından `outbox cleanup` → `cleanup::dispose`: nesneler silinir, zarf gövdesi NULL yapılır, `disposal_records` yazılır.
6. **Açılış.** `serve` her açılışta `cleanup::reconcile` çalıştırır: geçici ve yetim dosyalar, kayıp parçalar, kiralar ve yarım işler uzlaştırılır.
