# Aktarım durum makinesi

> Kaynak: kılavuz §6.1 ve `src/transfers/mod.rs`, `src/transfers/cleanup.rs`, `src/services/identity.rs`. Tarih 16.12.2026.
>
> Durum, rota ve temizlik ayrı alanlarda tutulur: `transfers.state`, `transfers.route`, `transfers.cleanup_state`.
>
> Her geçiş `transition()` (`src/transfers/mod.rs:76`) üzerinden şöyle yazılır:
> - koşullu `UPDATE … WHERE version = ?`,
> - aynı işlemde denetim olayı (`transfer.<durum>`),
> - bildirim (`outbox`).
>
> Terminal durumda ek olarak etkin kiralar kapatılır ve temizlik işi (`outbox kind='cleanup'`) sıraya alınır.

## 1. Kılavuz tablosu (§6.1) ve koddaki karşılığı

| Mevcut | Olay | Sonraki | Zorunlu yan etki | Kod (fonksiyon, gerekçe kodu) | Test |
|---|---|---|---|---|---|
| Yok | Geçerli oluşturma | PREPARING | Kimlik, anahtar sürümleri, TTL ve sürüm sabitlenir | `create` (`mod.rs:255`). TTL oluşturma anında `settings.ttl_secs` ile sabitlenir. | `tests/guide/transfers.rs::create_transfer_contract_example` |
| PREPARING | Zarf geçerli, alıcı çevrimiçi | NEGOTIATING | Teklif ve sinyal izni | `put_envelope` (`mod.rs:336`), rota P2P. Çevrimiçi = `signaling::hub().is_online`. | `::online_route_signaling_and_fallback` |
| PREPARING | Zarf geçerli, alıcı çevrimdışı | UPLOADING | Kapasite ayrılır, rota STORE | `put_envelope` → `reserve`. Sebep `RECIPIENT_OFFLINE`. | `::offline_store_delivery_survives_restart_and_is_cleaned` |
| NEGOTIATING | Veri kanalı açıldı, alıcı hazır | DIRECT | Rota P2P, etkin izin | `change_route` (`mod.rs:463`), `DIRECT_READY` | `::direct_route_delivery_without_edge_chunks` |
| NEGOTIATING / DIRECT | Bağlantı yok, kesildi veya ilerleme yok | UPLOADING | Sinyal oturumu kapanır, sürüm artar, rota TCP | `change_route`: `CONNECT_FAILED` veya `PROGRESS_TIMEOUT`. `direct` kiralar kapatılır. | `::online_route_signaling_and_fallback` |
| NEGOTIATING | (Ek) Gönderen alıcıyı çevrimdışı bildirir | UPLOADING | Rota STORE | `change_route`: `RECIPIENT_OFFLINE`, yalnız gönderen | — |
| UPLOADING | Tüm parçalar doğrulandı ve yazıldı | QUEUED | Dayanıklı kuyruk onayı | `commit` (`mod.rs:677`). Eksik sıra varsa 409 `chunks_missing`. | `::offline_store_delivery_survives_restart_and_is_cleaned` |
| QUEUED | Hedef cihaz teslimi kabul etti | DOWNLOADING | Tek süreli indirme kirası | `lease` (`mod.rs:496`), `kind=download` | `::concurrent_leases_and_cancel_receipt_race` |
| DOWNLOADING | Kira doldu | QUEUED | İkinci eşzamanlı indirme engellenir | `lease` içinde veya `cleanup::release_dead_leases`. Sebep `LEASE_EXPIRED`. | `::receipt_after_lapsed_lease_is_accepted` |
| DIRECT / DOWNLOADING | Geçerli imzalı makbuz | DELIVERED | Makbuz ve denetim yazılır, erişim kapanır, temizlik sıralanır | `post_receipt` (`mod.rs:726`). Sebep `RECEIPT`. | `::offline_store_delivery_survives_restart_and_is_cleaned`, `::direct_route_delivery_without_edge_chunks` |
| Her açık durum | Süre doldu | EXPIRED | Sebep yazılır, izinler iptal edilir, temizlik sıralanır | `settle` (`mod.rs:117`) her okumada çağrılır. Ayrıca `cleanup::expire_due`. Sebep `TTL_EXPIRED`. | `::ttl_boundary_with_injected_clock` |
| Her açık durum | Gönderen iptali | CANCELLED | Aynı | `cancel(.., Party::Sender)`, `SENDER_CANCELLED` | `::concurrent_leases_and_cancel_receipt_race` |
| Her açık durum | Alıcının açık reddi | REJECTED | Aynı | `cancel(.., Party::Recipient)`, `RECIPIENT_REJECTED` | — (doğrudan test görülmedi) |
| Her açık durum | Kalıcı hata | FAILED | Aynı | `fail_open_for_device` (cihaz iptali, `DEVICE_REVOKED`). `cleanup::reconcile` (QUEUED/DOWNLOADING'de kayıp parça, `CHUNK_LOST`). | `::startup_reconciliation_health_and_dashboard` (CHUNK_LOST) |

## 2. Kılavuzdan sapmalar (findings)

- **F-11: makbuz durum koruması (kod okuması, çalıştırılmadı).** `post_receipt` açık her durumda çalışır. Tek koşul, o cihaza daha önce herhangi bir kira verilmiş olmasıdır.
  - QUEUED (indirme kirası düşmüş) ve UPLOADING (rota değişmiş) durumlarından kabul, §6.1 "Yarışlar" maddesinin kapsamındadır.
  - Sapma yalnız şu durumdur: DIRECT'e hiç geçmemiş bir aktarımda, NEGOTIATING sırasında alınmış `direct` kirasına dayanan makbuz kabul edilir.
- **F-12: kira kuralı.** Etkin kira sınırı transfer başına değil, transfer ve cihaz başınadır (P2P'de iki uç). ADR 0004 yazılmadı.
- **F-13: sunucu zamanlayıcıları.** Edge'de NEGOTIATING (10 sn) ve ilerlemesizlik (15 sn) zamanlayıcıları yok. Geçişi istemci bildirir.
- **Geri sıçrama yok.** UPLOADING'den NEGOTIATING veya DIRECT'e geçiş tanımlı değildir (`change_route` yalnız ileri yönde çalışır). Kılavuzdaki "aynı işlemde geri sıçrama yok" kuralı sağlanır.

## 3. Diyagram

```mermaid
stateDiagram-v2
    [*] --> PREPARING: create
    PREPARING --> NEGOTIATING: put_envelope / alıcı çevrimiçi (P2P)
    PREPARING --> UPLOADING: put_envelope / alıcı çevrimdışı (STORE)
    NEGOTIATING --> DIRECT: change_route DIRECT_READY
    NEGOTIATING --> UPLOADING: change_route CONNECT_FAILED / PROGRESS_TIMEOUT (TCP) / RECIPIENT_OFFLINE (STORE)
    DIRECT --> UPLOADING: change_route CONNECT_FAILED / PROGRESS_TIMEOUT (TCP)
    UPLOADING --> QUEUED: commit (tüm parçalar)
    QUEUED --> DOWNLOADING: lease download
    DOWNLOADING --> QUEUED: kira doldu (LEASE_EXPIRED)
    DIRECT --> DELIVERED: post_receipt
    DOWNLOADING --> DELIVERED: post_receipt
    QUEUED --> DELIVERED: post_receipt (kira düşmüş, Yarışlar kuralı)
    UPLOADING --> DELIVERED: post_receipt (rota değişmiş, Yarışlar kuralı)
    NEGOTIATING --> DELIVERED: post_receipt (F-11 sapması)

    state "Açık durumlar" as open
    note right of open
      Her açık durumdan:
      EXPIRED (settle, TTL_EXPIRED)
      CANCELLED (gönderen)
      REJECTED (alıcı)
      FAILED (DEVICE_REVOKED, CHUNK_LOST)
    end note

    DELIVERED --> [*]
    EXPIRED --> [*]
    CANCELLED --> [*]
    REJECTED --> [*]
    FAILED --> [*]
```

Diyagramı sade tutmak için açık durumlardan EXPIRED, CANCELLED, REJECTED ve FAILED'a giden kenarlar not olarak gösterildi. Bu geçişler PREPARING, NEGOTIATING, DIRECT, UPLOADING, QUEUED ve DOWNLOADING durumlarının her birinden mümkündür.

## 4. Temizlik durumu (`cleanup_state`)

```mermaid
stateDiagram-v2
    [*] --> NONE
    NONE --> PENDING: terminal geçiş (transition)
    PENDING --> RUNNING: cleanup::dispose
    RUNNING --> DONE: nesneler silindi ve doğrulandı, disposal_records yazıldı
    RUNNING --> RUNNING: hata, outbox RETRY (attempts+1)
```

- Açılışta `RUNNING` kalmış işler `RETRY` yapılır (`cleanup::reconcile`).
- İşçi 30 sn aralıkla çalışır (`cleanup::INTERVAL_SECS`). Kılavuz en geç 60 sn ister.
