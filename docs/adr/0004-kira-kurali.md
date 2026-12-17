# ADR 0004 — Kira kuralı: transfer + cihaz başına tek etkin kira

**Durum:** Kabul edildi (2026-12-16, A2+A4; bulgu F-12)

**Bağlam.** Kılavuz §6.2 "transfer başına tek etkin kira ve rezervasyon" der. Doğrudan (P2P) yolda iki uç da 15 sn'lik `direct` izni tutup 5 sn'de bir yeniler (§4.1.7); tek kira kuralı iki ucun aynı anda izin tutmasını engellerdi.

**Karar.**
- Şema: `leases_one_active ON leases (transfer_id, device_id) WHERE active = 1` — **transfer + cihaz başına** tek etkin kira.
- `direct` kirası yalnız NEGOTIATING/DIRECT'te, yalnız transferin iki cihazına verilir; aynı cihaz süresi dolmamış bir kira varken ikincisini alamaz (409 `lease_held`), aynı `leaseId` ile yeniler.
- `download` kirası **transfer başına tektir**: yalnız alıcı cihaz alır; QUEUED → DOWNLOADING geçişi tek yazıcıdır ve DOWNLOADING'de süresi dolmamış kira varken ikinci kira 409 alır. Süresi dolan kira QUEUED'a döner (işçi veya bir sonraki kira isteği).
- Rota değişince (UPLOADING) ve terminal durumda tüm `direct` kiraları kapatılır.
- Makbuz için izin (F-11): `download` kirası her zaman, `direct` kirası yalnız transfer en az bir kez DIRECT olduysa (`transfers.direct_at`) sayılır; PREPARING/NEGOTIATING'de makbuz 409 `no_delivery_permit`.
- DIRECT'te ilerleme sinyali `direct` kira yenilemesidir: son yenilemeden 15 sn sonra edge UPLOADING/TCP'ye geçer (`PROGRESS_TIMEOUT`).

**Sonuç.** Kılavuzdaki "ikinci eşzamanlı indirme engellenir" garantisi korunur; P2P'de iki uç bağımsız izin tutar. Test: `transfers::concurrent_leases_and_cancel_receipt_race`, `hardening::negotiation_and_stall_timers_fall_back_to_tcp`, `hardening::receipt_during_negotiation_is_refused`.

**Ek (17.12.2026, F-24).** Kira kimliği parça isteklerinde `guide-lease-id` başlığıyla taşınır. Başlık adı artık tek kaynaktan gelir: `guide_contracts::LEASE_ID_HEADER`; edge (`LEASE_HEADER`) ve istemci (`H_LEASE_ID`) bu sabite bağlıdır. Gövdeye taşımak yerine başlıkta tutulmasının nedeni: parça gövdesi şifreli ikili veridir (JSON değildir) ve kira, içerikten ayrı bir yetki kanıtıdır. Kira kimliği tek başına yetki vermez; edge kimliğin oturumun cihazına ait etkin kira olduğunu her istekte denetler.
