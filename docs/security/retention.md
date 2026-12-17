# GUIDE saklama ve imha planı (A9 taslağı)

> **Durum: TASLAK.** Süreler teknik **öneridir**. Bağlayıcı süreleri kurum belirler: **KURUM KARARI BEKLİYOR**.
>
> **Temel kurallar**
> 1. **Aktarım TTL'si yalnız aktarım içeriğine uygulanır.** TTL şifreli parçalar, zarf gövdesi ve sarılmış anahtar için geçerlidir. Makbuz, denetim ve imha kaydına TTL uygulanmaz.
> 2. **Tek bir süresiz politika yoktur.** Her kayıt sınıfının kendi süresi vardır.
> 3. **Yönetmelik m.7/3.** Kişisel Verilerin Silinmesi, Yok Edilmesi veya Anonim Hale Getirilmesi Hakkında Yönetmelik m.7/3'e göre silme, yok etme veya anonimleştirme işlemlerine ait kayıtlar, diğer hukuki yükümlülükler hariç **en az üç yıl** saklanır. Bu süre ve diğer yükümlülükler (arşiv mevzuatı, kurumun saklama planı) **kurumla doğrulanacaktır**. Pilot öncesinde güncel metin kurumun yetkili birimince yeniden kontrol edilmelidir (kılavuz §13).
>
> **Kod durumu (17.12.2026).** Aktarım içeriği, mesaj gövdesi, denetim izi (imzalı dönem kapanışı), imha kaydı ve makbuz süreleri uygulanır (F-06, ADR 0010). Oturum, belirteç, aktarım üst verisi ve hesap sınıflarında silme işi hâlâ yoktur.

## Yapılandırılabilir süreler — kurum onaylayana dek varsayılan

Aşağıdaki değerler **kurum onaylayana dek varsayılandır**; bağlayıcı değildir. Yönetici `PATCH /api/v1/admin/settings` ile değiştirir (her değişiklik `admin.settings.update` denetim olayında alan adıyla kaydedilir). Edge alt sınırın altına izin vermez.

| Ayar | Varsayılan | Alt / üst sınır | Gerekçe |
|---|---|---|---|
| `audit_retention_days` | 1095 gün (3 yıl) | 1095 / 3650 | Denetim izi imha işlemlerinin de kaydıdır; Yönetmelik m.7/3'teki "en az üç yıl" ile hizalı tutuldu. Süre dolunca olaylar silinmez, **imzalı dönem kapanışıyla arşive** taşınır (`<data_dir>/audit-archive/`, düğüm dışına kopyalanmalı). Arşivin ne kadar tutulacağı kurum kararıdır. |
| `disposal_retention_days` | 1095 gün | 1095 / 3650 | Yönetmelik m.7/3: silme/yok etme kayıtları en az üç yıl. Alt sınır bu yüzden 1095. |
| `receipt_retention_days` | 1095 gün | 365 / 3650 | Teslim ispatı; öneri 1–3 yıl. Kurum ispat ihtiyacına göre belirler. |

Bu süreler ve m.7/3'ün güncel metni kurumun yetkili birimince doğrulanmalıdır (kılavuz §13). **KURUM KARARI BEKLİYOR.**

## Sınıf tablosu

| Sınıf | Tablo veya yer | Erişim | Süre: kodda | Süre: öneri | Süre sonunda | Dönem kapatma | Doğrulama testi |
|---|---|---|---|---|---|---|---|
| Şifreli dosya parçası | `<data_dir>/queue/objects`, `chunks` | Yalnız hedef cihaz, kira ile | Aktarım TTL'si (24 sa varsayılan, 5 dk–7 gün). Terminal durumda hemen temizlik kuyruğu. | Kodla aynı | `unlink`+`fsync`, satır silme, imha kaydı. **Uygulandı.** | Gerekmez | `tests/guide/transfers.rs::offline_store_delivery_survives_restart_and_is_cleaned`, `::ttl_boundary_with_injected_clock` |
| Zarf gövdesi ve sarılmış DEK | `envelopes.body` | Gönderen ve hedef cihaz | Temizlikte NULL | Kodla aynı. Ek olarak `secure_delete` ve WAL kırpma. | NULL. **Uygulandı.** Fiziksel kalıntı riski F-02. | — | Aynı testler. WAL kalıntı testi **yok** (planlı, A2). |
| Zarf özeti | `envelopes.envelope_hash`, `purged_at` | Taraflar, makbuz doğrulaması | Süresiz | Makbuzla aynı süre | Makbuzla birlikte silme (planlı) | Makbuzla | Yok (planlı) |
| Geçici yükleme dosyası | `<data_dir>/queue/tmp` | Servis hesabı | Açılışta silinir | Kodla aynı | `clear_tmp`. **Uygulandı.** | — | `tests/guide/transfers.rs::startup_reconciliation_health_and_dashboard` |
| Tekrar kaydı | `idempotency` | Sistem | Aktarım temizliğinde silinir | Kodla aynı | **Uygulandı** (`cleanup.rs:132`) | — | Doğrudan test yok |
| İşlem üst verisi | `transfers`, `reservations`, `leases`, `outbox` | USER (taraf), ADMIN toplu | Süresiz | Terminal durumdan 90 gün sonra kişisel alanları sil. Araştırma için yalnız toplulaştırılmış sayılar. **KURUM KARARI BEKLİYOR** | Planlı silme işi (A2) | Aylık | Planlı: zaman yolculuğu testi (A2) |
| Makbuz | `receipts` | Taraflar | `receipt_retention_days` (varsayılan 1095) | İspat ihtiyacına göre. Öneri 1–3 yıl. **KURUM KARARI BEKLİYOR** | Süre dolunca işçi izin satırıyla siler, `retention.purge` olayı. **Uygulandı.** | İşçi geçişi | `tests/guide/findings.rs::retention_archives_audit_periods_and_keeps_disposal_records_for_their_period` (makbuz silinir, aktarım görünümü ve temizlik işçisi sağlam kalır) |
| Hesap | `users` | ADMIN, kullanıcı | Süresiz | Hesap kapatıldıktan sonra 6 ay. **KURUM KARARI BEKLİYOR** | Kişisel alanları silme veya anonimleştirme. Kimlik takma ad olarak denetimde kalır. | — | Yok |
| Cihaz ve anahtar dizini | `devices`, `device_keys` | USER (etkin olanlar), ADMIN | Süresiz | İptalden sonra, ilişkili son makbuz saklandığı sürece | Planlı | Makbuzla | Yok |
| Oturum ve belirteç özeti | `auth_sessions`, `refresh_tokens` | Sistem | Süresiz | Süresi veya iptali dolduktan 30 gün sonra | Planlı silme | Haftalık | Yok |
| Kayıt kodu ve sınama | `enrollments`, `challenges` | Sistem, ADMIN | Süresiz | Süre bitiminden 7 gün sonra | Planlı silme | Haftalık | Yok |
| Servis anahtarı | `service_keys` | ADMIN | Süresiz | Süre veya iptal sonrası 1 yıl | Planlı | — | Yok |
| Panel web oturumu (IP ve tarayıcı) | `sessions` | Sistem | Panel yok | Oturum ömrü + 7 gün. IP maskeleme. **KURUM KARARI BEKLİYOR** | A5 tasarlayacak | — | Yok |
| Denetim izi | `audit_events`, `checkpoints`, düğüm dışı kontrol noktaları | ADMIN (maskeli), OPERATÖR | `audit_retention_days` (varsayılan 1095) | Varsayılan 3 yıl, sonra imzalı dönem kapanışı ve ayrı arşiv. Arşiv süresi **KURUM KARARI BEKLİYOR**. | Arşive taşıma, imzalı `audit_periods` kaydı, kalan zincir dönemin son özetine bağlı (ADR 0010). **Uygulandı.** Kontrol noktaları `guide-audit-export.timer` ile düğüm dışına. | İşçi geçişi, imzalı | `tests/guide/findings.rs::retention_archives_audit_periods_and_keeps_disposal_records_for_their_period`, `::checkpoints_are_exported_off_node_and_verified_as_a_set`, `tests/guide/hardening.rs::audit_checkpoints_all_verified_and_keys_not_regenerated` |
| İmha kaydı | `disposal_records` | ADMIN, OPERATÖR | `disposal_retention_days` (varsayılan ve alt sınır 1095) | **En az 3 yıl (m.7/3, kurumla doğrulanacak)** | Süre içinde silinemez (tetikleyici); süre dolunca işçi izin satırıyla siler. **Uygulandı.** | İşçi geçişi | `tests/guide/findings.rs::retention_archives_audit_periods_and_keeps_disposal_records_for_their_period` |
| Okundu bilgisi (ADR 0003 ek) | `message_reads` (mesaj, okuyan kullanıcı ve cihaz, edge zamanı; içerik yok) | Gönderen (sayı olarak, kurum ve kendi tercihi açıkken), okuyan | Mesajın TTL'si (`message_ttl_secs`, varsayılan 30 gün). Gövde tam teslimde silinse de kayıt TTL'ye kadar kalır. Kurum politikası kapatılınca hepsi hemen silinir. | Kodla aynı | Temizlik işçisi `messaging::purge_expired_reads` ile siler. **Uygulandı.** Okuma başına denetim olayı yazılmaz. | İşçi geçişi | `tests/guide/read_receipts.rs::cleanup_removes_expired_reads`, `::organisation_policy_off_refuses_and_hides` |
| Mesaj (ADR 0003): **PLANLI** | Henüz yok | Hedef cihazlar | — | ADR: tüm onaylar veya TTL (30 gün, 1–365). Konuşma ve üyelik: **KURUM KARARI BEKLİYOR**. | ADR: imha kaydı | — | M05 tanımlı, test yok |
| İstemci yerel kopyası | Kullanıcı dizini, `journal.json` | Kullanıcı | Edge TTL'si silmez (§6.2.5) | Kurum cihaz politikası | Kullanıcı ve kurum | — | Yok |

## Yedek ve geri dönüş kuralları (§6.2.5, §9)

- **Kuyruk rutin yedeğe girmez.** Şifreli parçalar ve zarf gövdeleri yedeklenmez. Yönetim yedeği "içerikten arındırılmış" olmalıdır. Uygulama A7'nin işidir, bugün yok.
- **Silinen veri geri gelmez.** Yedekten dönüşte silinmiş içerik ve süresi geçmiş izinler geri getirilmez. Elde olmayan kuyruk kayıtları açık hata olarak işaretlenir. Kodda bugün olan: `cleanup::reconcile` eksik parçası olan QUEUED/DOWNLOADING aktarımları `FAILED/CHUNK_LOST` yapar (`tests/guide/transfers.rs::startup_reconciliation_health_and_dashboard`).
- **İmha planı geniş kapsamlıdır.** WAL, SQLite serbest sayfaları, snapshot, SSD, geçici dizin ve istemci önbellekleri plana dahildir. Fiziksel yok etme yöntemi A7 tarafından işletim belgesinde tanımlanacaktır.

## Açık işler

| İş | Sorumlu |
|---|---|
| Sınıf başına temizlik işleri: denetim, imha kaydı, makbuz **yapıldı**; oturum/belirteç/aktarım üst verisi/hesap kaldı (F-06) | A2 |
| `secure_delete` ve WAL kırpma; imha kaydında mantıksal ve fiziksel silmenin ayrılması (F-02) | A2, A4 |
| Denetim dönem kapatma ve arşiv: **yapıldı** (ADR 0010); arşivin ve kontrol noktalarının düğüm dışı bağlaması operatörde | A7 |
| Yedekten kuyruğu dışlama ve yönetim yedeği | A7 |
| Sürelerin onaylanması | Kurum (veri sorumlusu) |
