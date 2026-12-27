# GUIDE saklama ve imha planı (A9 taslağı)

> **Durum: TASLAK.** Süreler teknik **öneridir**. Bağlayıcı süreleri kurum belirler: **KURUM KARARI BEKLİYOR**.
>
> **Temel kurallar**
> 1. **Aktarım TTL'si yalnız aktarım içeriğine uygulanır.** TTL şifreli parçalar, zarf gövdesi ve sarılmış anahtar için geçerlidir. Makbuz, denetim ve imha kaydına TTL uygulanmaz.
> 2. **Tek bir süresiz politika yoktur.** Her kayıt sınıfının kendi süresi vardır.
> 3. **Yönetmelik m.7/3.** Kişisel Verilerin Silinmesi, Yok Edilmesi veya Anonim Hale Getirilmesi Hakkında Yönetmelik m.7/3'e göre silme, yok etme veya anonimleştirme işlemlerine ait kayıtlar, diğer hukuki yükümlülükler hariç **en az üç yıl** saklanır. Bu süre ve diğer yükümlülükler (arşiv mevzuatı, kurumun saklama planı) **kurumla doğrulanacaktır**. Madde yalnız imha işlemlerinin kaydını kapsar; bütün denetim izinin üç yıl tutulmasını doğrudan istediği söylenemez. Denetim izinin süresi için hukuk görüşü beklenir ([mevzuat-eslemesi.md](mevzuat-eslemesi.md)). Pilot öncesinde güncel metin kurumun yetkili birimince yeniden kontrol edilmelidir (kılavuz §13).
>
> **Kod durumu (27.12.2026).** Oturum satırları, yenileme belirteçleri ve panel oturumları da artık silinir. Kısa ömürlü sınıflarda silinen satırların günlük toplamı `retention.purge` olayıyla denetim izine yazılır (`<sınıf>:<satır>`). Kalanlar: aktarım ve mesaj üst verisi, konuşmalar, kayıt kodları, hesaplar. Sistem saati şüpheliyse hiçbir süre işletilmez ve silme durur (`src/transfers/clock.rs`).
>
> **Önceki durum (17.12.2026).** Aktarım içeriği, mesaj gövdesi, denetim izi (imzalı dönem kapanışı), imha kaydı ve makbuz süreleri uygulanır (F-06, ADR 0010). Oturum, belirteç, aktarım üst verisi ve hesap sınıflarında silme işi hâlâ yoktur.

## Yapılandırılabilir süreler — kurum onaylayana dek varsayılan

Aşağıdaki değerler **kurum onaylayana dek varsayılandır**; bağlayıcı değildir. Yönetici `PATCH /api/v1/admin/settings` ile değiştirir (her değişiklik `admin.settings.update` denetim olayında alan adıyla kaydedilir). Edge alt sınırın altına izin vermez.

| Ayar | Varsayılan | Alt / üst sınır | Gerekçe |
|---|---|---|---|
| `audit_retention_days` | 1095 gün (3 yıl) | 1095 / 3650 | Denetim izi imha olaylarını da taşır; teknik ekip bu yüzden üç yılı seçti. Bu bir hukuki zorunluluk tespiti değildir. Süre dolunca olaylar silinmez, **imzalı dönem kapanışıyla arşive** taşınır (`<data_dir>/audit-archive/`, düğüm dışına kopyalanmalı). Arşivin ne kadar tutulacağı kurum kararıdır. |
| `disposal_retention_days` | 1096 gün | 1096 / 3650 | Yönetmelik m.7/3: silme/yok etme kayıtları en az üç yıl. Üç yılın içine 29 Şubat girince 1095 gün bir gün eksik kalır, alt sınır bu yüzden 1096. Göç 001000 daha kısa ayarı yükseltir. |
| `receipt_retention_days` | 1095 gün | 365 / 3650 | Teslim ispatı; öneri 1–3 yıl. Kurum ispat ihtiyacına göre belirler. |

Bu süreler ve m.7/3'ün güncel metni kurumun yetkili birimince doğrulanmalıdır (kılavuz §13). **KURUM KARARI BEKLİYOR.**

## Sınıf tablosu

| Sınıf | Tablo veya yer | Erişim | Süre: kodda | Süre: öneri | Süre sonunda | Dönem kapatma | Doğrulama testi |
|---|---|---|---|---|---|---|---|
| Şifreli dosya parçası | `<data_dir>/queue/objects`, `chunks` | Yalnız hedef cihaz, kira ile | Aktarım TTL'si (24 sa varsayılan, 5 dk–7 gün). Terminal durumda hemen temizlik kuyruğu. | Kodla aynı | `unlink`+`fsync`, satır silme, imha kaydı. **Uygulandı.** | Gerekmez | `tests/guide/transfers.rs::offline_store_delivery_survives_restart_and_is_cleaned`, `::ttl_boundary_with_injected_clock` |
| Zarf gövdesi ve sarılmış DEK | `envelopes.body` | Gönderen ve hedef cihaz | Temizlikte NULL | Kodla aynı | NULL, `secure_delete` ve WAL kırpma. **Uygulandı.** Ortam düzeyinde (SD kart, SSD) silme kanıtlanmaz. | — | Aynı testler ve `tests/guide/hardening.rs::disposal_leaves_no_wrapped_key_on_disk` (`secure_delete` ve WAL kırpma sonrası dosyada sarılmış anahtar kalmaz). |
| Zarf özeti | `envelopes.envelope_hash`, `purged_at` | Taraflar, makbuz doğrulaması | Süresiz | Makbuzla aynı süre | Makbuzla birlikte silme (planlı) | Makbuzla | Yok (planlı) |
| Geçici yükleme dosyası | `<data_dir>/queue/tmp` | Servis hesabı | Açılışta silinir | Kodla aynı | `clear_tmp`. **Uygulandı.** | — | `tests/guide/transfers.rs::startup_reconciliation_health_and_dashboard` |
| Tekrar kaydı | `idempotency` | Sistem | Aktarım temizliğinde silinir | Kodla aynı | **Uygulandı** (`src/transfers/cleanup.rs`) | — | Doğrudan test yok |
| İşlem üst verisi | `transfers`, `reservations`, `leases`, `outbox` | USER (taraf), ADMIN toplu | Süresiz. `outbox` içindeki tamamlanmış `notify` satırları 1 saat sonra silinir. | Terminal durumdan 90 gün sonra kişisel alanları sil. Araştırma için yalnız toplulaştırılmış sayılar. **KURUM KARARI BEKLİYOR** | Planlı silme işi (A2) | Aylık | Planlı: zaman yolculuğu testi (A2) |
| Makbuz | `receipts` | Taraflar | `receipt_retention_days` (varsayılan 1095) | İspat ihtiyacına göre. Öneri 1–3 yıl. **KURUM KARARI BEKLİYOR** | Süre dolunca işçi izin satırıyla siler, `retention.purge` olayı. **Uygulandı.** | İşçi geçişi | `tests/guide/findings.rs::retention_archives_audit_periods_and_keeps_disposal_records_for_their_period` (makbuz silinir, aktarım görünümü ve temizlik işçisi sağlam kalır) |
| Hesap | `users` | ADMIN, kullanıcı | Süresiz | Hesap kapatıldıktan sonra 6 ay. **KURUM KARARI BEKLİYOR** | Kişisel alanları silme veya anonimleştirme. Kimlik takma ad olarak denetimde kalır. | — | Yok |
| Cihaz ve anahtar dizini | `devices`, `device_keys` | USER (etkin olanlar), ADMIN | Süresiz | İptalden sonra, ilişkili son makbuz saklandığı sürece | Planlı | Makbuzla | Yok |
| Oturum | `auth_sessions` | Sistem | Süresi ya da iptalinden 30 gün sonra silinir | Kodla aynı | Satır silme, günlük toplam denetimde. **Uygulandı.** | Gerekmez | `tests/guide/review.rs::ended_sessions_lose_their_tokens_and_live_ones_detect_reuse` |
| Yenileme belirteci özeti | `refresh_tokens` | Sistem | Oturum bitince hemen silinir. Oturum sürerken yeniden kullanımı yakalamak için kalır | Kodla aynı | Satır silme. **Uygulandı.** | Gerekmez | Aynı test |
| Kayıt kodu ve sınama | `enrollments`, `challenges` | Sistem, ADMIN | `challenges`: süre bitiminden 1 gün sonra silinir. `enrollments`: süresiz | `enrollments` için süre bitiminden 7 gün sonra | `challenges` **uygulandı**; `enrollments` planlı silme | Haftalık | Yok |
| Servis anahtarı | `service_keys` | ADMIN | Süresiz | Süre veya iptal sonrası 1 yıl | Planlı | — | Yok |
| Panel web oturumu (IP ve tarayıcı) | `sessions` | Sistem | 10 dakika boşta kalan oturum geçersizdir; süresi geçen satırları temizlik işçisi siler. Yedeğe girmez. | Kodla aynı. IP maskeleme **KURUM KARARI BEKLİYOR** | Satır silme. **Uygulandı.** | Gerekmez | Boşta kalma: `tests/guide/panel.rs::an_idle_panel_session_expires`; yedek: `tests/guide/review.rs::a_backup_carries_no_sessions_or_login_traces` |
| Giriş kilidi sayacı | `login_failures` (kullanıcı adı, IP ve sertifikadan düğüm anahtarıyla türetilen kaynak özeti, HMAC) | Sistem | Son güncellemeden 1 gün sonra, kilit bittiyse silinir | Kodla aynı | Satır silme. **Uygulandı.** | Gerekmez | Kilit davranışı: `tests/guide/hardening.rs::login_lockout_is_per_source_and_uniform`; silmeye özel test yok |
| Denetim izi | `audit_events`, `checkpoints`, düğüm dışı kontrol noktaları | ADMIN (maskeli), OPERATÖR | `audit_retention_days` (varsayılan 1095) | Varsayılan 3 yıl, sonra imzalı dönem kapanışı ve ayrı arşiv. Arşiv süresi **KURUM KARARI BEKLİYOR**. | Arşive taşıma, imzalı `audit_periods` kaydı, kalan zincir dönemin son özetine bağlı (ADR 0010). **Uygulandı.** Kontrol noktaları `guide-audit-export.timer` ile düğüm dışına. | İşçi geçişi, imzalı | `tests/guide/findings.rs::retention_archives_audit_periods_and_keeps_disposal_records_for_their_period`, `::checkpoints_are_exported_off_node_and_verified_as_a_set`, `tests/guide/hardening.rs::audit_checkpoints_all_verified_and_keys_not_regenerated` |
| İmha kaydı | `disposal_records` | ADMIN, OPERATÖR | `disposal_retention_days` (varsayılan ve alt sınır 1096) | **En az 3 yıl (m.7/3, kurumla doğrulanacak)** | Süre içinde silinemez (tetikleyici); süre dolunca işçi izin satırıyla siler. **Uygulandı.** | İşçi geçişi | `tests/guide/findings.rs::retention_archives_audit_periods_and_keeps_disposal_records_for_their_period` |
| Okundu bilgisi (ADR 0003 ek) | `message_reads` (mesaj, okuyan kullanıcı ve cihaz, edge zamanı; içerik yok) | Gönderen (sayı olarak, kurum ve kendi tercihi açıkken), okuyan | Mesajın TTL'si (`message_ttl_secs`, varsayılan 30 gün). Gövde tam teslimde silinse de kayıt TTL'ye kadar kalır. Kurum politikası kapatılınca hepsi hemen silinir. | Kodla aynı | Temizlik işçisi `messaging::purge_expired_reads` ile siler. **Uygulandı.** Okuma başına denetim olayı yazılmaz. | İşçi geçişi | `tests/guide/read_receipts.rs::cleanup_removes_expired_reads`, `::organisation_policy_off_refuses_and_hides` |
| Mesaj gövdesi (ADR 0003) | `messages.body` (E2E şifreli) | Hedef cihazlar | Tüm etkin cihazlar onaylayınca ya da TTL dolunca (`message_ttl_secs`, varsayılan 30 gün, 1–365 gün) | Kodla aynı | Gövde NULL, imha kaydı (`subject_kind='message'`) ve `message.purged` olayı aynı işlemde. **Uygulandı.** | Gerekmez | `tests/guide/messaging.rs::m05_purge_after_full_ack_and_ttl` |
| Mesaj üst verisi ve konuşmalar | `messages` (gövde dışı), `message_deliveries`, `conversations`, `conversation_members` | Konuşma üyeleri | Süresiz. Üyelikten çıkarılanın üyelik satırı silinir. | **KURUM KARARI BEKLİYOR** | Yok | Yok | Yok |
| Alınan dosya | Masaüstünde seçilen klasör; mobilde uygulamanın kendi klasörü, açık içerik | Kullanıcı | Süre yok. Edge TTL'si silmez (§6.2.5) | Kurum cihaz politikası | Kullanıcı siler. Android'de uygulama içinden tek dosya silinebilir, çıkışta tümü silinebilir; iOS'ta Dosyalar uygulamasından silinir | Gerekmez | `AppStateTest.deletingAReceivedFileLeavesNothing` |
| Yerel mesaj geçmişi | `local.enc` ve varsa `local.enc.bozuk-<tarih>` | Kullanıcı | Profil ömrü | Kurum cihaz politikası | Çıkışta kullanıcı seçerse silinir (varsayılan kapalı); yarım indirmelerin açık parçası da silinir | Gerekmez | `crates/guide-client/src/client/tests.rs::wiping_leaves_no_history_and_keeps_confirmed_devices` |
| Alma günlüğü | `journal.json` | Kullanıcı | Teslim biten kayıttan ad, yol ve dosya özeti çıkarılır, şifreli yerel depoya geçer. Yarım kayıt bunları iş bitene kadar açık tutar | Kodla aynı | **Uygulandı.** Aktarım kimliği ve makbuz profil ömrünce kalır | Gerekmez | `crates/guide-client/src/client/tests.rs::a_delivered_file_is_named_only_in_the_encrypted_store` |
| Geri alma kopyası | `/var/lib/guide/backups/guide.sqlite.rolledback-*` | OPERATÖR | 30 gün; yedek anahtarıyla şifrelenir. Şifreleme başarısızsa düz kopya kalır (çıkış 24) | Kodla aynı | `guide-checkpoint.service` siler. İmha kaydı bu kopyayı kapsamaz | Gerekmez | `tests/ops/kurulum.sh` (Ubuntu koşusu bekleniyor) |
| Göç öncesi yedek | `/var/lib/guide/backups/` | OPERATÖR | 30 gün; en son kayıtlı olan kalır | Kodla aynı | `ops/backup.sh` siler | Gerekmez | `tests/ops/kurulum.sh` (Ubuntu koşusu bekleniyor) |

## Silinmeyen üst verinin büyüklüğü

Uzman incelemesinde ölçülen satır boyları (dizinler dahil, yaklaşık). Süre kararı için ölçek verir.

| Tablo | Bayt / satır | Ne zaman satır oluşur | Bugün silinir mi |
|---|---|---|---|
| `messages` (gövdesi silinmiş) | 392 | Her mesajda bir | Hayır |
| `message_deliveries` | 271 | Mesaj başına alıcı cihaz sayısı kadar | Hayır |
| `disposal_records` | 252 | Silinen her mesaj ve aktarım için | 1096 gün sonra |
| `audit_events` | 406 | Her kayıtlı olayda | 1095 gün sonra arşive taşınır |
| `refresh_tokens` | 160 | Her belirteç yenilemede | Oturum bitince |

İki kişinin ikişer cihazla yazıştığı bir sohbette tek mesaj yaklaşık 2,5 KB üst veri bırakır. Önceki yıllık tahminin büyük bölümü yenileme belirteçlerinden geliyordu; bunlar artık silindiği için o tahmin geçersizdir, yenisi ölçülmedi.

## Yedek ve geri dönüş kuralları (§6.2.5, §9)

- **Kuyruk rutin yedeğe girmez.** Şifreli parçalar ve zarf gövdeleri yedeklenmez. Yönetim yedeği (`backup:create`) kopyadan zarf ve mesaj gövdelerini, parça satırlarını, tekrar kayıtlarını ve okundu kayıtlarını, panel oturumlarını, giriş sayaçlarını ve kayıt sınamalarını çıkarır, sonucu şifreler. **Uygulandı** (`tests/guide/hardening.rs::backup_excludes_content_and_restore_fails_open_work_explicitly`).
- **Silinen veri geri gelmez.** Yedekten dönüşte silinmiş içerik ve süresi geçmiş izinler geri getirilmez. Elde olmayan kuyruk kayıtları açık hata olarak işaretlenir. Kodda bugün olan: `cleanup::reconcile` eksik parçası olan QUEUED/DOWNLOADING aktarımları `FAILED/CHUNK_LOST` yapar (`tests/guide/transfers.rs::startup_reconciliation_health_and_dashboard`). `backup:restore` içeriği yedekte olmayan açık aktarımları `FAILED/RESTORED_WITHOUT_DATA` yapar, oturumları kapatır ve bütün cihazları yönetici onayına döndürür (`hardening::restore_puts_every_device_back_to_administrator_approval`). Geri yükleme Pi'de denenmedi.
- **İmha planı geniş kapsamlıdır.** WAL, SQLite serbest sayfaları, snapshot, SSD, geçici dizin ve istemci önbellekleri plana dahildir. Fiziksel yok etme yöntemi A7 tarafından işletim belgesinde tanımlanacaktır.

## Açık işler

| İş | Sorumlu |
|---|---|
| Sınıf başına temizlik işleri: denetim, imha kaydı, makbuz **yapıldı**; oturum ve belirteç **yapıldı** (27.12.2026); aktarım ve mesaj üst verisi, konuşma, kayıt kodu, hesap kaldı (F-06) | A2 |
| `secure_delete` ve WAL kırpma; imha kaydında mantıksal ve fiziksel silmenin ayrılması (F-02): **yapıldı** | A2, A4 |
| Denetim dönem kapatma ve arşiv: **yapıldı** (ADR 0010); arşivin ve kontrol noktalarının düğüm dışı bağlaması operatörde | A7 |
| Yedekten kuyruğu dışlama ve yönetim yedeği: **yapıldı**; Pi'de geri yükleme denemesi kaldı | A7 |
| Sürelerin onaylanması | Kurum (veri sorumlusu) |
