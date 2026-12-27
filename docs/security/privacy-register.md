# GUIDE kişisel veri işleme kaydı (A9 taslağı)

> **Durum: TASLAK.** Bu kayıt teknik ekibin, kodda gözlenen işleme faaliyetlerini listeler. Hukuki değerlendirme içermez.
>
> Aşağıdaki konular **kurum** (veri sorumlusu, KVKK irtibat kişisi, hukuk birimi) kararı gerektirir:
> - işleme şartı,
> - aydınlatma metni,
> - saklama politikası,
> - ilgili kişi başvuruları,
> - veri ihlali bildirimi.
>
> Bu konular aşağıda **KURUM KARARI BEKLİYOR** olarak işaretlidir. Böyle bir karar alınmamıştır ve kurum pilotu yapılmamıştır.
>
> **Sınıflandırma ilkesi.** Kullanıcıya bağlanabilen UUID, sertifika parmak izi, oturum kimliği ve denetimdeki maskeli kısaltma **takma kimliktir (pseudonymous)**. Bunlar anonim veri sayılmaz ve kişisel veri olarak işlenir.
>
> **Roller** (kılavuz §4.2):
> - USER: dosya gönderen ve alan kullanıcı.
> - ADMIN: yönetici.
> - SERVICE: `metrics:read` servis anahtarı.
> - OPERATÖR: Pi üzerinde dosya sistemi ve servis hesabı erişimi olan BT personeli.
>
> Veri sahibi grubu bugün yalnız "kurum çalışanı/öğrencisi olan sistem kullanıcısı" olarak öngörülür. Kapsam kurumca belirlenecektir.

## Kayıt tablosu

| No | Kayıt | Amaç | Veri sahibi grubu | Erişen rol | Saklama (kodda / öneri) | İmha | Yedek | Sorumlu (teknik / kurum) |
|---|---|---|---|---|---|---|---|---|
| R-01 | **Hesap** (`users`: kullanıcı adı, görünen ad, Argon2id özet, rol, durum, kilit sayacı) | Kimlik doğrulama, yetkilendirme, alıcı seçimi | Sistem kullanıcıları | ADMIN: liste ve düzenleme. USER: kendi `/me` kaydı, diğerlerinin görünen adı (dizin). OPERATÖR: DB dosyası. | Kodda süresiz, silme ucu yok. Öneri: hesap kapatıldıktan sonra N ay. **KURUM KARARI BEKLİYOR** | Yok (F-06). Planlı: hesap kapanınca kişisel alanları silme veya anonimleştirme, denetim referansı takma kimlik olarak kalır. | Yönetim yedeğine girer (§9). Yedek politikası **KURUM KARARI BEKLİYOR**. | A2 / Veri sorumlusu |
| R-02 | **Sertifika izi** (`devices.cert_fingerprint`, `users.admin_cert_fingerprint`, `auth_sessions.cert_fingerprint`, `challenges.cert_fingerprint`) | Cihazı kimlik doğrulamaya bağlamak, belirteci sertifikaya bağlamak | Kullanıcılar ve cihazları | Sistem (her istek). ADMIN: cihaz listesi. | Kodda süresiz. Öneri: cihaz iptalinden sonra denetim süresi kadar. **KURUM KARARI BEKLİYOR** | Yok | Yönetim yedeği | A2, A7 / Veri sorumlusu |
| R-03 | **Oturum** (`auth_sessions`, `refresh_tokens`, belirteç özetleri) | Oturum sürekliliği, iptal, yeniden kullanım tespiti | Kullanıcılar | Sistem. ADMIN: oturum kapatma (içeriği görmez). | Erişim belirteci 10 dk, yenileme belirteci en çok 8 sa geçerli. Oturum satırı süresi ya da iptalinden 30 gün sonra, belirteç özetleri oturum bitince silinir. Süre onayı **KURUM KARARI BEKLİYOR** | İşçi siler (uygulandı); günlük toplam denetim izine yazılır | Kılavuz §9 gereği geri dönüşte eski oturumlar iptal edilir. Uygulandı (`backup:restore`). | A2 / Veri sorumlusu |
| R-04 | **IP değerlendirmesi** (bağlantı IP'si, CIDR denetimi) | Kurum ağı dışından erişimi engellemek (G07) | Kullanıcılar | Sistem | GUIDE'nin uygulama tabloları ham IP'yi **saklamaz** (`login_failures` ve sertifikasız kayıt sınaması yalnız düğüm anahtarıyla alınmış özet tutar): IP yalnız istek sırasında `check_cidr` ile değerlendirilir ve denetime ham IP yazılmaz (`src/services/audit.rs` alanları). Framework'ün istek günlüğü ve `storage/logs` içeriği A9 tarafından **incelenmedi**. Bu günlüklerin IP içerip içermediği doğrulanmalıdır (A2/A7). Panel oturumunda framework'ün `sessions` tablosu ham IP ve tarayıcı bilgisi tutar; oturum 10 dakika boşta kalınca geçersiz olur. Maskeleme **KURUM KARARI BEKLİYOR**. | Süresi geçen panel oturumu satırlarını işçi siler (uygulandı) | Panel oturumları, giriş sayaçları ve sınamalar yedeğe girmez (uygulandı) | A2, A5 / Veri sorumlusu |
| R-05 | **Cihaz dizini** (`devices`, `device_keys`: cihaz adı, açık anahtarlar, anahtar parmak izi, onaylayan) | Uçtan uca şifreleme için alıcı anahtarını dağıtmak, onay | Kullanıcılar | USER: varsayılanda tüm etkin cihazları görür (`directory_scope=all`); kurum `same_group` seçerse yalnız kendi grubunu (F-14). ADMIN: tümü. | Süresiz. İptalde satır kalır (eski makbuzları doğrulamak için gerekir). Öneri: son ilişkili makbuz saklandığı sürece. **KURUM KARARI BEKLİYOR** | Yok | Yönetim yedeği | A2 / Veri sorumlusu |
| R-06 | **Şifreli dosya** (diskte parçalar, `envelopes.body`: sarılmış DEK ve gizli tanım) | Çevrimdışı alıcıya teslim (G06) | Gönderen, alıcı ve dosya içeriğindeki üçüncü kişiler | Sunucu içeriği **açamaz**. Yalnız hedef cihaz okur (`get_chunk` kira denetimi). ADMIN erişemez (§4.2). | Aktarım TTL'si: varsayılan 24 sa, yönetici 5 dk–7 gün ayarlar. Terminal durumda temizlik ≤ 60 sn (işçi 30 sn aralıkla çalışır). | Uygulandı: `unlink`+`fsync`, zarf gövdesi NULL, `disposal_records`. Fiziksel yok etme kanıtı eksik (F-02). | **Kuyruk rutin yedeklere girmemeli** (§6.2.5). Uygulandı: yönetim yedeği parçaları ve zarf gövdelerini içermez. | A2, A4 / Veri sorumlusu |
| R-07 | **İşlem üst verisi** (`transfers`: taraflar, cihazlar, boyut, zaman, durum, rota, sebep. `reservations`, `leases`, `outbox`, `idempotency`) | Durum makinesi, kota, araştırma ölçümü (H1–H3) | Gönderen ve alıcı | USER: yalnız taraf olduğu kayıtlar. ADMIN: toplu sayı (dashboard). SERVICE: toplu ölçüm. | Kodda süresiz (F-06). Öneri: terminal durumdan sonra N gün, ardından araştırma için toplulaştırma. **KURUM KARARI BEKLİYOR**. Toplulaştırılmış veri de küçük örneklemde yeniden tanımlamaya açık olabilir. | `idempotency` temizlikte silinir. Diğerleri yok. | Yönetim yedeği | A2, A8 / Veri sorumlusu |
| R-08 | **Makbuz** (`receipts`: imzalı teslim kanıtı, zarf özeti, anahtar sürümü) | Teslim kanıtı (G08). Gönderici doğrulayabilir. | Alıcı (ve gönderen) | USER: iki taraf. ADMIN: doğrudan uç yok. Maskeli denetim olayı var. | `receipt_retention_days` (varsayılan 1095 gün). Bağlayıcı süre **KURUM KARARI BEKLİYOR**: ispat ihtiyacı ve kurumun arşiv mevzuatı. | Süre dolunca işçi siler (uygulandı) | Yönetim yedeği | A2, A3 / Veri sorumlusu |
| R-09 | **Denetim izi** (`audit_events`, `checkpoints`, düğüm dışı kontrol noktası dosyaları) | Hesap verebilirlik, olay incelemesi, değiştirme tespiti (G08) | Kullanıcılar ve yöneticiler (takma kimlik) | ADMIN: maskeli, salt okunur (`/admin/audit`). OPERATÖR: `audit:verify`. | Ekleme-yalnız. Üç yıllık süre teknik ekibin seçimidir; m.7/3 yalnız imha kayıtlarını kapsar, denetim izi için hukuk görüşü beklenir. `audit_retention_days` (varsayılan 1095 gün) dolunca imzalı dönem kapanışıyla arşive taşınır (ADR 0010). Arşiv süresi **KURUM KARARI BEKLİYOR**. | Dönem kapanışı uygulandı; arşivin silinmesi kurum kararı | Kontrol noktaları ayrı yetkili ve ayrı ortamda saklanmalı (§4.3). | A2, A7 / Veri sorumlusu, bilgi güvenliği birimi |
| R-10 | **İmha kaydı** (`disposal_records`) | Kişisel verinin silindiğini kanıtlamak | Gönderen ve alıcı (aktarım kimliği üzerinden) | ADMIN (panelde planlı), OPERATÖR | **En az 3 yıl** (Kişisel Verilerin Silinmesi, Yok Edilmesi veya Anonim Hale Getirilmesi Hakkında Yönetmelik m.7/3). **Kurumla doğrulanacak.** | `disposal_retention_days` (varsayılan ve alt sınır 1096 gün) dolunca işçi siler (uygulandı) | Yönetim yedeği | A2, A4 / Veri sorumlusu |
| R-11 | **Kayıt kodu ve sınama** (`enrollments`, `challenges`) | Tek kullanımlık cihaz kaydı | Kullanıcılar | ADMIN: kod üretir, kod bir kez gösterilir. Sistem. | Kodun geçerliliği 1–60 dk, varsayılan 15 dk. Sınama 2 dk geçerli. `challenges` satırları süre bitiminden 1 gün sonra silinir; `enrollments` satırları süresiz kalır (F-06). | `challenges`: uygulandı. `enrollments`: yok | Yönetim yedeği | A2 / — |
| R-12 | **Servis anahtarı** (`service_keys`) | Toplu ölçüm toplayıcısı | Oluşturan yönetici (dolaylı) | ADMIN | 1–365 gün (varsayılan 90) geçerli. Satır süresiz kalır. | Yok | Yönetim yedeği | A2 / — |
| R-13 | **İstemci yerel verisi** (anahtar deposu, `config.json`, `trust.json`, `peers.json`, `cursors.json`, `journal.json`, şifreli `local.enc`, alınan dosyalar) | Cihazda şifreleme, teslim sürdürme | Kullanıcı ve yazıştığı kişiler | Cihaz kullanıcısı | Profil ömrü. Alınan dosya kullanıcının sorumluluğunda, edge TTL'si silmez. | Çıkışta mesaj geçmişini silme seçeneği (uygulandı, varsayılan kapalı); Android'de alınan dosyalar da silinebilir. Kaldırma sırasında profil silme planlı (T14). | Kullanıcı cihaz yedeği: **KURUM KARARI BEKLİYOR** (kurum cihaz politikası) | A6 / Veri sorumlusu |
| R-14 | **Mesaj kayıtları (ADR 0003)** (`conversations`, `conversation_members`, `messages`, `message_deliveries`: konuşma ve üyelik, grup başlığı (açık), mühürlü mesaj, cihaz başına teslim durumu, iletişim grafiği) | Kişisel ve grup mesajlaşması | Kullanıcılar ve mesaj içeriğindeki üçüncü kişiler | Sunucu içeriği açamaz (E2E). ADMIN yalnız toplu sayı ve maskeli olay görür (ADR). | Tüm etkin cihazlar onaylayınca veya TTL dolunca (varsayılan 30 gün, 1–365 gün) şifreli gövde silinir. Mesaj üst verisi, konuşma, üyelik ve grup başlığı süresiz kalır, **KURUM KARARI BEKLİYOR**. | Gövde NULL yapılır, imha kaydı ve `message.purged` olayı yazılır (uygulandı) | Gövde yönetim yedeğine girmez (uygulandı); üst veri girer | A2, A6 / Veri sorumlusu |
| R-15 | **Okundu bilgisi** (`message_reads`: mesaj, okuyan kullanıcı ve cihaz, edge zamanı; `users.read_receipts` tercihi; `settings.read_receipts_enabled` politikası) | Gönderene mesajının okunduğunu göstermek (WhatsApp/iMessage benzeri) | Konuşma üyeleri | USER: yalnız kendi mesajları için okuyan sayısı; kendi tercihi ve kurum politikası açıksa. ADMIN: içerik ve okuma kayıtlarını görmez, yalnız politikayı değiştirir. | Mesajın TTL'si (varsayılan 30 gün, 1–365). Politika kapatılınca hemen silinir. Kullanıcı kendi tercihini kapatarak göndermez ve görmez. | Temizlik işçisi siler (uygulandı). İmha kaydı yazılmaz (içerik değil, kısa ömürlü üst veri). | Yönetim yedeğine girmez: yedek kopyasından silinir (uygulandı) | A2, A6 / Veri sorumlusu |

## Kurum kararı gereken başlıklar

Bu başlıkların hiçbiri teknik ekipçe karara bağlanmamıştır. Her biri pilottan önce kurumun yetkili birimince yazılı karara bağlanmalıdır.

| Başlık | Durum | Not |
|---|---|---|
| İşleme şartı (her kayıt için) | **KURUM KARARI BEKLİYOR** | A9 hukuki şart önermez |
| Aydınlatma metni ve sunulma yolu (panel, masaüstü ilk kullanım) | **KURUM KARARI BEKLİYOR** | Metin hazır olunca A5 ve A6 ekranlara bağlar |
| Saklama ve imha politikası (R-01–R-15 süreleri) | **KURUM KARARI BEKLİYOR** | Teknik öneriler `retention.md` dosyasında |
| İlgili kişi başvuruları (erişim, düzeltme, silme) | **KURUM KARARI BEKLİYOR** | Teknik destek yok: kişi bazlı dışa aktarma ve silme aracı planlı (A2) |
| Veri ihlali ve olay yönetimi, bildirim sorumluları | **KURUM KARARI BEKLİYOR** | Bkz. `pilot-readiness.md` |
| Grup başlığının açık metin tutulması (ADR 0003) | **KURUM KARARI BEKLİYOR** | Kurumsal üst veri olarak kabulü |
| Araştırma verisinin (H1–H4) kişisel veriden ayrılması | **KURUM KARARI BEKLİYOR** | Etik kurul ve izin gerekebilir. Bugün yalnız sentetik veri kullanılıyor. |

## Kalan mahremiyet riskleri (teknik)

- **Üst veri görünürlüğü.** Edge iletişim grafiğini, zamanı ve boyutu görür. Bu, tasarımın kabul ettiği bir risktir (kılavuz §3).
- **Yönetici kötüye kullanımı.** Yönetici içeriği okuyamaz. Onayda parmak izi zorunludur (F-01), ancak kötü niyetli bir yönetici yine de sahte cihaz onaylayabilir ve politikayı değiştirebilir.
- **Yerel kopyalar.** Uç noktalardaki açık kopyalar kurumun cihaz politikasına tabidir.
- **İleri gizlilik yok.** Mesajlaşmada (ADR 0003) ileri gizlilik yoktur. Bir cihaz anahtarı ele geçirilirse o cihaza sarılmış geçmiş mesajlar açılabilir.
