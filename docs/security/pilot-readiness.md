# GUIDE pilot hazırlık durumu (A9)

> **PİLOT YAPILMADI.** Bu belge kurumsal pilot için önkoşulları ve bugünkü durumu listeler. Gerçek kullanıcıyla, gerçek veriyle veya kurum ağında hiçbir deneme yapılmamıştır.
>
> İzin gelene kadar tek seçenek sentetik verilerle yürütülecek bir laboratuvar senaryosudur (AYBÜ TBMYO laboratuvarı ya da eşdeğer izole ortam). Bu senaryo bir pilot gösterimi olarak **henüz yürütülmemiştir**; adımların teknik karşılıkları kabul testlerinde ve Pi 5 sahasında ayrı ayrı sınandı (aşağıdaki tablo).
>
> Durum sütunları 22.12.2026'da güncellendi; mevzuat, sertifika ve cihaz değişimi satırları 27.12.2026'da eklendi.
>
> Kaynak ağaç özeti (`treeDigest`) 23.12.2026'dan beri panel dosyalarını (`resources/`, `public/`) da kapsar; daha eski kanıtlardaki özetler önceki yöntemle üretilmiştir ve yenileriyle karşılaştırılamaz.

## Karar

**Pilot BLOKE.** Gerekçeler:

1. ~~Açık Yüksek bulgu var (F-01).~~ 17.12.2026: F-01 düzeltildi (`findings.md`); açık Yüksek bulgu yok. Orta: F-07, F-27 17.12.2026 son turda kodda kapatıldı; F-06 kısmi (denetim/imha kaydı/makbuz süreleri uygulandı, değerler kurum kararı; oturum, belirteç, aktarım üst verisi ve hesap temizliği yok); F-10 kısmi (gerçek Windows/Linux koşusu yok). Düşük bulgu açık kalmadı. 27.12.2026: oturum ve belirteç temizliği eklendi; F-22 kısmi (istemci cihaz anahtarını yenilemiyor).
2. **Kurum onayı ve veri sorumlusu incelemesi yok.**
3. **Bağımsız değerlendirme ve hedef platform kanıtı yok.** Yönetim paneli (G03), masaüstü uygulaması (G04) ve uçtan uca testler artık var. Ancak masaüstü penceresi üzerinden uçtan uca akış ayrıca koşulmadı, gerçek Windows ve Linux makinelerinde kurulum denenmedi (T14).

## Önkoşul listesi

| Önkoşul | Durum | Kanıt veya eksik | Sorumlu |
|---|---|---|---|
| Kurum onayı (pilot izni, kapsam, süre, katılımcılar) | **YOK — KURUM KARARI BEKLİYOR** | — | Kurum yönetimi |
| Veri sorumlusu incelemesi (işleme şartı, aydınlatma, saklama süreleri) | **YOK — KURUM KARARI BEKLİYOR** | `privacy-register.md`, `retention.md` taslak | Veri sorumlusu, KVKK irtibat kişisi |
| Etik kurul veya araştırma izni (H1–H4 ölçümleri gerçek kullanıcıyla yapılacaksa) | **YOK — KURUM KARARI BEKLİYOR** | — | Proje yürütücüsü |
| Kriptolu haberleşme izni (5809 sayılı Kanun m.39 ve bağlı yönetmelik; milli kripto kuralı ve lokal alan istisnası) | **YOK, HUKUKİ GÖRÜŞ BEKLİYOR** | `mevzuat-eslemesi.md`; sorular yazıldı, görüş alınmadı | Kurum hukuk birimi |
| Siber güvenlik ürünü tedarik şartı (7545 sayılı Kanun m.7) | **YOK, HUKUKİ GÖRÜŞ BEKLİYOR** | `mevzuat-eslemesi.md`; GUIDE'ın yetki belgesi yok | Kurum hukuk birimi |
| Cihaz sertifikaları (90 gün) | **Kodda hazır, dağıtım bekliyor** | v0.1.1 cihazları sertifikaları bitmeden 0.1.2'ye geçmeli (`../release/v0.1.2.md`) | Kurum BT birimi |
| Cihaz değişimi yönergesi: mesaj geçmişi yalnız cihazda durur, kaybolan ya da değişen cihazdan geri gelmez | **Belge var, kullanıcıya duyurulmadı** | `../desktop/client.md`; taşıma ya da dışa aktarma işlevi yok | Kurum BT birimi |
| Açık kritik bulgu yok | Sağlandı (iç incelemede kritik bulgu bulunmadı) | `findings.md` | A9 |
| Açık yüksek bulgu yok | Sağlandı (17.12.2026; F-01 düzeltildi) | `findings.md` | A2, A5 |
| Bağımsız güvenlik değerlendirmesi | **YAPILMADI** | `owasp-matrix.md` §3 | Kurum / dış hizmet |
| Yedekten dönüş provası | **Yerel prova (17.12.2026):** `backup:create`/`backup:restore` (şifreli, içerik hariç) edge testi `hardening::backup_excludes_content_and_restore_fails_open_work_explicitly` ve kabul T12 (e) kolunda; gerçek Pi'de prova yok. Açılış uzlaştırması var (`tests/guide/transfers.rs::startup_reconciliation_health_and_dashboard`). | §9 yönetim yedeği, göç öncesi yedek, önceki pakete dönüş | A7, A8 |
| Erişim iptali | **Kısmen kanıtlı.** Kullanıcı kilitleme, oturum kapatma, cihaz iptali ve servis anahtarı iptali entegrasyon testinde var (`tests/guide/identity.rs::authorization_matrix_rejections`). Açık soketin kapanması da test edildi (`tests/guide/transfers.rs::online_route_signaling_and_fallback`). Bu işlemler panelde de var (kullanıcı durumu, oturum kapatma, cihaz ve servis anahtarı iptali). Kilitlenen kullanıcının aktarımları `USER_LOCKED` ile durur (F-17, `tests/guide/findings.rs::locking_a_user_fails_their_open_transfers`). CIDR kurtarma komutu var (F-05, ADR 0006). | — | A2, A5, A7 |
| Kullanıcı eğitimi (parmak izi karşılaştırma, kayıt kodu, "Teslim edildi" anlamı, yerel kopya sorumluluğu) | **YOK** | Panel ve masaüstü hazır; eğitim metni yazılmadı | A5, A6, kurum BT birimi |
| Yönetici eğitimi (CA'nın çevrimdışı saklanması, kontrol noktası kopyalama, `audit:verify`, temizlik izleme) | **YOK** (belge var, eğitim verilmedi) | `docs/ops/operations.md`, `docs/ops/backup-restore.md` | A7 |
| Olay sorumluları (güvenlik olayı, veri ihlali bildirimi, hizmet kesintisi, anahtar ele geçirilmesi) | **YOK — KURUM KARARI BEKLİYOR** | Aşağıdaki tabloda roller boş bırakıldı | Kurum |
| İşletim rehberi (kurulum, sertifika yenileme, kurtarma, geri alma, ikinci düğüm) | **Var.** İkinci düğüme geçiş gerçek donanımda, geri yükleme Pi'de denenmedi. | `docs/ops/install.md`, `operations.md`, `backup-restore.md`, `rollback.md`, `two-node.md` | A7 |
| Dış ağa veri çıkışı yok (T13) | **Pi'de GEÇTİ, yerelde KISMİ** | Pi'de GUIDE süreçlerinden dış paket, DNS ve STUN 0 (`docs/research/field-pi5.md`); geliştirme Mac'inde paket yakalama yok | A8 |
| Pilot gösterim senaryosu belgesi | **YOK** | `docs/research/pilot.md` (A8 sorumluluğunda) | A8 |

## Olay sorumluları (doldurulacak)

| Olay türü | Birincil sorumlu | Yedek | Bildirim yolu |
|---|---|---|---|
| Kişisel veri ihlali | KURUM KARARI BEKLİYOR | KURUM KARARI BEKLİYOR | KURUM KARARI BEKLİYOR |
| Cihaz veya anahtar kaybı | KURUM KARARI BEKLİYOR | — | Yönetici cihazı iptal eder (`PATCH /admin/devices/{id}`, `action=revoke`) |
| CA anahtarının ele geçirilmesi | KURUM KARARI BEKLİYOR | — | Tüm cihazların yeniden kaydı. Kök CA'nın yeniden kurulması `docs/ops/backup-restore.md` içinde; ele geçirilmeye özel ayrı bir prosedür yok (A7). |
| Denetim zinciri doğrulama hatası | KURUM KARARI BEKLİYOR | — | `audit:verify` çıktısı. Uyarı mekanizması yok. |
| Hizmet kesintisi ve disk dolması | KURUM KARARI BEKLİYOR | — | `/health/ready` 503. Panelin Genel bakış sayfası disk ve kuyruk durumunu gösterir, `ops/disk-alarm.sh` journald'a uyarı yazar. |

## Sentetik laboratuvar senaryosu (izin yokken)

Kılavuz §11.3'teki gösterim akışı aşağıda tablo olarak verilmiştir. Senaryo **bütün olarak yürütülmedi**. Tablo her adımın bugünkü teknik karşılığını gösterir; bu kanıtlar pilot yerine geçmez.

| Adım | Beklenen | Bugünkü durum |
|---|---|---|
| 1. Yönetici iki sentetik kullanıcı ve cihazı onaylar | Panelde parmak izi karşılaştırması ile onay | Panel var; onay parmak izi ister (F-01 düzeltildi, `panel::device_approval_requires_the_key_fingerprint`). |
| 2. Birinci kullanıcı 10 MB dosyayı doğrudan (P2P) yollar | Seçili yerel ICE çifti, edge'de parça yok | P2P var. Mac ile Pi arasında 10 ve 100 MB doğrudan gitti, edge'e giden parça 0 (T04 KISMİ: Mac tarafında tünel arayüzünün dışlanması paket düzeyinde gözlenmedi). |
| 3. İkinci kullanıcı kapanır, 100 MB kuyruğa girer, gönderen kapanır, edge yeniden başlar, alıcı alır | Makbuz ve temizlik | Edge düzeyinde test var (`offline_store_delivery_survives_restart_and_is_cleaned`, 3 parça) ve gerçek süreçlerle T06 GEÇTİ. |
| 4. Yönetici makbuzu, temizliği ve maskeli izi gösterir | Panel | Panelde maskeli denetim ve aktarım görünümü var (`panel::the_audit_view_is_masked_and_cursor_paged`, T10 GEÇTİ). |
| 5. Otomatik TCP geçişi | `CONNECT_FAILED` sonrası UPLOADING/TCP | Edge düzeyinde test var (`online_route_signaling_and_fallback`); T05 yerelde ve Pi sahasında GEÇTİ (saha tek gözlem). |
| 6. Süre dolumu, iptal, 1 GB raporu | Bölüm 11 | TTL ve iptal edge testlerinde var. 1 GB dosya P2P ile ölçüldü; 1 GB merkezi yol (TCP/STORE) hücreleri koşulmadı. |

**Sentetik veri kuralı.** Sabit tohumla üretilmiş baytlar ve uydurma kullanıcı adları kullanılır. Gerçek kişi adı, gerçek belge veya kurum ağı kullanılmaz. Sertifikalar yalnız laboratuvar CA'sından çıkarılır.

## Blokajın kalkması için gerekenler

1. ~~F-01 kapatılmalı ve olumsuz testi A0 koşusunda geçmeli.~~ Tamam (17.12.2026).
2. Kurum onayı ve veri sorumlusu kararı yazılı olarak alınmalı. Bu belgedeki **KURUM KARARI BEKLİYOR** satırları doldurulmalı.
3. T01–T11 ve T13 yerel olarak geçmeli (kılavuz §12). Bugün T04, T05B ve T13 yerelde KISMİ, diğerleri GEÇTİ. Panel ve masaüstü uygulaması tamamlandı; masaüstü penceresi üzerinden uçtan uca akış ayrıca denenmeli.
4. Orta önemdeki bulgulardan F-06 (kalan saklama sınıfları) ve F-10 (Windows/Linux anahtar deposunun gerçek OS kanıtı) kısmi; kurum ya hedef platformda koşu kanıtı istemeli ya da kabul kararı vermeli. Saklama süreleri (`retention.md` varsayılanları), `directory_scope` ve P2P ağları (`p2p_cidrs`) kurum kararıdır. Kabul edilen risk bu belgeye yazılmalı.
