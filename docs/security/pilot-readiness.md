# GUIDE pilot hazırlık durumu (A9)

> **PİLOT YAPILMADI.** Bu belge kurumsal pilot için önkoşulları ve bugünkü durumu listeler. Gerçek kullanıcıyla, gerçek veriyle veya kurum ağında hiçbir deneme yapılmamıştır.
>
> İzin gelene kadar tek seçenek sentetik verilerle yürütülecek bir laboratuvar senaryosudur (AYBÜ TBMYO laboratuvarı ya da eşdeğer izole ortam). Bu senaryo da **henüz yürütülmemiştir**.

## Karar

**Pilot BLOKE.** Gerekçeler:

1. ~~Açık Yüksek bulgu var (F-01).~~ 17.12.2026: F-01 düzeltildi (`findings.md`); açık Yüksek bulgu yok. Orta: F-07, F-27 17.12.2026 son turda kodda kapatıldı; F-06 kısmi (denetim/imha kaydı/makbuz süreleri uygulandı, değerler kurum kararı; oturum, belirteç, aktarım üst verisi ve hesap temizliği yok); F-10 kısmi (gerçek Windows/Linux koşusu yok). Düşük bulgu açık kalmadı.
2. **Kurum onayı ve veri sorumlusu incelemesi yok.**
3. **Temel bileşenler yok.** Yönetim paneli (G03), masaüstü grafik arayüzü (G04) ve istemci–edge uçtan uca testi yok. Pilot gösterimi bu bileşenler olmadan yapılamaz.

## Önkoşul listesi

| Önkoşul | Durum | Kanıt veya eksik | Sorumlu |
|---|---|---|---|
| Kurum onayı (pilot izni, kapsam, süre, katılımcılar) | **YOK — KURUM KARARI BEKLİYOR** | — | Kurum yönetimi |
| Veri sorumlusu incelemesi (işleme şartı, aydınlatma, saklama süreleri) | **YOK — KURUM KARARI BEKLİYOR** | `privacy-register.md`, `retention.md` taslak | Veri sorumlusu, KVKK irtibat kişisi |
| Etik kurul veya araştırma izni (H1–H4 ölçümleri gerçek kullanıcıyla yapılacaksa) | **YOK — KURUM KARARI BEKLİYOR** | — | Proje yürütücüsü |
| Açık kritik bulgu yok | Sağlandı (iç incelemede kritik bulgu bulunmadı) | `findings.md` | A9 |
| Açık yüksek bulgu yok | Sağlandı (17.12.2026; F-01 düzeltildi) | `findings.md` | A2, A5 |
| Bağımsız güvenlik değerlendirmesi | **YAPILMADI** | `owasp-matrix.md` §3 | Kurum / dış hizmet |
| Yedekten dönüş provası | **Yerel prova (17.12.2026):** `backup:create`/`backup:restore` (şifreli, içerik hariç) edge testi `hardening::backup_excludes_content_and_restore_fails_open_work_explicitly` ve kabul T12 (e) kolunda; gerçek Pi'de prova yok. Açılış uzlaştırması var (`tests/guide/transfers.rs::startup_reconciliation_health_and_dashboard`). | §9 yönetim yedeği, göç öncesi yedek, önceki pakete dönüş | A7, A8 |
| Erişim iptali | **Kısmen kanıtlı.** Kullanıcı kilitleme, oturum kapatma, cihaz iptali ve servis anahtarı iptali entegrasyon testinde var (`tests/guide/identity.rs::authorization_matrix_rejections`). Açık soketin kapanması da test edildi (`tests/guide/transfers.rs::online_route_signaling_and_fallback`). Panelden yapılamıyor (panel yok). Kilitlenen kullanıcının aktarımları `USER_LOCKED` ile durur (F-17, `tests/guide/findings.rs::locking_a_user_fails_their_open_transfers`). CIDR kurtarma komutu var (F-05, ADR 0006). | — | A2, A5, A7 |
| Kullanıcı eğitimi (parmak izi karşılaştırma, kayıt kodu, "Teslim edildi" anlamı, yerel kopya sorumluluğu) | **YOK** | Eğitim metni ve ekran akışları panel ve masaüstüyle birlikte hazırlanacak | A5, A6, kurum BT birimi |
| Yönetici eğitimi (CA'nın çevrimdışı saklanması, kontrol noktası kopyalama, `audit:verify`, temizlik izleme) | **YOK** | `docs/ops` yok | A7 |
| Olay sorumluları (güvenlik olayı, veri ihlali bildirimi, hizmet kesintisi, anahtar ele geçirilmesi) | **YOK — KURUM KARARI BEKLİYOR** | Aşağıdaki tabloda roller boş bırakıldı | Kurum |
| İşletim rehberi (kurulum, sertifika yenileme, kurtarma, geri alma, ikinci düğüm) | **YOK** | `docs/ops/install.md` yok | A7 |
| Dış ağa veri çıkışı yok (T13) | **ÇALIŞTIRILAMADI** | Ağ gözlemi yapılmadı | A8 |
| Pilot gösterim senaryosu belgesi | **YOK** | `docs/research/pilot.md` (A8 sorumluluğunda) | A8 |

## Olay sorumluları (doldurulacak)

| Olay türü | Birincil sorumlu | Yedek | Bildirim yolu |
|---|---|---|---|
| Kişisel veri ihlali | KURUM KARARI BEKLİYOR | KURUM KARARI BEKLİYOR | KURUM KARARI BEKLİYOR |
| Cihaz veya anahtar kaybı | KURUM KARARI BEKLİYOR | — | Yönetici cihazı iptal eder (`PATCH /admin/devices/{id}`, `action=revoke`) |
| CA anahtarının ele geçirilmesi | KURUM KARARI BEKLİYOR | — | Tüm cihazların yeniden kaydı. Prosedür yok (A7). |
| Denetim zinciri doğrulama hatası | KURUM KARARI BEKLİYOR | — | `audit:verify` çıktısı. Uyarı mekanizması yok. |
| Hizmet kesintisi ve disk dolması | KURUM KARARI BEKLİYOR | — | `/health/ready` 503. Panelde gösterim planlı. |

## Sentetik laboratuvar senaryosu (izin yokken)

Kılavuz §11.3'teki gösterim akışı aşağıda tablo olarak verilmiştir. **Hiçbir adım yürütülmedi.** Her adımın bugünkü önkoşulu yazılıdır.

| Adım | Beklenen | Bugünkü durum |
|---|---|---|
| 1. Yönetici iki sentetik kullanıcı ve cihazı onaylar | Panelde parmak izi karşılaştırması ile onay | Yalnız API ve CLI var. Panel yok. F-01 düzeltilmeli. |
| 2. Birinci kullanıcı 10 MB dosyayı doğrudan (P2P) yollar | Seçili yerel ICE çifti, edge'de parça yok | WebRTC yok. Bugün TCP'ye düşer. Edge tarafı P2P durum yolu test edildi (`direct_route_delivery_without_edge_chunks`). |
| 3. İkinci kullanıcı kapanır, 100 MB kuyruğa girer, gönderen kapanır, edge yeniden başlar, alıcı alır | Makbuz ve temizlik | Edge düzeyinde test var (`offline_store_delivery_survives_restart_and_is_cleaned`, 3 parça). İstemciyle uçtan uca test `#[ignore]`. |
| 4. Yönetici makbuzu, temizliği ve maskeli izi gösterir | Panel | Panel yok. API var (`/admin/audit`). |
| 5. Otomatik TCP geçişi | `CONNECT_FAILED` sonrası UPLOADING/TCP | Edge düzeyinde test var (`online_route_signaling_and_fallback`). |
| 6. Süre dolumu, iptal, 1 GB raporu | Bölüm 11 | TTL ve iptal edge testlerinde var. 1 GB ölçümü yok (A8). |

**Sentetik veri kuralı.** Sabit tohumla üretilmiş baytlar ve uydurma kullanıcı adları kullanılır. Gerçek kişi adı, gerçek belge veya kurum ağı kullanılmaz. Sertifikalar yalnız laboratuvar CA'sından çıkarılır.

## Blokajın kalkması için gerekenler

1. F-01 kapatılmalı ve olumsuz testi A0 koşusunda geçmeli.
2. Kurum onayı ve veri sorumlusu kararı yazılı olarak alınmalı. Bu belgedeki **KURUM KARARI BEKLİYOR** satırları doldurulmalı.
3. Panel, masaüstü uygulaması ve uçtan uca test tamamlanmalı. T01–T11 ve T13 yerel olarak geçmeli (kılavuz §12).
4. Orta önemdeki bulgulardan F-06 (kalan saklama sınıfları) ve F-10 (Windows/Linux anahtar deposunun gerçek OS kanıtı) kısmi; kurum ya hedef platformda koşu kanıtı istemeli ya da kabul kararı vermeli. Saklama süreleri (`retention.md` varsayılanları), `directory_scope` ve P2P ağları (`p2p_cidrs`) kurum kararıdır. Kabul edilen risk bu belgeye yazılmalı.
