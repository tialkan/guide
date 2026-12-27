# GUIDE ve kamu mevzuatı eşlemesi

> **Durum: TASLAK, hukuki görüş bekliyor.** Bu tablo teknik ekibin hazırladığı bir soru listesidir. Hukuki değerlendirme değildir ve GUIDE'ın bir mevzuat şartını yerine getirdiği anlamına gelmez.
>
> Metinler 27.12.2026'da aşağıdaki kaynaklardan okundu. Kullanmadan önce kurumun hukuk birimi güncel metni yeniden açmalıdır.
>
> **Karşılık** sütunu yalnız koddaki durumu anlatır. Bunun maddeye yetip yetmediğine kurum karar verir.

## Eşleme

| Madde | Konu (özet) | Resmî kaynak | GUIDE'daki karşılık | Açık soru | Durum |
|---|---|---|---|---|---|
| Kodlu veya kriptolu haberleşme yönetmeliği m.6/7 | Kamu kurumlarının kullandığı kriptolu haberleşme sistemlerinde Türkiye'de tasarlanıp üretilen milli kripto cihazı esas alınır | [K1] | GUIDE açık algoritmalar kullanan bir yazılımdır (`docs/crypto/protocol.md`). Milli kripto onayı yoktur | **İlk sorulacak soru budur.** Kural bir kurumun iç ağında çalışan yazılıma uygulanır mı? Uygulanırsa kamuda kullanım engellenir mi? | hukuki görüş bekliyor |
| Aynı yönetmelik m.7/1, m.7/3 ve kod ya da anahtarın teslimi | Üretici izin alır, kod ya da kriptoyu Kuruma teslim eder; değişiklik onaya bağlıdır | [K1] | İçerik anahtarları cihazda üretilir. Ne edge ne proje ekibi onlara sahiptir, bu yüzden teslim edilebilecek ortak bir anahtar yoktur | Açık kaynak yazılım "cihaz/sistem", proje ekibi "üretici" sayılır mı? Uçtan uca şifrelemede anahtar teslimi ne anlama gelir? | hukuki görüş bekliyor |
| Aynı yönetmelik m.7/2 | İşletmeci altyapısı kullanmayan bina, depo, garaj gibi lokal alanlardaki sistemler için izin gerekmez | [K1] | Edge ve istemciler kurumun yerel ağında çalışır, bulut hizmeti kullanılmaz. Erişim izinli ağlarla sınırlanır (`GUIDE_ALLOWED_CIDRS`, ADR 0006) | Çok binalı kampüs lokal alan sayılır mı? Yerleşkeler arası kiralık hat ya da VPN istisnayı kaldırır mı? | hukuki görüş bekliyor |
| 5809 sayılı Kanun m.39 | Belirli kurumlar dışında kriptolu haberleşmenin usulünü BTK belirler | [K2] | Yukarıdaki üç satır | GUIDE bu madde anlamında "elektronik haberleşme hizmeti içinde" mi çalışır? | hukuki görüş bekliyor |
| 7545 sayılı Siber Güvenlik Kanunu m.7 | Kamu kurumlarında ve kritik altyapıda kullanılacak siber güvenlik ürünleri yetkili ve belgeli uzman, üretici ya da şirketten alınır | [K3] | GUIDE'ın ve proje ekibinin böyle bir yetkisi ya da belgesi yoktur | GUIDE "siber güvenlik ürünü" sayılır mı? Bedelsiz bir araştırma pilotu tedarik sayılır mı? | hukuki görüş bekliyor |
| 7545 sayılı Kanun m.7, bildirim | Açıklık ve siber olay gecikmeden Başkanlığa bildirilir | [K3] | Retler ve yönetim işlemleri denetim izindedir. Dışarıya bildirim gönderen bir işlev yoktur | Bildirimi kim, hangi yolla yapar? | hukuki görüş bekliyor |
| Bilgi ve İletişim Güvenliği Rehberi, tedbir 4.2.1.1 | Gizlilik içeren kurumsal haberleşmede sunucusu kurumun kontrolünde olan mesajlaşma uygulaması istenir | [K4] | Sunucu kurumun donanımında ve ağında çalışır. İçerik uçtan uca şifrelidir | Rehberin aynı başlıktaki öteki tedbirleri ve kurumun varlık grubu hangi ek denetimleri getirir? | hukuki görüş bekliyor |
| 6698 sayılı Kanun (KVKK) m.12 | Veri sorumlusu uygun güvenlik düzeyi için teknik ve idari tedbir alır | [K5] | Teknik tedbirler `owasp-matrix.md` §2 içinde listelenir. İdari tedbirler kurumundur | Tedbirlerin kurumun riskine yeterliliği | hukuki görüş bekliyor |
| 6698 sayılı Kanun m.7/1 | İşleme sebebi kalkınca veri silinir, yok edilir ya da anonimleştirilir | [K5] | Dosya ve mesaj gövdesi süresinde silinir. Aktarım ve mesaj üst verisi ile hesaplar için silme işi yoktur (F-06, `retention.md`) | Üst verinin süresi ne olmalı? | hukuki görüş bekliyor |
| Silme, yok etme ve anonimleştirme yönetmeliği m.7/3 | Silme işlemlerinin kaydı en az üç yıl saklanır | [K6] | İmha kaydı en az 1096 gün tutulur. Oturum gibi kısa ömürlü satırlar için günlük toplam sayı denetim izine yazılır | Toplu sayı yeterli kayıt mıdır? Madde bütün denetim izi için de üç yıl gerektirir mi? | hukuki görüş bekliyor |
| Aynı yönetmelik m.11 | Periyodik imha aralığı en çok altı aydır | [K6] | Temizlik işi 30 saniyede bir çalışır; yalnız silme kuralı olan sınıfları kapsar | Kalan sınıfların periyodik imhası nasıl yapılır? | hukuki görüş bekliyor |

## Kaynaklar

- **[K1]** Kamu Kurum ve Kuruluşları ile Gerçek ve Tüzel Kişilerin Elektronik Haberleşme Hizmeti İçinde Kodlu veya Kriptolu Haberleşme Yapma Usul ve Esasları Hakkında Yönetmelik, Resmî Gazete 23.10.2010, sayı 27738. Metin, [Resmî Gazete nüshasının TÜRMOB arşivindeki kopyasından](https://www.turmob.org.tr/arsiv/mbs/resmigazete/27738-27738-2.doc) okundu. **Ocak 2018 değişikliği bu çalışmada incelenmedi**; güncel metin mevzuat.gov.tr'den alınmalıdır.
- **[K2]** 5809 sayılı Elektronik Haberleşme Kanunu, [mevzuat.gov.tr](https://www.mevzuat.gov.tr/mevzuatmetin/1.5.5809.pdf).
- **[K3]** 7545 sayılı Siber Güvenlik Kanunu, [Resmî Gazete 19.03.2025, sayı 32846](https://www.resmigazete.gov.tr/eskiler/2025/03/20250319-1.htm). Sonraki değişiklikler incelenmedi.
- **[K4]** Bilgi ve İletişim Güvenliği Rehberi, [Siber Güvenlik Başkanlığı](https://cdn.siberguvenlik.gov.tr/public/docs/bg_rehber.pdf). Rehberin kendisi bu çalışmada açılmadı. Tedbir, Başkanlığın 02.07.2026 tarihli Sıkça Sorulan Sorular belgesindeki (sürüm 1.1) alıntıdan okundu.
- **[K5]** 6698 sayılı Kişisel Verilerin Korunması Kanunu, [mevzuat.gov.tr](https://www.mevzuat.gov.tr/mevzuatmetin/1.5.6698.pdf).
- **[K6]** Kişisel Verilerin Silinmesi, Yok Edilmesi veya Anonim Hale Getirilmesi Hakkında Yönetmelik, [Resmî Gazete 28.10.2017, sayı 30224](https://www.resmigazete.gov.tr/eskiler/2017/10/20171028-10.htm). Sonraki değişiklikler incelenmedi.
