# ADR 0003 — Kişisel ve grup mesajlaşması

**Durum:** Kabul edildi (2026-12-16, proje sahibinin talebi)

**Bağlam.** Kılavuz bölüm 1 "Kapsam sınırı" sohbeti ilk sürüm dışında bırakır. Proje sahibi dosya paylaşımının yanında kişisel (1:1) ve grup mesajlaşması istedi. Kaynak hedeflerden hiçbiri düşürülmez; mesajlaşma aynı güven modeline eklenir.

**Karar.**
- Konuşma türleri `DIRECT` (iki kullanıcı, tekil) ve `GROUP` (en çok 64 üye, sahibi üye ekler/çıkarır). Üyelik sürümlüdür (`version`), her değişiklik denetim izine yazılır.
- Uçtan uca şifreleme (`guide.message.v1`, `crates/guide-crypto/src/message.rs`): mesaj başına rastgele 32 bayt anahtar, her üyenin her etkin onaylı cihazına RSA-OAEP(SHA-256) ile sarılır (gönderenin kendi cihazları dahil); içerik AES-256-GCM, rastgele 12 bayt nonce, AAD = JCS(header); gönderen JCS({kind,messageHash}) imzalar. Edge yalnız şifreli kaydı, alıcı cihaz listesini ve teslim durumunu görür.
- Edge doğrulaması: imza ve özet, gönderen cihaz = kimliği doğrulanmış cihaz, `conversationVersion` güncel, alıcı kümesi = konuşmanın o anki etkin cihaz kümesi (eksik veya fazla cihaz → 409, istemci dizini yeniden okur).
- Çevrimdışı teslim: mesaj cihaz başına gelen kutusunda bekler; cihaz `ack` verince teslim sayılır. Tüm alıcılar onayladığında veya mesaj TTL'si (varsayılan 30 gün, yönetici 1–365 gün) dolduğunda şifreli kayıt temizlenir ve imha kaydı yazılır. Teslim edilmiş kopya istemcide kalır (edge TTL'si yerel kopyayı silmez).
- Dosya paylaşımı mesaj içinde `transferIds` ile referans verilir; her dosya hâlâ tek alıcı cihaza giden normal bir aktarımdır (bölüm 1'deki tek alıcı kuralı korunur, grupta cihaz başına ayrı aktarım).
- Grup başlığı edge'de açık metindir (kurumsal üst veri); mesaj içeriği, yanıt referansı ve dosya referansları şifrelidir.
- Yönetici mesaj içeriğine erişemez; panelde yalnız toplu sayılar ve maskeli denetim olayları görünür. Kullanıcı kilitlenince/cihaz iptal edilince yeni mesajlar o cihaza sarılmaz.

**Kalan riskler.** İleri gizlilik (forward secrecy) yoktur: bir cihazın RSA sarma anahtarı ele geçirilirse o cihaza sarılmış geçmiş mesajlar açılabilir (Signal tipi çift mandal ilk sürüm kapsamı dışında). Grup üyeliği edge tarafından belirlenir; kötü niyetli edge yeni bir cihaz ekleyerek sonraki mesajları okuyabilir — istemci yeni cihaz parmak izlerini kullanıcıya gösterir. Zaman, boyut ve iletişim grafiği üst verisi edge'de görünür.

**Testler.** M01 kişisel mesaj çevrimiçi/çevrimdışı teslim, M02 grup (3 üye, 4 cihaz), M03 üye çıkarıldıktan sonra yeni mesaj sarılmaz, M04 bozuk imza/özet/alıcı kümesi reddi, M05 TTL ve tam onay sonrası temizlik, M06 yönetici içerik erişemez.

## Ek: okundu bilgisi (2026-12-17)

**Karar.** WhatsApp ve iMessage'taki gibi uçtan uca "okundu" bilgisi eklendi. Bilgi içerik taşımaz ve teslim (`ack`) modeline paralel çalışır.

- **İletilen veri.** `POST /messages/read` gövdesi `{conversationId, upToMessageId}` olur (`deny_unknown_fields`). İstemci saat göndermez; edge kendi saatiyle damgalar. Edge bunu `message_reads(message_id, user_id, device_id, read_at)` tablosuna yazar. Okuma kullanıcı başına sayılır; çapa mesaj ve ondan önce (edge alış sırasıyla) gelmiş, okuyana sarılmış, başkasının gönderdiği her mesaj işaretlenir.
- **Yetki.** Denetim ack kadar sıkıdır, buna ek olarak üyelik denetlenir.
  - Çağıran konuşmanın şu anki üyesi olmalıdır. Üye olmayan ya da çıkarılmış üye `404` alır, yöneticinin denemesi denetim izine yazılır (`visible()`).
  - Çapa mesaj o konuşmada olmalı ve ya çağıranın kendi mesajı olmalı ya da çağıranın bir cihazına sarılmış olmalıdır; değilse `404`.
  - Okundu durumu `GET /conversations/{id}/receipts` ile okunur. Bu uç yalnız üyelere açıktır ve çağıranın kendi, süresi dolmamış mesajlarını (en yeni 200) verir: teslim edilen ve toplam cihaz, okuyan ve alıcı kullanıcı sayısı.
- **Gerçek zamanlılık.** Edge, gönderenin etkin cihazlarına içeriksiz `message.read` `{conversationId}` olayı yollar; istemci `receipts` ucunu çeker. Olay yalnız sunucudan istemciye gider; sinyal soketinin istemci olay listesi (`CLIENT_EVENTS`), hız sınırı ve çerçeve doğrulamaları değişmedi.
- **Grup.** Bir mesajın "okundu" sayılması için, mesaj saklandığı anda etkin cihazı olan diğer tüm üyelerin (`message_deliveries` içindeki gönderen dışı farklı `user_id`'ler) okuması gerekir. Sonradan eklenen üye paydaya girmez ve o mesajı okundu bildiremez. Gönderim anında etkin cihazı olmayan üye de paydaya girmez. Kısmi sayım ("1/3 okudu") istemci modelinde `readCount`/`recipientUsers` olarak vardır. Okundu bilgisini kapatmış üye paydada kalır; bu yüzden onun bulunduğu grupta mesaj hiç "herkes okudu" olmaz.
- **Kurum politikası.** `settings.read_receipts_enabled` (varsayılan açık) panelin Ayarlar sayfasından ya da `PATCH /admin/settings` `readReceiptsEnabled` ile değişir ve `admin.settings.update` denetim olayına alan adıyla yazılır. Kapalıyken:
  - `POST /messages/read` `403 read_receipts_disabled` döner. Bu yol bilerek seçildi: sessizce yok saymak, istemcinin politikayı yanlış anlamasına yol açardı.
  - `receipts` okuma sayılarını 0 ve `readsVisible: false` verir, `message.read` olayı gönderilmez.
  - Kapatma anında tutulan tüm okundu kayıtları silinir (veri en aza indirme). Yeniden açılınca sayım sıfırdan başlar.
- **Kullanıcı tercihi.** `PATCH /me/preferences {readReceipts}` (varsayılan açık); durum `GET /me` içinde `readReceipts {enabled, organizationEnabled}` olarak döner. Değişiklik `user.preferences.update` olayıyla denetlenir (okuma başına denetim olayı yazılmaz; denetim süresi ≥ 3 yıl olduğundan bu, okundu verisinin saklama kuralını delerdi).
  - Kapatan kullanıcı okundu göndermez. İstemci bildirim yapmaz; yapsa da edge `204` döner ama kaydetmez.
  - WhatsApp kuralı edge'de uygulanır: kapatan kullanıcı başkalarının okundu bilgisini de görmez (`readsVisible: false`, `message.read` yok). Okuma sayısı yalnız tercihi hâlâ açık okuyanları sayar.
- **Saklama.** Okundu kaydı mesajın TTL'si kadar yaşar, şifreli gövdesi kadar değil. Tam teslimde gövde hemen silinse de okundu bilgisi `expires_at`'a kadar görünür. Temizlik işçisi (`cleanup::run_once`) süresi dolmuş mesajların okundu kayıtlarını siler. Edge'de konuşma veya mesaj satırı silme yolu yoktur; mesaj satırı yalnız gövdesi NULL yapılarak kalır. Bu yüzden "mesaj silinince" kuralı TTL dolumu ile karşılanır.
- **İstemci.** Okuyan istemci yalnız sohbet ekrandayken ve uygulama ön plandayken bildirir (`mark_chat_read`; masaüstünde pencere odaktayken). Bildirim yalnız yeni gelen mesaj varsa ve politika ile tercih açıksa gider, sonuç yerel depoya yazılır ve tekrar gönderilmez. Giden balonda üç durum gösterilir: tek tik (gönderildi), çift gri tik (teslim edildi), çift mavi tik (okundu). Erişilebilirlik etiketi "Okundu"dur.

- **Yedek.** Yönetim yedeği (`backup.rs`) içerik gibi okundu kayıtlarını da kopyadan siler; geri dönüşte okundu bilgisi gelmez.
- **İstemci geri dönüşü.** Yerel şifreli depo (`local.enc`) yeni `receipt` ve `readReported` kayıtları içerir. Bu sürümden önceki bir istemci bu dosyayı "bozuk" sayıp açmaz. İstemciyi eski sürüme döndürmek yerel mesaj kopyasının yeniden kurulmasını gerektirir.

**Kalan riskler.** Okundu bilgisi iletişim grafiğine "ne zaman okudu" üst verisini ekler. Edge bunu görür, içerik görmez. Kötü niyetli bir edge sahte okundu bildirebilir; okundu bilgisi imzalı değildir ve kanıt niteliği taşımaz (teslim kanıtı makbuzdur).

**Testler.** `tests/guide/read_receipts.rs`: üye bildirir ve gönderen görür (tam teslim sonrası gövde silinmişken de); üye olmayan reddedilir; çıkarılmış üye reddedilir; kurum politikası kapalıyken 403 ve okuma sayısı gizlenir; kullanıcı tercihi kapalıyken göndermez ve görmez; grup sayımı (0/2 → 1/2 → 2/2, sonradan eklenen paydaya girmez); temizlikte süresi dolan okundu kayıtları silinir. Mobil çekirdek: `crates/guide-mobile-core/tests/e2e_edge.rs` okundu akışı.

## Ek: kişi sabitleme ve v2 koşulları (2026-12-27)

**Bugün.** İstemci her sohbetin kişilerini ilk gördüğünde kendi cihazında sabitler (`peers.json`). Edge listeye başka kişinin cihazını koyarsa gönderim `FOREIGN_DEVICE` ile durur. Bu cihazdan gönderilmiş görünen mesaj yalnız cihazın kendi anahtarıyla doğrulanır; uymazsa `OWN_KEY_MISMATCH` olarak ayrılır. Üye listesini yine edge verir; imzalı üyelik v2 işidir.

Cihaz listesi istenen sohbete ait değilse mesaj da dosya da gönderilmez. `peers.json` yoksa (v0.1.1 profili) sohbetin yerel depodaki üyeleri esas alınır; yerelde de kayıt yoksa ilk görülen kişi sabitlenir. Karşı tarafta onaylı cihaz yoksa gönderim `RECIPIENT_WITHOUT_DEVICE` ile durur.

**Neden v2.** Bugünkü mesajda gönderen sayacı ve önceki mesaja bağ yoktur. Edge bir mesajı saklarsa ya da sırasını değiştirirse alıcı bunu fark etmez. v2'nin kapsamı: gönderen sayacı, önceki mesajın özeti, imzalı üyelik.

**Yayılma koşulları.**
1. Önce v2 okuyabilen istemciler yayılır. 0.1.2 istemcisi v2'yi okuyamaz ama yeni sürümlü mesajı bozuk saymaz: `UNSUPPORTED_VERSION` olarak atlar, onaylamaz, mesaj sunucuda bekler. v0.1.1 istemcisi yeni alanlı mesajda takılır.
2. v2 yazma sunucu ayarıyla açılır. İstemci v2'yi ancak sohbetteki bütün cihazlar v2 bildirdiyse yazar.
3. Geri dönüş ayarı kapatmaktır. Bekleyen v2 mesajları teslim edilene ya da süresi dolana kadar sunucu paketi eski sürüme döndürülmez.
