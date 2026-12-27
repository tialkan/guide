# GUIDE ve benzer çözümler: kaynaklı karşılaştırma

> **Kapsam.** Kurum içi dosya ve mesaj paylaşımında GUIDE'ın yerini gösterir. İlk sürüm 17.12.2026'da kaynaksız yazılmıştı; 27.12.2026'da her hücre birincil kaynağa bağlandı. Bu tablo ölçüm değildir, ürün testi yapılmadı. Kaynağını açıp okuyamadığımız her bilgi **belirsiz** kaldı. "Belirsiz", ürünün o özelliği taşımadığı anlamına gelmez.

## Tablo

| Eksen | GUIDE | Matrix (Synapse, Element) | Nextcloud | LocalSend | Briar | OnionShare |
|---|---|---|---|---|---|---|
| İnternet bağımlılığı | Yok; saha ölçümünde GUIDE süreçlerinden kurum dışına 0 paket [G1] | Federasyon izinli sunucularla sınırlanabilir [M3]; internetsiz çalışma belirsiz | Kapalı ağ için ayarı var [N4]; eklentilerin durumu belirsiz | Yok, yerel ağda çalışır [L1] | Bluetooth, Wi-Fi ya da bellek kartıyla internetsiz; internet varken Tor üzerinden [B1] | Tor onion hizmeti kullanır [O2]; gönderen bilgisayar internette olmalı [O1] |
| Uçtan uca şifreleme | Dosya ve mesajda var; ileri gizlilik yok [G2] | Odada açılınca Megolm ile [M1]; ileri gizlilik kısmi [M2] | Yalnız istemci uygulamasından ve boş klasörde açılır; tarayıcıda salt okunur [N1] | Cihazdan cihaza HTTPS [L1]; şifreleme kapatılabilir [L2] | Cihazlar arası bütün iletişimde var [B1] | Onion hizmeti ile Tor Browser arasında var [O2] |
| Teslim bildirimi | Alıcı cihazın Ed25519 imzalı makbuzu; imzayı sunucu doğrular [G2] | Okundu bildirimi var [M1]; cihaz imzası taşıyıp taşımadığı belirsiz | Dosya etkinlik kaydı var [N2]; alıcı imzalı makbuz belirsiz | Alıcı isteğe bağlı SHA-256 denetler [L2]; imzalı makbuz belirsiz | belirsiz | belirsiz |
| Çevrimdışı alıcı | Şifreli içerik sunucuda süre sonuna kadar bekler [G1] | İstemci dönünce sunucuyla kaldığı yerden eşitlenir [M1] | Dosya sunucunun yerel ya da harici depolamasında durur [N3] | Alıcı açık olmalı: gönderen onun HTTP sunucusuna yazar [L2] | Yedek bir Android cihaza kurulan Mailbox şifreli mesajı tutar [B2] | Gönderen açık olmalı; bilgisayar uyursa hizmet durur [O1] |
| Kurulum | Tek küçük düğüm; Pi 5 16 GB'ta ölçüldü [G1] | Sunucu; PostgreSQL önerilir, SQLite yalnız deneme içindir [M4] | Web sunucusu, PHP ve veritabanı [N5] | Sunucu yok [L1] | Merkezi sunucu yok [B1] | Üçüncü taraf sunucu yok; gönderenin bilgisayarı sunucudur [O1] |
| Yönetici içeriği görebilir mi | Hayır; ama kötü niyetli yönetici gizli bir cihaz onaylayabilir [G3] | Şifreli odada mesaj içeriği şifreli gider [M1]; görünen üst verinin kapsamı belirsiz | Uçtan uca şifreli klasörde hayır; sunucu taraflı şifreleme kötü niyetli yöneticiye karşı korumaz [N3] | Sunucu ve yönetici yok [L1] | Merkezi sunucu yok [B1] | Üçüncü taraf erişemez [O1] |
| Mobil | iOS ve Android; anlık bildirim ve mobilde P2P yok [G4] | Android uygulaması var [M6]; anlık bildirim APNs ya da GCM gibi dış sağlayıcıdan geçer [M5] | Uygulamalar var; anlık bildirim Nextcloud'un vekil sunucusundan geçer [N6] | Android 7.0 ve iOS 13.0 sonrası [L1] | Android [B3]; iOS belirsiz | Mobil uygulama var [O3] |
| Denetim izi | Özet zincirli, imzalı kontrol noktalı [G3] | belirsiz | İsteğe bağlı `admin_audit` günlüğü [N7]; zincirli imza belirsiz | belirsiz | belirsiz | belirsiz |
| Lisans | EUPL-1.2; bağımlılıklarda MPL-2.0 (UniFFI) [G5] | Synapse: AGPL-3.0 ya da ücretli Element lisansı [M7] | Sunucu: AGPL-3.0 [N8] | Apache-2.0 [L1] | GPL-3.0 ya da sonrası [B3] | GPL-3.0 [O4] |

USB bellek bir yazılım ürünü olmadığı için tabloda yer almaz. Kendi değerlendirmemiz: internet ve kurulum istemez, ama belleği eline alan içeriği okur, teslim kaydı ve denetim izi bırakmaz; disk şifrelemesi ayrıca gerekir.

## Kaynaklar

Hepsine 27.12.2026'da erişildi. Sürüm sütunu, o gün geçerli olan sürümü ya da belgenin kendi sürümünü gösterir. Sürüm yazmayan sayfalarda "sürümsüz" denir.

| No | Kaynak | Sürüm |
|---|---|---|
| G1 | [field-pi5.md](field-pi5.md) | 17.12.2026 ölçümü; paket 0.1.0, koşu sırasında güncellendi |
| G2 | [protocol.md](../crypto/protocol.md) §8, [mimari, teslim kuralı](../design/architecture.md), [tehdit modeli](../security/threat-model.md) §4 c | GUIDE 0.1.1 |
| G3 | [tehdit modeli](../security/threat-model.md) §4 b, e | GUIDE 0.1.1 |
| G4 | [ADR 0011](../adr/0011-mobil.md) | GUIDE 0.1.1 |
| G5 | [LICENSE](../../LICENSE), [NOTICE](../../NOTICE.md) | GUIDE 0.1.1 |
| M1 | [Matrix Client-Server API](https://spec.matrix.org/latest/client-server-api/) | Matrix 1.20 |
| M2 | [Megolm tanımı, Partial Forward Secrecy](https://gitlab.matrix.org/matrix-org/olm/-/blob/master/docs/megolm.md) | sürümsüz |
| M3 | [Synapse yapılandırması, `federation_domain_whitelist`](https://element-hq.github.io/synapse/latest/usage/configuration/config_documentation.html) | Synapse 1.167.1 |
| M4 | [Synapse kurulumu](https://element-hq.github.io/synapse/latest/setup/installation.html) | Synapse 1.167.1 |
| M5 | [Matrix Push Gateway API](https://spec.matrix.org/latest/push-gateway-api/) | Matrix 1.20 |
| M6 | [Element X Android](https://github.com/element-hq/element-x-android) | sürümsüz |
| M7 | [Synapse README](https://github.com/element-hq/synapse/blob/v1.167.1/README.rst) | Synapse 1.167.1 |
| N1 | [Nextcloud: uçtan uca şifreleme](https://docs.nextcloud.com/server/stable/user_manual/en/files/using_e2ee.html) | Nextcloud 35 |
| N2 | [Nextcloud: web arayüzü, etkinlik sekmesi](https://docs.nextcloud.com/server/stable/user_manual/en/files/access_webgui.html) | Nextcloud 35 |
| N3 | [Nextcloud: sunucu taraflı şifreleme](https://docs.nextcloud.com/server/stable/admin_manual/configuration_files/encryption_configuration.html) | Nextcloud 35 |
| N4 | [Nextcloud: `has_internet_connection`](https://docs.nextcloud.com/server/stable/admin_manual/configuration_server/config_sample_php_parameters.html) | Nextcloud 35 |
| N5 | [Nextcloud: sistem gereksinimleri](https://docs.nextcloud.com/server/stable/admin_manual/installation/system_requirements.html) | Nextcloud 35 |
| N6 | [Nextcloud: anlık bildirim v2](https://github.com/nextcloud/notifications/blob/master/docs/push-v2.md) | sürümsüz |
| N7 | [Nextcloud: günlükler](https://docs.nextcloud.com/server/stable/admin_manual/configuration_server/logging_configuration.html) | Nextcloud 35 |
| N8 | [Nextcloud sunucu deposu](https://github.com/nextcloud/server) | 35.0.4 |
| L1 | [LocalSend README](https://github.com/localsend/localsend/blob/v1.19.1/README.md) | 1.19.1 |
| L2 | [LocalSend protokolü](https://github.com/localsend/protocol) | 2.2 |
| B1 | [Briar: nasıl çalışır](https://briarproject.org/how-it-works/) | sürümsüz |
| B2 | [Briar Mailbox](https://briarproject.org/download-briar-mailbox/) | sürümsüz |
| B3 | [Briar, F-Droid sayfası](https://f-droid.org/packages/org.briarproject.briar.android/) | 1.5.24 |
| O1 | [OnionShare: nasıl çalışır](https://docs.onionshare.org/2.7.3/en/features.html) | 2.7.3 |
| O2 | [OnionShare: güvenlik tasarımı](https://docs.onionshare.org/2.7.3/en/security.html) | 2.7.3 |
| O3 | [OnionShare: kurulum](https://docs.onionshare.org/2.7.3/en/install.html) | 2.7.3 |
| O4 | [OnionShare lisansı](https://github.com/onionshare/onionshare/blob/v2.7.3/LICENSE.txt) | 2.7.3 |

## Yakın çalışmalar

- **Briar** internetsiz çalışır, uçtan uca şifrelidir ve farklı saatlerde çevrimiçi olan kişiler için Mailbox sunar [B1] [B2]. "İnternetsiz ve çevrimdışı alıcıya şifreli teslim" bu yüzden GUIDE ile gelen bir yenilik değildir. Briar kişiler arasında, merkezi sunucu olmadan çalışır. GUIDE'da ise kurum cihazı onaylar ve teslimi kaydeder. Proje 9 Temmuz 2026'da bakım kipine geçtiğini, yalnız güvenlik güncellemesi ve hata düzeltmesi yapacağını [duyurdu](https://briarproject.org/news/).
- **OnionShare** dosyayı gönderenin bilgisayarından Tor üzerinden sunar [O1] [O2]. GUIDE'ın tersine kurum ağını değil Tor ağını kullanır ve gönderenin açık kalmasını ister.
- **Signal protokolü**: Double Ratchet, bir anahtar ele geçince eski ve sonraki mesajları koruyacak biçimde anahtarları sürekli yeniler ([tanımı](https://signal.org/docs/specifications/doubleratchet/)). GUIDE bugün bunu sağlamaz [G2].

## GUIDE'ın katkısı

GUIDE yeni bir şifreleme yöntemi ya da ilk internetsiz paylaşım aracı olduğunu öne sürmez. Katkısı, **bilinen parçaların küçük donanımda birleşimi ve ölçümüdür**: kurumun kendi sertifika makamı, alıcı cihazın imzaladığı makbuz, süreli şifreli kuyruk ve doğrudan yoldan sunucu yoluna aynı şifreli parçalarla geçiş tek bir Pi 5'te birlikte çalışır.

Ölçülen ve ölçülmeyen: aktarım, sunucu yükü ve 24 saatlik koşu ölçüldü ([field-pi5.md](field-pi5.md), [soak.md](soak.md)). Bu tablodaki hiçbir ürün aynı donanımda ölçülmedi. "GUIDE merkezi çözümlerden daha hızlı ya da daha verimli" sonucu bu verilerden çıkmaz.

## GUIDE'ın zayıf yanları (kısaca)

- Tek düğüm; iki düğüm yedekliliği denenmedi (T14), saha SD kart ve Wi-Fi ile yapıldı.
- İleri gizlilik ve ihlal sonrası güvenlik yok [G2]; Matrix'te ileri gizlilik kısmen var [M2].
- Mobilde anlık bildirim yok; uygulama kapalıyken gelen mesaj görünmez [G4].
- Doğrudan aktarım 0.1.1'de yalnız otomatik kabul açık komut satırı alıcısında çalışır. Masaüstü ve mobil alıcıya dosya sunucu üzerinden gider.
- Takvim, ortak düzenleme ve eklenti yok.
- Bağımsız güvenlik incelemesi ve paket imzası yok; Windows ve Linux istemcisi gerçek makinede kanıtlanmadı.
- Edge ve ara CA aynı makinede; edge ele geçirilirse dizin manipülasyonu mümkün (tehdit modeli §4 a).

## GUIDE'ın güçlü yanları (kısaca)

- İnternetsiz, kurum ağı içinde, dış servis ve push sağlayıcısı olmadan çalışır; saha ölçümüyle desteklenir [G1].
- İmzalı teslim makbuzu ve zincirli denetim izi kurumsal kayıt ihtiyacına odaklıdır.
- Aynı yerel ağda, koşulları sağlanınca doğrudan (P2P) aktarım ve kesintide edge yoluna geçiş (geçiş sahada tek gözlemle doğrulandı).
- Küçük donanımda çalışır (Pi 5 ölçümleri `field-pi5.md`).
