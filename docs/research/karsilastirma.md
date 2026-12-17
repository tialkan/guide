# GUIDE ve benzer çözümler: kısa karşılaştırma

> **Kapsam.** Kurum içi dosya ve mesaj paylaşımında GUIDE'ın yerini göstermek için hazırlanan tek sayfalık özet (17.12.2026). Diğer ürünler için yalnız genel bilinen özellikler yazıldı; sürüme, eklentiye ve kurulum tercihine göre değişenler "yapılandırmaya bağlı" ya da "belirsiz" olarak işaretlendi. Bu tablo ölçüm değildir, ürün testi yapılmadı.

| Eksen | GUIDE | Matrix / Element (kurum içi sunucu) | Nextcloud (kurum içi) | LAN paylaşım aracı (ör. LocalSend) | USB bellek |
|---|---|---|---|---|---|
| İnternet bağımlılığı | Yok; tasarım gereği LAN içi, saha T13'te kurum dışı 0 paket | Kurum içi kurulabilir; federasyon kapatılırsa internet gerekmez | Kurum içi çalışır; uygulama mağazası ve bazı eklentiler dışa bağlanabilir | Yok (aynı ağ) | Yok |
| Uçtan uca şifreleme | Var (dosya ve mesaj); ileri gizlilik yok | Var (Olm/Megolm), ileri gizlilik kısmen var (Megolm oturum düzeyinde) | Varsayılan değil; E2E eklentisi var, kapsamı sınırlı | Taşıma şifreli (TLS); uçtan uca anlamı tek atlamada aynı | Yok; ayrıca disk şifrelemesi gerekir |
| Teslim makbuzu | İmzalı makbuz (alıcı cihaz Ed25519), denetim izinde | Okundu bilgisi var; imzalı makbuz değil | Yok (paylaşım ve erişim kaydı var) | Yok (gönderende tamamlandı bilgisi) | Yok |
| Çevrimdışı alıcı | Edge kuyruğunda TTL süresince bekler | Sunucuda bekler | Sunucuda durur | Yok; iki cihaz aynı anda açık olmalı | Fiziksel teslim |
| Kurulum donanımı | Tek küçük düğüm (Pi 5 ile denendi; önerilen NVMe ve kablolu ağ) | Sunucu + veritabanı; ölçeğe göre | Sunucu + veritabanı + web sunucusu | Yok | Yok |
| Yönetici içerik görebilir mi | Hayır (E2E); ama cihaz onayı ve dizin üzerinden MITM riski var (tehdit modeli §4 a, b) | E2E odalarda hayır; sunucu yöneticisi üst veriyi görür | Evet, E2E kullanılmıyorsa | Sunucu yok | Belleği eline alan görür |
| Mobil | iOS ve Android çekirdeği var; anlık bildirim yok, arka planda bağlantı yok, mobilde P2P yok | Olgun mobil uygulamalar; push için genelde dış sağlayıcı | Olgun mobil uygulamalar | Var | Kısıtlı (adaptör) |
| Denetim izi | Özet zincirli, imzalı kontrol noktalı denetim; kontrol noktası dışa aktarımı operatörde | Sunucu günlükleri; zincirli denetim belirsiz | Denetim eklentisi var; zincirli imza belirsiz | Yok | Yok |
| Lisans | MIT (kök paket); bağımlılıklarda MPL-2.0 (UniFFI) | Açık kaynak (sunucu ve istemci lisansları sürüme göre değişti; güncel lisans belirsiz, kontrol edilmeli) | AGPL-3.0 (sunucu) | Açık kaynak (MIT olduğu bilinir; sürüme göre kontrol edilmeli) | Uygulanamaz |

## GUIDE'ın zayıf yanları (kısaca)

- Tek düğüm; iki düğüm yedekliliği denenmedi (T14), saha SD kart ve Wi-Fi ile yapıldı.
- İleri gizlilik ve ihlal sonrası güvenlik yok; Matrix bu konuda daha ileridedir.
- Mobilde anlık bildirim yok; olgun sohbet uygulamalarının deneyimine bugün ulaşmaz.
- Ekosistem küçük: eklenti, takvim, ortak düzenleme, arama yok. Nextcloud bunları sunar.
- Bağımsız güvenlik incelemesi ve paket imzası yok; Windows ve Linux istemcisi gerçek makinede kanıtlanmadı.
- Edge ve ara CA aynı makinede; edge ele geçirilirse dizin manipülasyonu mümkün (tehdit modeli §4 a).

## GUIDE'ın güçlü yanları (kısaca)

- İnternetsiz, kurum ağı içinde, dış servis ve push sağlayıcısı olmadan çalışır; saha ölçümüyle desteklenir.
- İmzalı teslim makbuzu ve zincirli denetim izi kurumsal kanıt ihtiyacına odaklıdır.
- Aynı LAN'da doğrudan (P2P) aktarım ve kesintide edge yoluna geçiş.
- Küçük donanımda çalışır (Pi 5 ölçümleri `field-pi5.md`).
