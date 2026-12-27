# ADR 0009 — P2P yerelliği kurum politikasına bağlı (izinli CIDR)

**Durum:** Kabul edildi (2026-12-17; bulgu F-27)

**Bağlam.** Kılavuz §6.1 doğrudan (P2P) aktarımın yalnız kurum ağı içinde kurulmasını ve yerelliğin kurum politikasıyla (izinli CIDR) doğrulanmasını ister. İstemcinin aday süzgeci yalnız adres aralığına (RFC 1918, ULA, link-local) ve arayüz adına (tünel/overlay dışlaması) bakıyordu. T13'te ULA adresli bir tünel arayüzü (utun8) görüldü: özel adres tek başına "kurum ağının içinde" demek değildir.

**Karar.**
- Edge, onaylı cihaz oturumunun `GET /api/v1/me` yanıtına `p2pPolicy {allowedCidrs, allowMdns, version}` ekler (`guide_contracts::P2pPolicy`). Cihazsız oturumda (yönetici) alan yoktur.
- Kaynak liste: ayarlardaki izinli CIDR listesi (`settings.allowed_cidrs`); boşsa ADR 0006 varsayılanı (RFC 1918 + ULA + loopback, `guide_contracts::DEFAULT_PRIVATE_CIDRS`). Yönetici ayrı `p2p_cidrs` ayarıyla (API `p2pCidrs`, panel "P2P ağları") **yalnız daraltabilir**: her girdi kaynak listedeki bir ağın içinde olmalıdır, değilse 400 `p2p_cidr_outside_allowed`. İzinli liste sonradan daralırsa dışında kalan P2P girdileri politikadan düşer (genişleme olmaz). `GUIDE_ALLOWED_CIDRS` (kurulum listesi) P2P listesine katılmaz; edge'e erişimi sınırlar.
- `allowMdns` (`p2p_allow_mdns`, varsayılan kapalı) kurum kararıdır; istemci politikadaki değeri kullanır.
- İstemci her doğrudan denemeden önce politikayı **taze** okur (`policy.changed` sonrası bayat liste kullanılmaz). Politika alınamazsa (eski edge, ağ hatası) veya liste boşsa P2P denenmez: gönderen `CONNECT_FAILED` ile TCP'ye düşer, alıcı teklifi reddeder; kanıt dosyasına `POLICY_UNAVAILABLE` yazılır.
- Aday süzgeci ve seçili çift denetimi üç koşulun **hepsini** arar: özel/yerel adres (`is_local_ip`; loopback yalnız `allow_loopback` ile), tünel/overlay arayüzü değil (değişmedi; adı boş gelen arayüz de tünel sayılır) ve politika listesinde (`P2pConfig::admits`, IPv4-eşlemeli IPv6 IPv4 olarak). Seçili çiftin iki ucundan biri listede değilse `CONNECT_FAILED` → TCP.

**Sonuç.** Politika P2P'yi yalnız daraltır; `0.0.0.0/0` yazılsa bile genel adresler özel adres süzgecinde kalır. Bilinçli daralma: link-local (fe80::/10, 169.254/16) ADR 0006 varsayılanında yoktur, dolayısıyla varsayılanda artık P2P'ye giremez; kurum isterse izinli listeye ekler. Kurum ağı RFC 1918 dışındaysa P2P için de izinli listeye yazılması gerekir. Testler: `guide-client` `p2p::policy_filter_tests::*`, `tests::p2p_engine::pair_outside_the_policy_is_connect_failed`, edge `findings::me_carries_the_p2p_policy_and_it_only_narrows`. Gerçek iki makineli LAN kanıtı (T13) A0 kabul koşusundadır.

**Windows (27.12.2026).** Kullanılan ICE kitaplığı (webrtc-util 0.12) Windows'ta hiçbir arayüzün adını vermez. Ad bilinmeyince VPN ile kablolu ağ ayırt edilemez, bu yüzden bu arayüzlerden aday toplanmaz. Sonuç: Windows'ta P2P kapalıdır, dosyalar kurum sunucusu üzerinden (TCP) gider. P2P Windows'ta açılacaksa önce arayüz türü ve adı işletim sisteminden okunmalıdır (`GetAdaptersAddresses`).
