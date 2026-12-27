# ADR 0006 — Boş CIDR listesi: yalnız özel ağlar; yerel kurtarma komutu

**Durum:** Kabul edildi (2026-12-16, A2; bulgu F-05)

**Bağlam.** Kılavuz §3 üretimde açıkça yapılandırılmış izinli CIDR'ler ister. Önceki davranışta hem `GUIDE_ALLOWED_CIDRS` hem politika (`settings.allowed_cidrs`) boşsa API her adrese açıktı (mTLS yine gerekiyordu). Yanlış liste giren yönetici kendini kilitleyebiliyordu ve kurtarma yolu yoktu.

**Karar.**
- İki liste de boşsa varsayılan **yalnız** `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, fc00::/7, ::1/128` (`services::auth::DEFAULT_CIDRS`). "Her adres" ancak açıkça `0.0.0.0/0` / `::/0` yazılarak seçilir.
- Kurulum listesi ve politika listesi doluysa ikisi de uygulanır (kesişim). IPv4-eşlemeli IPv6 adresleri IPv4 olarak denetlenir. Adres yalnız TCP bağlantısından alınır; vekil başlıkları silinir.
- Açık WebSocket'ler 5 sn'de bir ve her `policy.changed` anında oturumu **ve CIDR'i** yeniden denetler; dışarıda kalan soket `session.revoked {reason:"POLICY"}` + kapanma (4001) alır.
- `/health/ready` artık aynı CIDR denetiminden geçer (istemci sertifikası istemez; F-25).
- Kurtarma: `guide-edge admin:recover-network [--cidr <ağ>]...` yalnız düğüm konsolundan çalışır (HTTP karşılığı yok), politika listesini boşaltır (varsayılan geçerli olur) veya verilen ağlara ayarlar, sürümü artırır, `admin.network.recover` denetim olayı yazar ve açık soketleri yeniden denetletir.

**Sonuç.** Kurulumda liste unutulsa da düğüm internete açılmaz. Kurumun özel ağı RFC 1918 dışındaysa (ör. kamuya açık blok kullanan kurum içi ağ) kurulumda `GUIDE_ALLOWED_CIDRS` zorunlu hâle gelir; A7 kurulum belgesine yazmalıdır. Test: `hardening::cidr_default_socket_recheck_and_console_recovery`, `identity::authorization_matrix_rejections`.

**Ek (2026-12-27).** Kurulum listesi (`GUIDE_ALLOWED_CIDRS`, boşsa varsayılan ağlar) artık TLS'den önce denetlenir: dışarıdaki adresin bağlantısı yanıt verilmeden kapanır. Panel politikasının dışında kalan adres TLS'i tamamlar ve 403 `address_not_allowed` alır. Dışarıdan gelen denemeler denetim izine toplu yazılır, her bağlantı için ayrı satır açılmaz.
