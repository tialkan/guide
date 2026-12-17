# Log döndürme

GUIDE edge loglarını dosyaya yazmaz: `LOG_CHANNEL=stderr` ile systemd journald'a gider.
Bu yüzden logrotate kuralı **gerekmez**. Boyut ve saklama süresi `ops/journald/guide.conf`
(`/etc/systemd/journald.conf.d/guide.conf`) ile sınırlanır: en çok 500 MB, 30 gün.

Okuma: `journalctl -u guide-edge -e`, dışa aktarma: `journalctl -u guide-edge --since today -o json`.
Loglar dosya içeriği, parola, belirteç veya anahtar içermez (docs/security/data-inventory.md).
