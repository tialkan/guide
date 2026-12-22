# Donanım (kılavuz 9)

## Hedef

| Bileşen | Kaynakta belirtilen (kılavuz 9) | Öneri / not (kaynakta yok) |
|---|---|---|
| Düğüm | 2 × Raspberry Pi 5 **8 GB** | biri etkin yazıcı, biri yedek ([two-node.md](two-node.md)) |
| Depolama | 1 × 1 TB NVMe + PCIe adaptörü | `/var/lib/guide`; SD kart yalnız işletim sistemi için |
| Ağ | gigabit LAN | dışa yalnız TLS portu (8443) |
| Güç | güç kaynağı + UPS | öneri: resmi 27 W USB-C güç kaynağı; UPS en az 5 dk dayanmalı (kontrollü kapanma: SIGTERM, WAL kırpma) |
| Soğutma | aktif soğutma | sürekli yükte < 80 °C, `vcgencmd get_throttled` = 0x0 |

## Yerinde doğrulanması gerekenler

**Bütçe satırlarından varlık veya elektriksel uyumluluk çıkarılmaz.** Bir kalemin faturada
bulunması, cihazın teslim edildiğini veya birlikte çalıştığını göstermez. Kurulumdan önce şunlar
yerinde doğrulanır:

- **Sayım:** Pi 5 kartlarının RAM'i (`free -h`, 8 GB). NVMe'nin seri numarası ve kapasitesi (`lsblk`, `smartctl -a /dev/nvme0`).
- **İkinci düğüm:** Kaynakta tek NVMe var. İkinci düğüm için ayrı depolama gerekir; yoksa yalnız
  "NVMe taşıma" geçişi yapılabilir. İkinci düğümün ayrı güç kaynağı ve soğutucusu da kontrol edilir.
- **Güç:** UPS'in iki Pi + ağ anahtarı yükünü taşıdığı test edilir (fiş çekme denemesi). `vcgencmd pmic_read_adc` ile gerilim düşmesi izlenir.
- **PCIe:** `lspci` çıktısında NVMe denetleyicisi görünmelidir. `dmesg | grep -i nvme` hatasız olmalıdır.
- **Isı:** 30 dk yük (başka bir makineden `cargo xtask bench --profile remote`) sırasında `vcgencmd measure_temp` < 80 °C olmalıdır.

## Pi 5 yoksa

Ön test Pi 4 8 GB ya da geliştirme makinesiyle yapılır. Sonuçlar **ayrı etiketlenir**
(`environment.json` → `cpu`, `model`) ve Pi 5 sonucu yerine geçmez. Bu depodaki ölçümler
(bench smoke) Apple M serisi bir geliştirme makinesindendir.

## Durum

Yazılım bir Raspberry Pi 5 16 GB (SD kart, Wi-Fi) üzerinde kuruldu ve 24 saat çalıştı (`evidence/pi/`,
`docs/research/soak.md`). Yukarıdaki hedef donanımın kendisi (iki 8 GB kart, NVMe, kablolu ağ, UPS) henüz
doğrulanmadı: **ÇALIŞTIRILAMADI**.
