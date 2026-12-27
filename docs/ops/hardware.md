# Donanım (kılavuz 9)

## Hedef

| Bileşen | Kaynakta belirtilen (kılavuz 9) | Öneri / not (kaynakta yok) |
|---|---|---|
| Düğüm | 2 × Raspberry Pi 5 **8 GB** | biri etkin yazıcı, biri yedek ([two-node.md](two-node.md)) |
| Depolama | 1 × 1 TB NVMe + PCIe adaptörü | `/var/lib/guide`; SD kart yalnız işletim sistemi için |
| Ağ | gigabit LAN | dışa yalnız TLS portu (8443) |
| Güç | güç kaynağı + UPS | öneri: resmi 27 W USB-C güç kaynağı. UPS kısa kesintileri aşmak içindir; uzun kesintide kontrollü kapanma için USB ya da ağ bağlantılı UPS ve NUT gerekir (aşağıda) |
| Saat | - | öneri: Pi 5 RTC pili (J5 "BAT" bağlayıcısı); internetsiz ağda kurum NTP'si ile birlikte (aşağıda) |
| Soğutma | aktif soğutma | sürekli yükte < 80 °C, `vcgencmd get_throttled` = 0x0 |

## Saat: RTC pili

Aktarım süreleri, sertifikalar, saklama süreleri ve denetim zamanı düğümün saatine dayanır. Pi 5'te saat devresi vardır, ama pil takılı değilse güç
kesildiğinde saat durur. Ağdan saat alınana kadar düğüm geride kalabilir. Resmi pil, J5 bağlayıcısına takılan şarj edilebilir bir lityum mangan hücredir. Şarj
varsayılan olarak kapalıdır; **yalnız bu şarj edilebilir pilde** `/boot/firmware/config.txt` dosyasına `dtparam=rtc_bbat_vchg=3000000` satırı eklenip
yeniden başlatılır. Şarj edilmeyen bir hücrede bu satırı kullanmayın. Kaynak:
[Raspberry Pi belgeleri](https://www.raspberrypi.com/documentation/computers/raspberry-pi.html#real-time-clock-rtc).

Denetim: `sudo hwclock -r` ve `grep . /sys/class/rtc/rtc0/charging_voltage*`. Kurum NTP ayarı: [install.md](install.md#saat). Pilli Pi'nin
kesintiden sonraki saati bu projede ölçülmedi.

## UPS ile kontrollü kapanma (isteğe bağlı)

UPS tek başına düğümü kapatmaz. Pil bitince fiş çekilmiş gibi olur; veritabanı `synchronous=full` ile yazdığı için bu beklenen bir durumdur, ama kontrollü
kapanma değildir. Kontrollü kapanma için UPS'in USB ya da ağ bağlantısı olmalı ve düğümde [NUT](https://networkupstools.org/) çalışmalıdır:

1. `sudo apt install nut`, ardından `/etc/nut/ups.conf` içinde UPS'inizin sürücüsü ve `/etc/nut/upsmon.conf` içinde `SHUTDOWNCMD "/usr/bin/systemctl poweroff"`.
2. Deneme (düğümü **gerçekten kapatır**): `sudo upsmon -c fsd`.
3. Açılıştan sonra `journalctl -b -1 -u guide-edge -n 5` çıktısında "WAL kırpıldı" görülmelidir.
4. Uzun kapanmadan sonra saati denetleyin: `timedatectl`.

NUT ile kapanma bu projede denenmedi: **ÇALIŞTIRILAMADI**. Düğümdeki veritabanı kaydı tamamlanmadan güç giderse edge açılışta uzlaştırma yapar.

## Kapasite

- Aynı anda en çok **512 bağlantı** kabul edilir. 0.1.2 ve sonrasında sınır `GUIDE_MAX_CONNECTIONS` ile değişir ve açık WebSocket bağlantıları bu sayıya girmez ([operations.md](operations.md#bağlantı-sınırları)).
- Pi 5'te 50 sanal kullanıcıyla **dosya aktarımı** ölçüldü ([field-pi5.md](https://github.com/tialkan/guide/blob/main/docs/research/field-pi5.md)).
- Pi 5'te **mesaj yükü ölçülmedi**. Desteklenen kullanıcı sayısı bu yüzden yazılmaz. Büyük bir kuruluma geçmeden önce kendi ağınızda küçük bir grupla deneyin.

## Yerinde doğrulanması gerekenler

**Bütçe satırlarından varlık veya elektriksel uyumluluk çıkarılmaz.** Bir kalemin faturada
bulunması, cihazın teslim edildiğini veya birlikte çalıştığını göstermez. Kurulumdan önce şunlar
yerinde doğrulanır:

- **Sayım:** Pi 5 kartlarının RAM'i (`free -h`, 8 GB). NVMe'nin seri numarası ve kapasitesi (`lsblk`, `smartctl -a /dev/nvme0`).
- **İkinci düğüm:** Kaynakta tek NVMe var. İkinci düğüm için ayrı depolama gerekir; yoksa yalnız
  "NVMe taşıma" geçişi yapılabilir. İkinci düğümün ayrı güç kaynağı ve soğutucusu da kontrol edilir.
- **Güç:** UPS'in iki Pi + ağ anahtarı yükünü taşıdığı test edilir (fiş çekme denemesi). Bu deneme pil süresini ölçer, kontrollü kapanmayı değil. `vcgencmd pmic_read_adc` ile gerilim düşmesi izlenir.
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
