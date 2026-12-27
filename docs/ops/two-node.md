# İki düğüm: tek etkin yazıcı ve kontrollü geçiş (kılavuz 9)

## Model

- Her Pi'nin kendi `GUIDE_NODE_ID` değeri vardır (`edge-1`, `edge-2`). Aynı anda **tek etkin yazıcı** çalışır.
  `edge.lock` aynı veri dizininde ikinci bir `serve`, `migrate` veya `backup:restore` başlatılmasını
  reddeder (ADR 0008).
- İstemciler kurum içindeki sabit hizmet adını kullanır: `guide.kurum.local` (= `APP_URL`).
  Geçişte yalnız bu adın DNS kaydı değişir. Sunucu sertifikası iki düğümde de aynı adı taşır.
- SQLite WAL dosyası **ağ diskiyle paylaşılmaz**. Her düğümün kendi yerel NVMe'si vardır. Veri ya
  tutarlı bir anlık kopyayla aktarılır ya da NVMe fiziksel olarak taşınır.

## Planlı geçiş adımları (edge-1 → edge-2)

Ön hazırlık:
- edge-2'ye aynı sürümün paketi [install.md](install.md) §1–§4'e göre kurulur (`install.sh --no-start`).
- `GUIDE_NODE_ID=edge-2` yazılır; aynı `APP_URL`, sunucu sertifikası, ara CA, `audit.key`, `APP_KEY`
  ve `backup.key` kullanılır.
  `install.sh` edge-2'de yeni anahtarlar üretir; edge-1'inkiler onların üzerine yazılır.
- Saat eşitlemesi doğrulanır (`timedatectl`; fark < 1 sn). Kurum NTP ayarı: [install.md](install.md#saat).

1. **Yeni işlemleri durdur:** Kullanıcılara bakım bildirimi yapılır. Dışarıdan yeni bağlantı
   kesilir: `sudo nft add rule inet filter input tcp dport 8443 drop`. Güvenlik duvarında yalnız
   yönetici ağı açık bırakılır.
2. **Etkin yazıcıyı devreden çıkar ve doğrula:**
   - `sudo systemctl disable --now guide-disk-alarm.timer guide-checkpoint.timer guide-audit-export.timer guide-backup.timer guide-edge` çalıştırılır.
   - `journalctl -u guide-edge -n 3` çıktısında "WAL kırpıldı" görülür.
   - `fuser /var/lib/guide/guide.sqlite` boş dönmelidir.
   - Son bir kontrol noktası alınır: `ge audit:checkpoint`. Ardından `ge audit:verify` çalıştırılır.
3. **Tutarlı anlık kopya** (A) veya **NVMe taşıma** (B):
   - A: Servis durduğu için dosya kopyası tutarlıdır. Kopyalanacaklar: `guide.sqlite`, `queue/`
     (şifreli kuyruk), `pki/`, `checkpoints/`, `audit-archive/` (kapanmış denetim dönemlerinin tek
     kopyası) ve varsa `keys/`. Üretimde `keys/` olmayabilir (ara CA
     ve denetim anahtarı `/etc/guide` altındadır); `/etc/guide` ayrıca ve aynı izinlerle kopyalanır.
     ```sh
     cd /var/lib/guide && sudo tar -cf - guide.sqlite $(ls -d queue pki checkpoints audit-archive keys 2>/dev/null) | ssh yonetici@edge-2 'sudo tar -C /var/lib/guide -xpf -'
     sudo sha256sum /var/lib/guide/guide.sqlite; ssh yonetici@edge-2 sudo sha256sum /var/lib/guide/guide.sqlite   # eşit olmalı
     ```
   - B: edge-1 kapatılır (`poweroff`). NVMe edge-2'ye takılır; `findmnt /var/lib/guide` ile doğrulanır.
4. **Ayar, kimlik, güven zinciri, saat, süre ve denetim sürekliliğini doğrula** (edge-2):
   ```sh
   sudo systemctl enable --now guide-edge guide-disk-alarm.timer guide-checkpoint.timer   # kullanılıyorsa guide-audit-export.timer ve guide-backup.timer da
   ge audit:verify --checkpoint /media/usb/checkpoints/<son>.json    # zincir kesintisiz
   curl -fsS --cacert /var/lib/guide/pki/ca.crt --resolve guide.kurum.local:8443:<edge-2-ip> https://guide.kurum.local:8443/api/v1/health/ready
   ```
   Panelde politika, TTL, kota ve kullanıcı/cihaz sayıları edge-1'deki son değerlerle karşılaştırılır.
5. **Hizmet adresini değiştir:** edge-1 kapalı kalırken `guide.kurum.local` DNS kaydı edge-2 IP'sine
   çevrilir (TTL ≤ 60 sn olmalı). edge-1 yeniden açılırsa servis ve zamanlayıcılar devre dışı olduğu için başlamaz.
6. **Bekleyen makbuz ve tek teslim:** Geçişten önce kuyrukta bekleyen bir test aktarımı alıcıda
   `guide receive` ile alınır. `guide status <id>` sonucu `DELIVERED` olmalı ve tek makbuz
   görünmelidir. Aynı aktarımın ikinci `receive` çağrısı yeni bir dosya üretmez.
7. **Geçici kopyayı temizle:** A yolunda ara kopya veya USB üzerindeki dosyalar `shred -u` ile silinir.
8. **Kesinti ve veri kaybını ölç:** 1. adımın başlangıcından 4. adımdaki hazır yanıtına kadar geçen
   süre ölçülür. Kuyrukta önce ve sonra kalan aktarım sayısı ve denetim `seq` farkı kaydedilir.

## Beklenmeyen ana düğüm kaybı

Güncel bir kopya yoksa **kayıpsız geçiş iddia edilmez**. Son yönetim yedeğinden
([backup-restore.md](backup-restore.md#boş-piden-geri-dönüş)) geri yüklenir. Yedekten sonra açılan aktarımlar
`RESTORED_WITHOUT_DATA` olur. Kayıp aralık, dış kontrol noktasına karşı `audit:verify` ile görünür kalır.

## Kanıt

- **Yerel prova (T12, KISMİ):** Aynı makinede iki edge süreci ve ayrı veri dizinleri kullanıldı.
  Prova şunları gösterdi:
  - Alan yetersizliğinde 507 dönüyor.
  - Yükleme sırasında `kill -9` sonrası uzlaştırma çalışıyor.
  - Birinci düğüm SIGINT ile durunca ikinci düğüm veriyi devralıyor; ikinci `receive` çağrısı tek teslim veriyor.
  - Çalışan düğümde ikinci yazıcı reddediliyor.

  Kanıt: `artifacts/runs/20261216T213438Z-local-57181/T12/` (`result.json`, `node2/`). Tekrar:
  `cargo xtask acceptance --case T12`.
- **Gerçek iki Pi:** **ÇALIŞTIRILAMADI.** İki Pi 5, NVMe taşıma, DNS değişimi ve kesinti ölçümü
  yerinde yapılmadı. Tekrar: bu belgedeki 1–8. adımlar iki Pi 5 üzerinde uygulanır, ölçümler
  `artifacts/pi/two-node.json` dosyasına yazılır.
