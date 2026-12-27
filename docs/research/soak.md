# T19 — 24 saatlik soak (Raspberry Pi 5, 16 GB)

**Koşu 1: KESİLDİ** (aşağıda). **Koşu 2: GEÇTİ** (24 saat, 1378/1378 aktarım; sonuç belgenin sonunda).
Edge her saat planlı olarak yeniden başlatıldı: bellek hakkında süreç başına en çok 1 saatlik kanıt vardır.
Enerji ölçer yok: enerji `null`.

## Ne çalışıyor

- Pi'de geçici systemd servisi `guide-soak` (`sudo systemd-run --unit guide-soak --uid=<USER> --gid=<USER>`),
  betik `~/guide-field/soak/soak.sh <runId> <soakb cihazı>` (kaynak kopyası:
  `artifacts/runs/20261217T021703Z-field-pi5/T19-soak-start/soak.sh`).
- İki test istemcisi aynı makinede (Pi): `soaka` → `soakb`, profil `~/guide-field/soak/clients`
  (test FileKeyStore; kayıt CSR + yönetici parmak izi karşılaştırması ile, kanıt `T19-soak-start/enroll-log.txt`).
- Döngü: 5 MB rastgele dosya → (1) STORE: alıcı çevrimdışıyken gönder, sonra `receive`, SHA-256 karşılaştır;
  (2) TCP: alıcı `watch` (P2P kapalı) çevrimiçi, gönder, makbuzu bekle, SHA-256 karşılaştır; ardından 120 sn boşta.
  Not: alıcıda P2P kapalı olduğundan gönderen önce doğrudan yolu dener, `CONNECT_FAILED` ile TCP'ye geçer.
- Her 3600 sn'de planlı `sudo systemctl restart guide-edge` ve `/health/ready` 200 olana kadar süre (events.csv).
- 60 sn örnekleme: edge PID, CPU tik, RSS, sistem CPU, RAM, SD (mmcblk0) okuma/yazma, wlan0 RX/TX,
  `vcgencmd` sıcaklık ve `get_throttled`, `/var/lib/guide` doluluk (samples.csv).
- Çıktı (Pi): `~/guide-field/soak/20261217T042433Z-soak/` → `plan.json`, `transfers.csv`, `events.csv`, `samples.csv`.

## Başlangıç kanıtı (04:25Z)

```
plan.json  {"runId":"20261217T042433Z-soak","start":"2026-12-17T04:24:33Z","plannedEnd":"2026-12-18T04:24:33Z",...}
transfers  1,STORE,a7c8a86d-…,sha_ok=true,735 ms
           1,TCP,64a3992a-…,route=Tcp,sha_ok=true,1391 ms
samples    edge RSS 47–52 MB, MemAvailable 12,9 GB, 47,7–49,4 °C, throttled=0x0
```
İlk planlı yeniden başlatma 05:24Z'de beklenir; handback anında henüz gözlenmedi.

## İzleme

```sh
ssh <USER>@192.0.2.168 'systemctl status guide-soak --no-pager | head -5'
ssh <USER>@192.0.2.168 'O=~/guide-field/soak/20261217T042433Z-soak; tail -5 $O/transfers.csv; cat $O/events.csv; tail -1 $O/samples.csv'
ssh <USER>@192.0.2.168 'O=~/guide-field/soak/20261217T042433Z-soak; awk -F, "NR>1{n++; if(\$6!=\"true\")f++} END{print n\" aktarım, \"f+0\" hatalı\"}" $O/transfers.csv'
```
Erken durdurma: `ssh <USER>@192.0.2.168 'sudo systemctl stop guide-soak'` (betik `stop,signal` olayı yazar).
Bitince: çıktıyı `scp -r <USER>@192.0.2.168:guide-field/soak/20261217T042433Z-soak artifacts/runs/` ile al,
sonra Pi'de `~/guide-field` (ikili, CA, soak profilleri) ve yönetici panelinden `soaka`/`soakb` kullanıcılarını kaldır.

## Sınırlar

Kablosuz ağ (güç tasarrufu açık), SD kart üzerindeki loop imaj, VPN açık; istemciler edge ile aynı makinede
(ağ yolu loopback/yerel); alıcı dönüşü STORE kolunda her döngüde vardır, uzun süreli çevrimdışılık yoktur.
7/24 hedefi için öneri: ≥ 7 gün, kablolu LAN, NVMe, harici güç ölçer, ayrı istemci makinesi.

## Koşu 1 (20261217T042433Z-soak): KESİLDİ

Çıktı Mac'e kopyalandı: `artifacts/runs/20261217T042433Z-soak-pi5/` (plan.json, transfers.csv, events.csv, samples.csv).
- 04:24–10:44Z: STORE 179/179 ve TCP 179/179 aktarım SHA-256 eşit. 6 planlı yeniden başlatma, hepsi rc=0.
- 10:44Z sonrası 8 aktarım (4 STORE, 4 TCP; döngü 180–183) "alıcı: oturum yok" ile düştü. Sebep: REFRESH_TOKEN_SECS = 8 sa mutlak
  oturum sınırı; sürücü yeniden giriş yapmıyordu. Edge'in bu davranışı doğrudur, kusur sürücüdeydi.
- Pi ~11:00Z'de güç kesintisi ya da fişten çekilme yaşadı (son örnek 10:59Z, açılış 11:41:47Z). systemd-run geçici birimi
  `guide-soak` açılışta kayboldu. Açılışta edge, Wi-Fi adresi gelmeden bind etmeye çalıştı (`os error 99`); systemd yeniden denemesiyle
  kendiliğinden açıldı ve `/api/v1/health/ready` 200 döndü. A0 bunu düzeltti: serve 120 sn adres bekliyor, StartLimit [Unit]'e taşındı.
- Sürücüdeki readiness yolu yanlıştı (`/health/ready`; doğrusu `/api/v1/health/ready`). Bu yüzden `ready_after_ms ≈ 61,7 sn`
  değerlerinin hepsi bekleme döngüsünün zaman aşımıdır, gerçek açılış süresi değildir; ölçüm olarak kullanılmaz.
- Bu koşu 24 saat sürmediği için "geçti" denemez: KESİLDİ (6 sa 35 dk).

## Koşu 2 (20261217T132053Z-soak2): hazırlık

Değişiklikler (`artifacts/runs/20261217T042433Z-soak-pi5/soak-v2.sh`, `guide-soak.service`):
- Readiness `/api/v1/health/ready` üzerinden; 100 ms aralıkla, 120 sn'ye kadar yoklanıyor; gerçek süre ve son HTTP kodu
  events.csv'ye yazılıyor.
- Her döngüden önce soaka ve soakb için `field agent login` çalışıyor. Parola `~/guide-field/soak/pw-soaka|pw-soakb` dosyalarında
  (0600) duruyor; ekrana ve loga yazılmıyor. Parolalar `field admin-reactivate` ile yenilendi; bu komut kullanılmayan birer kayıt
  kodu da üretir, kod TTL ile düşer.
- Kalıcı birim `/etc/systemd/system/guide-soak.service` (enabled, `Restart=on-failure`, `After=guide-edge network-online`).
  Durum `state.env` dosyasında tutuluyor (START, END = START + 24 sa, LAST_RESTART, CYC); yeniden açılışta kalan süreden devam ediyor
  ve `resume` olayını yazıyor. Bitişte `DONE` dosyası yazılıyor; sonraki açılışta birim hemen çıkar.
- İlk döngüde planlı yeniden başlatma: rc=0, ready=200, **185 ms**. Edge Type=simple; yeni PID 5304 aynı saniyede isteğe yanıt verdi
  (journal doğruluyor).
- İlk 3 döngü hatasız: STORE 3/3 (766–785 ms), TCP 3/3 (1407–1447 ms).

Edge bu koşuda `guide-edge_0.1.0_arm64.tar.gz` paketinden (arşiv sha256 47258d6b…) kuruldu; içindeki `/opt/guide/current/bin/guide-edge` ikilisinin sha256'sı 5e01429c… (iki değer farklı dosyaların özetidir, çelişki yok).

İzleme:
```sh
ssh <USER>@192.0.2.168 'systemctl status guide-soak --no-pager | head -5; O=~/guide-field/soak/20261217T132053Z-soak2; cat $O/events.csv; tail -4 $O/transfers.csv; cat $O/state.env'
ssh <USER>@192.0.2.168 'awk -F, "NR>1{n++; if(\$6!=\"true\")f++} END{print n\" aktarım, \"f+0\" hatalı\"}" ~/guide-field/soak/20261217T132053Z-soak2/transfers.csv'
```
Bitince yapılacaklar:
- `sudo systemctl disable --now guide-soak && sudo rm /etc/systemd/system/guide-soak.service && sudo systemctl daemon-reload`
- Çıktıyı Mac'e kopyala.
- `~/guide-field` dizinini (parola dosyaları dahil) sil.
- soaka ve soakb kullanıcılarını DISABLED yap.

## Koşu 2: GEÇTİ (17.12.2026 13:21Z ile 18.12.2026 13:21Z)

Kanıt: `artifacts/runs/20261217T132053Z-soak2-pi5/` (plan, events, transfers, samples). Donanım: Raspberry Pi 5 16 GB, Wi-Fi, SD kart üzerinde ext4 imaj; edge `47258d6b…` paketi. Sürücü: kalıcı systemd birimi, her döngüde yeniden giriş, gerçek readiness ölçümü.

| Ölçüt | Sonuç |
|---|---|
| Süre | 24 saat, 689 döngü |
| Aktarım | 1378/1378 teslim, SHA-256 eşit (689 STORE + 689 TCP), hata 0 |
| Süre (5 MB) | STORE p50 757 ms, p95 842 ms, en çok 1190 ms; TCP p50 1401 ms, p95 1467 ms, en çok 1556 ms |
| Saatlik yeniden başlatma | 24/24 rc=0, ready 200; hazır olma 160–211 ms (ortanca 173) |
| Edge bellek (RSS) | ortanca 51,4 MiB, en çok 90,5 MiB; ilk 100 örnek ortancası 51,1 MiB, son 100 örnek 50,3 MiB. Saatlik yeniden başlatmalar arasında kalıcı bellek artışı görülmedi; daha uzun kesintisiz çalışma ölçülmedi |
| Sıcaklık | ortanca 47,7 °C, en çok 57,6 °C; termal kısma (`throttled`) hiç yok |
| Veri dizini | 25,8 MiB → 36,3 MiB (en çok 46,4 MiB); temizlik işçisi çalışıyor |
| Oturum | 8 saatlik mutlak sınır iki kez aşıldı; sürücü yeniden girişle sürdü (koşu 1'deki kusur giderildi) |

### Bellek sonucunun sınırı

İlk ve son 100 örnek farklı süreçlere aittir, çünkü edge her saat yeniden başladı. 1440 örnek 25 süreç dönemine bölünüyor; en uzunu 61
örnek, 60 dakika. Yavaş bir sızıntı her saat sıfırlanır ve bu tasarımda görünmez.

Birden çok örneği olan 24 dönemin 21'inde bellek dönem sonunda başlangıçtan düşüktü. Üçünde yüksekti; en büyük fark 5,2 MiB (50,5 → 55,7).
İlk örnek açılıştan sonraki ilk dakikaya denk gelir, bu yüzden düşüşün bir kısmı açılış yükünün geçmesi olabilir.

Yeniden hesaplama: `cargo run -p guide-field --bin field -- soak-memory --run artifacts/runs/20261217T132053Z-soak2-pi5`.
Sonraki koşu için öneri: en az 72 saat yeniden başlatmasız bir kol ve dönem bazlı RSS eğimi.

**Karar (T19):** GEÇTİ, bu donanım ve yükte. Kapsam dışı: 8 GB model, NVMe, kablolu ağ, çok kullanıcılı eşzamanlı yük, ayrı istemci makinesi (iki istemci de aynı Pi'deydi), bir saatten uzun kesintisiz süreç ve 7 günlük süre (öneri hedefi); bunlar ölçülmedi.
