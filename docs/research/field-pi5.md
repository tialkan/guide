# GUIDE saha testleri — gerçek Raspberry Pi 5 (16 GB)

Koşu kökü: `artifacts/runs/20261217T021703Z-field-pi5/` (bench için ayrıca `artifacts/runs/*-bench-remote-*/`).
Tarih: 2026-12-17 (UTC). Sürücü: yeni `tests/field` crate'i (`field` ikilisi), edge'i başlatmaz; uzak edge'e
URL + CA + yönetici sertifikası + parola dosyası ile bağlanır (parola yalnız dosyadan okunur, yazdırılmaz).

## Ortam

| Öğe | Değer |
|---|---|
| Edge donanımı | Raspberry Pi 5 Model B Rev 1.1, **16 GB** RAM, 4 çekirdek (kılavuzdaki 8 GB değil) |
| OS | Debian GNU/Linux 13 (trixie) aarch64, glibc 2.41 |
| Ağ | **Wi-Fi** (wlan0 192.0.2.168/24, güç tasarrufu açık), kablolu değil. Ölçülen ham bağlantı Mac→Pi ssh 50 MB / 61,7 sn ≈ 6,5 Mbit/s |
| VPN | kişisel bir VPN istemcisi `proton0` 10.2.0.2/32 + `ipv6leakintrf0` (fdeb:…/64) açık |
| Disk | NVMe YOK; GUIDE verisi SD kart üzerindeki 20 GB ext4 imaj `/srv/guide-data.img` → `/var/lib/guide` (loop) |
| Edge | ilk koşular: paket 0.1.0 (sha256 2bc195dc…); A0 02:3x Z'de güncel pakete yükseltti (sha256 e3779e91…, göç 000600, `/me` → `p2pPolicy` 192.0.2.0/24,127.0.0.0/8). T04 ve sonrası yeni edge ile |
| İstemci makinesi | Mac (Apple Silicon), en0 192.0.2.190; utun0–utun8 açık (utun8 <VPN-ADRESİ>, Tailscale) |
| İstemciler | `field` (guide-client kütüphanesi + test FileKeyStore). Mac: sha256 5954f44d…; Pi (aarch64-unknown-linux-gnu.2.36, zigbuild): d2af1fab… — aynı ağaçtan ardışık derleme |
| Pi istemci kullanıcısı | geçici OS kullanıcısı `gfield` (nft owner sayacı için ayrı; iş sonunda silindi) |
| Enerji | ölçer yok → `null` |

## Sonuç özeti

| Test | Durum | Kanıt |
|---|---|---|
| Uzak kayıt (T02 alt kümesi) | GEÇTİ | `T02-field/log.txt`, `setup/` |
| T04 (gerçek iki cihaz, LAN) | KISMİ — çekirdek ölçütler geçti; alt kontrol "proton0 adaylardan dışlanır" ilk koşuda **BAŞARISIZ**, düzeltme sonrası yeniden koşuda GEÇTİ (bkz. son bölüm); Mac utun* dışlaması doğrulanamadı | `T04-field/`, `T13-field/pcap-proton0-candidate-checks.txt` |
| T05 (gerçek ağda P2P sırasında alıcıyı öldür) | ilk koşu **BAŞARISIZ**; düzeltme sonrası yeniden koşu **GEÇTİ** (bkz. son bölüm) | `T05-field/` |
| T13 (paket düzeyi, Pi) | GEÇTİ (GUIDE süreçleri: kurum dışı 0 paket, DNS 0, STUN 0) | `T13-field/README.md` |
| T16/T18 (H3/H2) | KISMİ (12 hücre koşuldu, 1 GB TCP/STORE ve 50 kullanıcı TCP/STORE koşulmadı) | `artifacts/runs/20261217T025132Z-bench-remote-82670/`, `…/20261217T041634Z-bench-remote-90876/` |
| T17 (H1) | GEÇTİ (sistem davranışı) | `T17-field/summary.json` |
| T19 (24 sa soak) | Rapor yazılırken ÇALIŞIYOR (ilk koşu, sonra kesildi); ikinci koşu GEÇTİ | `T19-soak-start/`, `docs/research/soak.md` |
| Panel genel bakış (Pi ölçümleri) | GEÇTİ | `docs/admin/screens/pi-genel-bakis.html`, `panel-pi-truth.txt` |


Koşu bazında makine okunur liste: `artifacts/runs/20261217T021703Z-field-pi5/results.json`.

## Edge sürümü notu

İlk iki T04 denemesi kurulu 0.1.0 edge'e karşı yapıldı: `/me` `p2pPolicy` döndürmediği için istemci P2P'yi hiç denemedi
(`POLICY_UNAVAILABLE` → TCP; SHA eşit, tek makbuz). Bu ajanın edge'i kendisi yükseltme denemesi oturum izin denetimince
reddedildi; A0 Pi'yi kendi paket yoluyla yükseltti (`edge-upgrade/NOT-DONE.md`). Aşağıdaki tüm sonuçlar yeni edge iledir.

## T02 alt kümesi — uzak kayıt

alice (Mac) ve bob (Pi, `gfield` kullanıcısı) CSR ile kaydoldu; onay öncesi giriş `client_certificate_required` ile reddedildi;
cihaz ekranındaki parmak izi panel listesiyle karşılaştırılıp onaylandı; giriş ve `/me` cihaz kimliği doğrulandı.
Ek bulgu: edge kayıt uç noktası hız sınırı uyguluyor (~10 kayıt sonrası 429 `rate_limited`); sürücü 30 sn bekleyip aynı kodla
yeniden denedi, sınır gevşetilmedi. bu11 kullanıcısı bu yüzden yarım kaldı (kullanıcı açık, cihaz yok) ve bu51 ile değiştirildi.

## T04 — gerçek iki cihaz, LAN

| | 10 MB | 100 MB |
|---|---|---|
| rota / durum | P2P / DELIVERED | P2P / DELIVERED |
| seçili çift (Mac ↔ Pi) | 192.0.2.190:54021 host ↔ 192.0.2.168:41407 host (rfc1918) | 192.0.2.190:65475 ↔ 192.0.2.168:44541 |
| iki uç ayna | evet (CHANNEL_OPEN = son kayıt) | evet |
| kanal baytı gönderen / alıcı | 10 021 240 / 10 021 240 | 100 212 302 / 100 212 302 |
| edge parça satırı / dosya | 0 / 0 | 0 / 0 |
| makbuz | 1 | 1 |
| SHA-256 (Mac shasum = Pi sha256sum) | 2805b1ea…08ca eşit | 8b9dd438…26c2 eşit |
| süre | 19,5 sn | 184 sn (≈ 4,3 Mbit/s, Wi-Fi sınırı) |

Aday dışlama: Mac'te utun0–utun8 açıktı (utun8 <VPN-ADRESİ>); Pi'de proton0 10.2.0.2 ve ipv6leakintrf0 (fdeb::/64) açıktı.
Seçili çiftler hep 192.0.2.0/24 içinde kaldı. Ancak Pi yakalamasında Pi istemcisinin **10.2.0.2 kaynak adresiyle** Mac'e STUN
denetimi gönderdiği görüldü (7 paket, 3 aktarım, yanıtsız) → proton0 toplama aşamasında dışlanmıyor. Mac tarafında yakalama
yapılmadığından utun* adaylarının gönderilip gönderilmediği doğrulanmadı. Kılavuz koşulu "dışlanmalı" bu yüzden karşılanmadı.

## T05 — gerçek ağda P2P sırasında alıcıyı öldürme: BAŞARISIZ

100 MB P2P aktarımı 10/96 parçadayken Pi istemcisi `systemctl kill -s KILL` ile öldürüldü (02:44:16Z). Gönderen 418 sn
boyunca `RouteFallback` üretmedi, ilerleme durdu, edge durumu `DIRECT` kaldı (parça satırı 0). bob 02:48:21Z'de yeniden
başlatıldı; `ReceiveFailed invalid_state` aldı, aktarım tamamlanmadı. Gönderen süreç sürücü tarafından sonlandırıldı.
Loopback T05B'de (aynı makine) geçiş çalışıyordu; gerçek ağda eş ani kaybolunca gönderen bekleme yolunda takılıyor
(muhtemelen `send_raw`/kapanış beklemesi zaman aşımsız). Yazılım kusuru olarak izlenmeli (guide-client P2P gönderen döngüsü);
bu ajan o dosyalara yazmadı. Kanıt: `T05-field/log.txt`, `alice-events.txt`, `bob-journal.txt`, `p2p-evidence-*.jsonl`.

## T13 — paket düzeyi

Ayrıntı `T13-field/README.md`. Edge (`skuid guide`) ve Pi istemcisi (`skuid gfield`) için kurum dışı / DNS / STUN sayaçları
koşunun tamamında **0** (kayıt, P2P, TCP, STORE, mesaj, yönetim, panel, imha, edge yükseltmesi ve yeniden başlatmaları dahil).
Pi'nin kendi trafiği (kişisel bir VPN istemcisi tüneli 198.51.100.10:443/UDP, proton0 üzerinden Google/Proton 443, VPN DNS 10.2.0.1, NTP)
ayrı listelendi; sahip sayaçları bunların GUIDE süreçlerine ait olmadığını gösteriyor. Not: Mac istemci tarafı paket
düzeyinde gözlenmedi. Proton0 aday bulgusu yukarıda.

## T16/T18 — bench (H3, H2)

Komut: `cargo xtask bench --profile remote --edge https://192.0.2.168:8443 --ca … --clients … --pi <USER>@192.0.2.168 --users bu01,…,bu51 --probe bprobe --reps 5 --warmup 1 --budget-secs 7200 --cells …`
(xtask `remote` profili → `tests/field` `field bench`). Plan sonuçlardan önce yazıldı: `bench/PLAN.md`.
Maskeli veri hazır, yayını proje sahibinin kararına bağlı: `evidence/research/README.md`.
Örnekleyici Pi'de tek ssh oturumunda 1 sn: edge CPU tik/RSS, /proc/stat, MemAvailable, mmcblk0, wlan0, `vcgencmd`, nft tcp/8443.

| Hücre | n | başarı | bozuk | edge MB/tekrar medyan [ortalamanın %95 GA'sı] | aktarım ms medyan / p95 / en kötü | kontrol API ms p95 (örnek) | tekrar başına API p95 ms (örnek) | edge CPU p95 (%4 çekirdek) | edge RSS p95 MiB | sistem CPU p95 | sıcaklık max °C | kısıtlama örneği |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 100000000B-1u-P2P | 5 | 5/5 | 0 | 0.18 [0.18–0.19] | 4596 / 4794 / 4794 | 379 (46) | 397 (10), 379 (9), 250 (8), 281 (10), 396 (9) | 1.0 | 44 | 5.3 | 48.8 | 0 |
| 100000000B-1u-TCP | 5 | 5/5 | 0 | 209.01 [208.62–209.39] | 268858 / 282628 / 282628 | 191 (2256) | 203 (471), 207 (457), 203 (449), 175 (448), 174 (431) | 0.5 | 49 | 6.5 | 50.5 | 0 |
| 10000000B-10u-P2P | 5 | 25/25 | 0 | 0.73 [0.70–0.76] | 3227 / 3712 / 3792 | 356 (37) | 356 (8), 361 (7), 269 (7), 351 (8), 499 (7) | 3.3 | 42 | 8.6 | 48.8 | 0 |
| 10000000B-10u-STORE | 5 | 25/25 | 0 | 106.97 [106.57–107.20] | 96586 / 103199 / 104349 | 303 (806) | 238 (170), 241 (158), 258 (159), 330 (161), 254 (158) | 1.0 | 54 | 7.6 | 49.4 | 0 |
| 10000000B-10u-TCP | 5 | 25/25 | 0 | 106.93 [106.55–107.29] | 84282 / 93649 / 97071 | 392 (734) | 352 (133), 222 (158), 239 (153), 416 (145), 408 (145) | 1.2 | 54 | 7.0 | 51.0 | 0 |
| 10000000B-1u-P2P | 5 | 5/5 | 0 | 0.15 [0.14–0.15] | 2270 / 2725 / 2725 | 452 (25) | 181 (5), 452 (4), 305 (5), 366 (5), 703 (6) | 1.2 | 40 | 6.2 | 49.4 | 0 |
| 10000000B-1u-STORE | 5 | 5/5 | 0 | 21.07 [21.04–21.15] | 26087 / 27566 / 27566 | 181 (223) | 167 (44), 167 (48), 197 (44), 217 (42), 176 (45) | 0.7 | 48 | 5.0 | 48.3 | 0 |
| 10000000B-1u-TCP | 5 | 5/5 | 0 | 21.12 [21.03–21.20] | 26595 / 27559 / 27559 | 245 (219) | 218 (40), 245 (46), 385 (44), 311 (41), 181 (48) | 0.7 | 44 | 5.5 | 49.9 | 0 |
| 10000000B-25u-TCP | 5 | 60/60 | 0 | 263.44 [261.04–268.22] | 195477 / 235776 / 240534 | 426 (1702) | 410 (313), 457 (326), 410 (371), 399 (359), 407 (333) | 1.2 | 64 | 7.9 | 51.0 | 0 |
| 10000000B-50u-P2P | 5 | 125/125 | 0 | 4.10 [3.86–4.31] | 5564 / 6813 / 7562 | 525 (64) | 437 (14), 463 (11), 613 (14), 284 (13), 385 (12) | 12.6 | 50 | 18.4 | 51.0 | 0 |
| 1000000000B-1u-P2P | 5 | 5/5 | 0 | 0.44 [0.44–0.45] | 26023 / 27560 / 27560 | 226 (233) | 193 (46), 226 (48), 217 (45), 189 (49), 241 (45) | 0.9 | 47 | 8.2 | 51.0 | 0 |
| 10000000B-25u-P2P | 5 | 60/60 | 0 | 1.94 [1.85–2.02] | 4007 / 5083 / 5182 | 627 (45) | 739 (9), 627 (9), 1504 (9), 564 (9), 288 (9) | 7.1 | 46 | 12.5 | 49.9 | 0 |

Tablo nasıl okunur:

- Köşeli parantezdeki aralık ortalamanın %95 güven aralığıdır, medyanın değil.
- "tekrar başına API p95" sütunu sonradan aynı ham veriden hesaplandı. İlk p95 sütunu beş tekrarın bütün örneklerini
  tek havuzda toplar; karar o sütunla verildi ve değişmedi. Tekrar bağımsız birimdir, bu yüzden iki sütun birlikte okunmalıdır.
- Kısa P2P hücrelerinde tekrar başına 4–14 örnek vardır. 20'den az örnekte p95 en kötü ya da ona komşu değerdir. Tek
  kullanıcılı hücrelerde aktarım p95'i de beş değerin en büyüğüdür.
- Yoklama aktarım sürdükçe yapıldı. Süresi ve örnek sayısı hücreden hücreye değiştiği için API p95 değerleri hücreler arasında
  doğrudan karşılaştırılamaz.

Yeniden hesaplama: `cargo run -p guide-field --bin field -- summarize --run <koşu dizini>` (koşu dizinine yazmaz).

Koşulmayan hücreler (süre/bağlantı; plan dosyasında önceden işaretli): 1 GB × TCP/STORE; 100 MB × 10/25/50 × üç yol; 100 MB × 1 STORE;
10 MB × 25 STORE; 10 MB × 50 TCP/STORE. Ölçülen merkezi yol hızı ≈ 3 Mbit/s uçtan uca (Wi-Fi'den iki geçiş); 1 GB merkezi tekrar ≈ 45 dk sürerdi.
Edge süreci tüm koşu boyunca aynı PID (116144) → beklenmeyen çökme 0. Bozuk teslim 0. Başarı 350/350 (%100). Kısıtlama (`get_throttled`≠0x0) örneği 0, en yüksek 51,0 °C.

**H2** (aynı başarılı dosya seti, tekrar penceresi = ilk/son nft okuması; RX+TX, sinyal/üstveri/makbuz dahil; TCP koşulunda başarısız P2P müzakeresinin sinyali de paydada):
10 MB × 1: 100 × (1 − 145 344 / 21 119 731) = **%99,31**; 10 MB × 10: 100 × (1 − 725 596 / 106 932 021) = **%99,32**;
100 MB × 1: 100 × (1 − 182 148 / 209 006 850) = **%99,91**. Yedek yola geçen P2P aktarımı bench'te 0 (rota uyumsuzluğu 0);
T05'te gerçek ağda eş kaybında geçiş başarısız (yukarıda) — toplam iş yükünde ayrıca gösterilmeli.

**Bu yüzdeler yalnız P2P kurulduğunda geçerlidir.** P2P'de dosya parçaları tasarım gereği sunucudan geçmez. Toplam kazanç, baytların
ne kadarının P2P ile gittiğine bağlıdır:

toplam azalma = P2P bayt payı × P2P kurulduğundaki azalma (10 MB'ta yaklaşık 0,993)

| P2P bayt payı | 10 MB × 1 | 10 MB × 10 | 100 MB × 1 |
|---|---|---|---|
| %100 (ölçülen) | %99,31 | %99,32 | %99,91 |
| %90 (hesap) | %89,4 | %89,4 | %89,9 |
| %70 (hesap) | %69,5 | %69,5 | %69,9 |
| %50 (hesap) | %49,7 | %49,7 | %50,0 |
| %80 hedefi için gereken pay (hesap) | %80,55 | %80,55 | %80,07 |

Yani 10 MB dosyalarda %80 hedefi ancak baytların yaklaşık **%80,5'i** P2P ile giderse tutar. Gerçek kullanımda bu pay ölçülmedi.
Çevrimdışı alıcıya ve mobil uygulamaya giden dosyalar her zaman sunucudan geçer. Ölçümdeki alıcılar otomatik kabul açık test
istemcisiydi. Koşulan sürümde ve 0.1.1'de masaüstü uygulaması doğrudan aktarım teklifini kabul etmez; doğrudan aktarım yalnız
otomatik kabul açık komut satırı alıcısında (`guide watch --auto-accept --dir`) çalışır.

## Plandan sapmalar

Plan 02:43:39Z'de yazıldı, ilk ölçüm 02:52:18Z'de başladı. Plan ve ham veri henüz yayımlanmadı, bu yüzden bu sıra dışarıdan
doğrulanamaz.

- **Eklenen iki hücre.** Plan 10 MB × 25 P2P ve 1 GB × 1 P2P hücrelerini "baştan koşulmayacak" diye işaretlemişti. İkisi de ikinci
  koşuda ölçüldü (04:16:53Z–04:21:48Z), yani ilk on hücrenin sonuçları oluştuktan sonra. Koşu kayıtlarında gerekçesi yazmıyor. 10 MB × 25 P2P,
  H3'teki API p95'ini kötüleştirdi (627 ms). İkisi de H2 hesabında yok: 1 GB'ın TCP hücresi hiç koşulmadı, 10 MB × 25'in TCP hücresi ise
  ilk koşuda, ayrı zamanda ölçüldü ve eşleştirilmedi.
- **Sabit sıra.** Kılavuz hücre sırasının rastgele olmasını ister. Hücreler plandaki öncelik sırasıyla, bir kez ve arka arkaya koşuldu.
  Zamanla değişen etkiler (Wi-Fi, sıcaklık, Mac'teki başka işler) hücre farklarından ayrılamaz.

Sonraki koşular için sürücü değişti: `field bench` sırayı kaydedilen bir tohumla karıştırır (`order.json`), her tekrarda API'yi yük
altında eşit süre yoklar (`--probe-secs`) ve tekrar bazlı p95 verir. Bu sürücü Pi'de henüz koşulmadı.

## T17 — çevrimdışı gruplar (H1), gerçek saat

20 gönderim (≈1 MB), tümü kalıcı kuyruk onayı aldı (QUEUED/STORE). Gönderimler TTL = 300 sn iken yapıldı, TTL hemen 86 400'e
geri alındı (mevcut aktarımlar kendi TTL'sini korur). Gruplar: 8 "TTL içinde dönüp kabul eden" (≈45 sn sonra receive),
6 "hiç dönmeyen", 6 "reddeden".

| | sayı |
|---|---|
| Payda (kuyruk onaylı tüm çevrimdışı gönderimler) | 20 |
| Pay (son tarihten önce geçerli makbuzla biten) | 8 (%40) |
| Alt grup: süre içinde dönüp kabul eden | 8/8 makbuz, 8/8 SHA eşit |
| Hiç dönmeyen → EXPIRED | 6 (imha kaydı 6/6 DONE, doğrulanmış; süre sonundan 0,4–28,5 sn sonra) |
| Reddeden → REJECTED | 6 (imha DONE) |
| Geç dönen / iptal / yükleme tamamlanmayan / teknik hata | 0 / 0 / 0 / 0 |

İmha kaydı yöntemi: parça dosyaları unlink+fsync ve yokluk doğrulaması, zarf gövdesi ve sarılı anahtar boşaltıldı;
fiziksel: sqlite secure_delete + wal_checkpoint(TRUNCATE) (SD kartta ortam düzeyinde silme kanıtlanmaz).

**Tasarım sınırı.** Grup büyüklükleri (8, 6, 6) koşudan önce seçildi. Sistem kusursuz çalışsa da bu tasarımda oran 8/20 = %40 çıkar.
Bu koşu bu yüzden gerçek kullanımdaki genel teslim oranını tahmin etmez. Bilgi taşıyan sayı alt gruptur: 8/8. Hatasız sekiz denemeden
çıkan tek yönlü %95 alt sınır yaklaşık %69'dur (0,05^(1/8) = 0,688); %100 iddiası için örneklem küçüktür.
Destekleyici kanıt: 24 saatlik soak koşusunda çevrimdışı alıcıya giden 689 STORE aktarımının 689'u teslim edildi. O koşu aynı Pi'de, tek
istemci çiftiyle, 5 MB dosyayla ve her döngüde hemen dönen alıcıyla yapıldı; denemeler birbirinden bağımsız sayılmaz.

## Panel

Mac'ten yönetici sertifikası + parola oturumuyla `/admin/` açıldı (login 303 → 200). Genel bakış Pi'nin gerçek değerlerini gösterdi:
CPU yükü (1 dk) 0,26, bellek 3,74 GB / 17,0 GB, sıcaklık 46,9 °C, disk boş 19,9 GB; aynı anda Pi'de okunan: loadavg 0,22,
MemTotal 16 603 424 kB, 47,7 °C (`panel-pi-truth.txt`). HTML: `docs/admin/screens/pi-genel-bakis.html` (CSS satır içi, CSRF belirteci çıkarıldı).

## T19 — soak

Rapor yazıldığında durum: ÇALIŞIYOR (ilk koşu, planlanan bitiş 2026-12-18T04:24:33Z). O koşu kesildi, ikinci koşu tamamlandı.
Sonuç ve sınırları: `docs/research/soak.md`.

## Hipotez kararları (kılavuz 11.2)

- **H1 — desteklenmedi** (koşul: payda kurgulanmış gruplar, n = 20, tek koşu). Kurala göre pay/payda 8/20 (%40, hedef %100);
  6 hiç dönmeyen ve 6 reddeden bilerek eklendi, gerçek kullanıcı davranışı ölçülmedi — bu, yazılım kusuru değil deney tasarımıdır. Alt grup (süre içinde dönüp kabul eden) 8/8
  (%100) ayrıca verilir ve genel sonuç yerine konmaz. Sistem davranışı beklendiği gibi: dönmeyenlerin verisi süre sonunda 28,5 sn içinde imha edildi.
  Koşul: Pi 5 16 GB, Wi-Fi, SD; n = 20, tek koşu. Grup oranları önceden seçildiği için bu koşu genel oranı tahmin etmez (T17, tasarım sınırı).
- **H2 — desteklendi (dar koşulda: P2P kurulduğunda).** Eşleşmiş üç koşulda %99,31 / %99,32 / %99,91 (hedef ≥ %80), aynı başarılı set, n = 5 tekrar/hücre.
  Sınır: P2P iki ucu aynı Mac'te (sanal kullanıcı, tek istemci makinesi); 25/50 kullanıcı ve 1 GB için TCP karşılığı yok;
  gerçek ağda yedek yola geçiş kusurlu (T05) — bu, P2P'nin başarısız olduğu durumlarda edge baytını değil teslimi etkiler.
  Toplam iş yükündeki kazanç ölçülmedi. %80 için baytların yaklaşık %80,5'i P2P ile gitmelidir (T16/T18). Masaüstü ve mobil alıcılar
  0.1.1'de doğrudan aktarım almaz. Karşılaştırma ürünün kendi sunucu yoluyla yapıldı, başka bir ürünle değil.
- **H3 — yetersiz kanıt.** Kural 50 kullanıcı ve 1 GB dahil her koşulu ister; 1 GB TCP/STORE ve 50 kullanıcı TCP/STORE koşulmadı,
  donanım kılavuzdaki 8 GB değil 16 GB, ağ Wi-Fi. Koşulan hücrelerde: edge CPU p95 ≤ %12,6 (eşik %85), RSS p95 ≤ 64 MiB (eşik 2 GiB),
  çökme 0, bozuk teslim 0, başarı %100 (eşik ≥ %99) → bu eşikler karşılandı. Kontrol API p95 eşiği (≤ 500 ms) **iki hücrede aşıldı**:
  10 MB × 50 P2P 525 ms (64 örnek) ve 10 MB × 25 P2P 627 ms (45 örnek); yoklayıcı aynı yüklü Mac'ten Wi-Fi (güç tasarrufu açık)
  üzerinden ölçtü, edge CPU düşük → gecikmenin kaynağı istemci/ağ tarafı olabilir, ama eşik sonuç görüldükten sonra değiştirilmez.
  Tekrar düzeyinde: 10 MB × 50 P2P'de beş tekrarın biri eşiği aştı (437, 463, **613**, 284, 385 ms); 10 MB × 25 P2P'de dördü
  (**739**, **627**, **1504**, **564**, 288 ms); 10 MB × 1 P2P'de biri (**703** ms, 6 örnek). Öteki hücrelerde aşan tekrar yok. Bu ek hesap kararı değiştirmez.
  Enerji `null` (ölçer yok).
- **H4 — bu oturumda yeni kanıt yok (yetersiz kanıt / önceki karar geçerli).** Sahada gözlenenler: TLS 1.3 + mTLS yönetici sertifikası
  zorunlu, onay öncesi giriş reddi, kayıt hız sınırı (429), imha kaydı. OWASP/KVKK matrisi bu oturumda güncellenmedi.

## Karıştırıcılar (açıklama)

- 10 MB × 25 P2P hücresi sırasında Mac'te `cargo zigbuild` çalıştı; bu hücrenin kontrol API p95 627 ms değeri bu çakışmayla karışıktır
  (değer korunur). 10 MB × 50 P2P (525 ms) hücresinde böyle bir çakışma yoktu.
- İkinci bench koşusu (25u-P2P, 1 GB P2P) sırasında Pi'deki bob istemcisi bir mesaj gönderip eşitledi; bu baytlar o koşunun edge sayaçlarında.
- Kontrol API yoklayıcısının (bprobe, 500 ms) trafiği P2P ve TCP hücrelerinin edge baytına dahildir; H2'yi çok az düşürür.
- T05 tek gözlemdir ve aynı Mac'ten T17 eşzamanlı koşuyordu. `2650ba02-…` aktarımı edge'de hâlâ `DIRECT` durumundadır.
- T13'te Pi istemcisi (gfield) kayıt, P2P, TCP (eski edge) ve mesaj yaptı, STORE alımı yapmadı; edge sayaçları tüm akışları kapsar.
- T04 kanıt dizininde boyut başına iki dosya vardır: `src-….bin` eski edge'deki TCP denemesinden kalan dosya (inbox temizliği 0700 dizinde
  glob genişlemediği için yapılamadı), `src-… (1).bin` P2P teslimidir. Çifte teslim yoktur (makbuz 1).
- Pi yakalamasında bob'un ICE bağlantı noktalarına Mac dışından (ör. <VPN-ADRESİ> utun8) gelen paket yok; Mac'te yakalama yapılmadığından
  Mac'in utun adaylarını gönderip göndermediği doğrulanmadı.

## Sınırlamalar

Wi-Fi (kablolu değil, güç tasarrufu açık, ≈ 6,5 Mbit/s ham ssh); SD kart üzerindeki loop imaj (NVMe yok); 16 GB Pi (kılavuz 8 GB);
kişisel bir VPN istemcisi açık (tünel trafiği ve proton0 adayı); tek istemci makinesi, sanal kullanıcılar aynı süreçte; P2P hücrelerinde iki uç aynı Mac;
TCP hücrelerinde "zorunlu merkezi" alıcıda P2P kapatılarak sağlandı (gönderen önce ~müzakere dener); kontrol API yoklayıcısı yüklü istemci
makinesinden; az örnekli P2P hücrelerinde p95 sınırlıdır; hücreler sabit sırayla koşuldu, rastgele sıra kuralından sapıldı; edge koşu ortasında A0 tarafından yükseltildi (T04 öncesi); enerji ölçülmedi.

## Tekrar komutları

```sh
export PATH=/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:/opt/homebrew/bin:$PATH CARGO_TARGET_DIR=<scratch>
cargo build --release -p guide-field && cargo zigbuild --release -p guide-field --target aarch64-unknown-linux-gnu.2.36
F=$CARGO_TARGET_DIR/release/field; E="--edge https://192.0.2.168:8443 --ca <lab>/edge-out/pki/ca.crt"
A="--admin-cert <lab>/ca-out/admin-browser.crt --admin-key <lab>/ca-out/admin-browser.key --admin-password-file <lab>/yonetici-parola.txt"
$F setup $E $A --clients <dir> --users alice,bu01,...          # yönetici + cihaz, CSR, parmak izi karşılaştırma
$F admin-user $E $A --name bob --password-out pw.txt             # Pi cihazı için kod; Pi'de: field enroll ... ; Mac'te: field approve ...
$F agent watch|send|receive|reject|message|sync --clients <dir> --profile <p> [--p2p] ...
$F t17 $E $A --clients <dir> --out <dir> --sender t17s --returner t17a --never t17n --rejecter t17r --counts 8,6,6
cargo xtask bench --profile remote $E --clients <dir> --pi <USER>@192.0.2.168 --users ... --probe bprobe --reps 5 --warmup 1 --cells 10000000:1:TCP,...
```
Koşu betikleri (T04, T05, kayıt, panel, bench, nft kuralları): `artifacts/runs/20261217T021703Z-field-pi5/`.

## Yeniden koşu — T05 ve T04 aday dışlaması (guide-client düzeltmeleriyle)

Kanıt: `artifacts/runs/20261217T043823Z-field-pi5-rerun/`. Düzeltmeler (`crates/guide-client/src/p2p.rs`): `send_raw` DIRECT_STALL_SECS ile sınırlı,
kapanış/istatistik/Abort 5 sn ile sınırlı (`bounded`), tünel önekleri listesine proton, ipv6leakintrf, mullvad, wt ve nebula eklendi.
İstemciler güncel kaynaktan derlendi (Mac sha256 27fc159c…, Pi aarch64 e871a195…). Edge ve soak'a dokunulmadı.
alice ve bob geçici olarak ACTIVE yapıldı (yeni rastgele parola ve yeni CSR cihazları, parmak izi karşılaştırmalı onay); iş sonunda yeniden DISABLED yapıldılar.
Pi istemcisi bu kez <USER> kullanıcısıyla çalıştı (`gfield` kullanıcısı silinmişti).

**T05 (gerçek ağ kolu): GEÇTİ (tek gözlem).** 100 MB P2P (seçili çift 192.0.2.190:63504 ↔ 192.0.2.168:55934, host/host) 9/96 parçadayken
Pi alıcısı SIGKILL ile öldürüldü (04:39:50Z). Gönderen 17 sn sonra `RouteFallback ProgressTimeout` üretti, aynı transferId
(09c0e8b0-…) TCP ile yükledi. bob 04:40:19Z'de yeniden başlatıldı ve dosyayı aldı. Edge: DELIVERED / TCP, tek makbuz.
SHA-256 değerleri eşit: Mac `shasum` ile Pi `sha256sum` 8b9dd438…26c2. Önceki koşudaki takılma (418 sn) bu kez görülmedi.

**T04 aday dışlaması (Pi tarafı): GEÇTİ.** Koşu boyunca iki tcpdump çalıştı:
- proton0 üzerinde: 48 UDP paketi, hepsi VPN altyapısının 443/53/123 portlarına; GUIDE'ye ait STUN/ICE paketi **0**.
- `udp and host 192.0.2.190` filtresiyle Mac'e giden UDP: kaynak yalnız 192.0.2.168 (5 724 paket); 10.2.0.2 kaynaklı paket **0**.
  İlk koşuda bu sayı 7 idi.

Mac tarafındaki utun* dışlaması bu koşuda da paket düzeyinde gözlenmedi. pcap dosyaları silindi; yalnız özetler saklandı.
