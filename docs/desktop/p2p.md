# P2P motoru (A4/A6) ve istemci taşınabilirliği

Kod: `crates/guide-client/src/p2p.rs` (motor, çerçeve, akış), `crates/guide-client/src/client/direct.rs`
(Guide bağlantısı: WS sinyal merkezi, gönderen denemesi, alıcı yanıtı, kanıt günlüğü).

## WebRTC crate seçimi

`webrtc = "0.14"` (webrtc-rs, klasik async API) seçildi.

- **0.14, 0.21 değil.** 0.20+ sans-IO `rtc` çekirdeğine geçen yeni bir tasarım. API'si yeni ve hızla değişiyor.
  0.14'ün `RTCPeerConnection` / `RTCDataChannel` arayüzü kararlı ve belgeli. Gereken her şey var:
  `bufferedAmount` ve `onbufferedamountlow`, `SettingEngine` (mDNS kipi, IP süzgeci, loopback, ağ türleri)
  ve seçili çift için ICE taşıma arayüzü. Bedeli şu: klasik hat bakım kipinde. İleride 0.2x'e geçiş ayrı bir iş.
- **str0m değil.** sans-IO tasarımıyla daha hafif, ama UDP soketi, zamanlayıcı döngüsü ve aday toplama
  uygulamada elle yazılmalı. Bu hem daha çok kod hem daha çok risk demek. Boyut farkı (aşağıda) masaüstü
  istemcide kabul edilebilir bulundu.
- **Boyut etkisi (ölçüldü, debug):**
  - `guide` ikilisi (macOS arm64) 25,2 MB'tan 48,0 MB'a çıktı.
  - guide-client bağımlılık ağacı 233'ten 391 benzersiz satıra çıktı (+158 crate).
  - Hedef dizini yaklaşık +0,4 GB büyüdü; ilk `--lib` derlemesi 32 sn sürdü.
  - Release boyutu ölçülmedi (release yasak).
  - Linux x86_64 debug ikilisi: 33,6 MB.

## Ağ politikası

- `iceServers: []`. STUN/TURN yok; yalnız host adayları toplanır (`NetworkType::Udp4/Udp6`).
- Toplama süzgeci `is_local_ip` şunları kabul eder: RFC1918, 169.254/16, ULA `fc00::/7`, `fe80::/10`.
  IPv4 eşlemeli IPv6 adresleri IPv4 kuralıyla değerlendirilir. Loopback yalnız `allow_loopback` ile açılır;
  bu yalnız testlerde kullanılır.
- mDNS edge'in P2P politikasındaki `allowMdns` alanından okunur (ADR 0009). `false` ise
  `MulticastDnsMode::Disabled` kullanılır ve uzak `.local` adayları atılır; `true` ise `QueryOnly` kullanılır.
- `GUIDE_P2P=off` P2P'yi kapatır; o zaman her zaman TCP kullanılır.
- Kanal açılınca ICE ajanının seçtiği çift alınır; henüz seçim yoksa kurulum süresi içinde beklenir. İstatistikteki `nominated` işareti kullanılmaz (aynı çift iki kez kayıtlıysa kaybolabilir). İki ucun da IP'si ayrıştırılabilir
  ve yerel olmalı. `.local` adı ya da genel adres görülürse ilk veri baytından önce `CONNECT_FAILED`
  döner. Bu denetim iki uçta da yapılır.

## Akış ve sinyal sırası

Sinyal yalnız edge WS üzerinden gider: `rtc.offer`, `rtc.answer`, `rtc.ice` ve `rtc.failed`.
Her olay `negotiationId` taşır. Edge'in aktardığı yük `{negotiationId, fromDeviceId, data}` biçimindedir.

- Gelen olay ancak transfer, negotiationId ve karşı cihaz kimliği eşleşirse işlenir.
- SDP, toplama bittikten sonra tek mesajla gider (trickle yok); host toplama anlıktır ve edge hız sınırına
  takılmaz. Gelen `rtc.ice` yine de uygulanır.

Akışın adımları:

1. **Gönderen** transfer `NEGOTIATING` iken teklif üretir. Bu durum alıcının çevrimiçi ve
   `presence.ready` olduğunu gösterir. Teklif `DataChannel "guide"` için üretilir (ordered, güvenilir).
2. **Alıcı** yalnız `watch --auto-accept --dir` (otomatik kabul) açıksa yanıt verir; aksi halde hemen
   `rtc.failed` gönderir ve gönderen beklemeden TCP'ye geçer.
   - Kanal açılır ve çift yerel bulunursa alıcı `route DIRECT_READY` gönderir.
   - Ardından yeni sürümle doğrudan izin alır (`lease kind=direct`, 15 sn, 5 sn'de bir yenilenir).
   - Sonra kanalda `READY(ilk gereken parça)` çerçevesini gönderir. Bu parça numarası, sidecar'da
     doğrulanmış önek varsa onu atlar.
3. **Gönderen** READY'yi aldıktan sonra kendi doğrudan iznini alır ve spool'daki şifreli parçaları
   olduğu gibi gönderir. Yeniden şifreleme yapılmaz.
4. **Alıcı** her parçayı `Opener::open_chunk` ile doğrular ve sidecar'a yazar; ancak ondan sonra `ACK(i)`
   gönderir. Eş onayı doğrulanmış parça anlamına gelir. Son ACK `Opener::finish` sonrasında gider.
   Ardından olağan yayın ve makbuz yolu çalışır.
5. Gönderen tüm ACK'leri aldıktan sonra rota değiştirmez; durumu `DELIVERED` olana dek yoklar.
   Edge'e parça yüklenmez.

### Zaman sınırları ve yedek yol

| Durum | Sonuç |
|---|---|
| Teklif → yanıt → kanal açılışı → yerel çift → READY aşaması 10 sn'yi aşar (`P2pConfig::setup`) | `CONNECT_FAILED` |
| 15 sn boyunca ACK gelmez (`stall`; `bufferedAmountLow` beklemesi de bu süreye sayılır) | `PROGRESS_TIMEOUT` |
| ABORT çerçevesi, bozuk çerçeve, izin yenilenemedi ya da iptal (izin 409 döner) | Akış iki uçta da durur |

Bu durumlardan sonra gönderen transferi yeniden okur ve `POST route` ile aynı transferi `UPLOADING/TCP`
durumuna geçirir. Geri sıçrama yoktur. Alıcı sidecar'ı korur; TCP indirmesi doğrulanmış önekten sürer.

## Çerçeve (istemci içi, sürüm 1)

`contracts`'ta tanım olmadığı için çerçeve istemci içinde tanımlandı. Alanlar big-endian sırayla dizilir;
başlık 34 bayttır ve çerçeve başlık dahil en çok `MAX_FRAME_BYTES` = 16 384 bayt olabilir:

```
v:u8=1 | type:u8 (0 DATA, 1 ACK, 2 READY, 3 ABORT) | transferId:16 | chunkIndex:u64 | offset:u32 | totalLen:u32 | data
```

Alıcıdaki `Reassembler` şu çerçeveleri reddeder:

- yanlış transfer;
- sıra dışı parça (yalnız katı sıra kabul edilir, çünkü `Opener` bunu ister);
- beklenen şifreli uzunluğu tutmayan `totalLen`;
- çakışan ya da boşluk bırakan ofset;
- sınır dışı veri, boş veri;
- kontrol çerçevesinde veri, bilinmeyen sürüm ya da tür.

Reddedilen çerçeve ABORT ile sonuçlanır ve rota TCP'ye geçer.

### Akış denetimi

- Uçuştaki onaysız parça sayısı en çok 4'tür (`max_window`).
- `bufferedAmount` 1 MiB'i aşarsa yazım durur; tampon 256 KiB altına inince sürer.
- Pencere iki durumda bir azaltılır: tampon baskısı oluştuğunda ya da ACK RTT değeri `2×minRTT + 50 ms`
  sınırını aştığında. Art arda 4 iyi ACK gelirse pencere bir artar; üst sınır 4'tür.

## T04 kanıtı

Her deneme `Progress::DirectPath { evidence }` olayını üretir. Kanıt ayrıca profilde
`p2p-evidence.jsonl` dosyasına satır olarak eklenir. Satırda içerik yoktur; yalnız adresler ve sayaçlar
bulunur. Dosya iki uçta da yazılır.

Not: alma günlüğü (`journal.json`) değiştirilmedi. Kanıt ayrı JSONL dosyasında tutulur.

Alanlar:

- `transferId`, `negotiationId`, `role` (sender/recipient);
- `localIp`, `localPort`, `localCandidateType`, `localScope` (loopback, rfc1918, link-local, ula);
- aynı alanlar `remote*` için;
- `channelBytesSent/Received`: DataChannel SCTP yükü;
- `iceBytesSent/Received`: ICE taşıma sayacı. webrtc-rs çift sayaçlarını 0 bırakır; tek seçili çift
  olduğundan taşıma sayacı aynı yolu ölçer;
- `chunks`, `frames`, `minWindow`;
- `outcome`: `DELIVERED_DIRECT`, `CONNECT_FAILED`, `PROGRESS_TIMEOUT` ya da `RECEIVE_FAILED`;
- `at`.

Edge tarafı kanıtları: `chunks` tablosunda bu transfer için 0 satır olmalı ve tek makbuz bulunmalı
(`tests/guide/transfers.rs::direct_route_delivery_without_edge_chunks`).

CLI çıktısı `--json` ile `{"event":"directPath","evidence":{...}}` biçimindedir.

## Masaüstü

Giden satırında rota "Doğrudan (P2P)" ya da "Edge üzerinden (TCP)" olarak gösterilir. Yanında parantez
içinde şunlardan biri yer alır:

- P2P için seçili çift (`yerelIP ↔ uzakIP (kapsam), bayt`);
- TCP için geçiş nedeni, örneğin `geçiş nedeni: doğrudan yolda 15 sn ilerleme olmadı`.

Geçiş nedeni canlı olaydan ya da edge görünümündeki `reason` alanından gelir.

## Windows / Linux taşınabilirliği

| Konu | Unix | Windows |
|---|---|---|
| Özel dosya/dizin | `0600` / `0700` | POSIX kipi yok; dosya dizininin ACL'ini miras alır (ayrıntı aşağıda) |
| Profil kökü | macOS `~/Library/Application Support/GUIDE`, Linux XDG | `%LOCALAPPDATA%\GUIDE` |
| Dizin fsync | `File::open(dir).sync_all()` | no-op: dizin tanıtıcısı `File::open` ile açılamaz; NTFS üstveriyi günlükler |
| Boş alan | `statvfs` | `GetDiskFreeSpaceExW` (kullanıcı kotasına duyarlı) |
| Çakışmasız yayın | `hard_link` (EEXIST), olmazsa `renameat2(RENAME_NOREPLACE)` / `renamex_np(RENAME_EXCL)`, o da olmazsa kopya | `CreateHardLinkW`, olmazsa üzerine yazmayan `MoveFileExW`, o da olmazsa kopya |
| Dışarıdan geldi işareti | macOS `com.apple.quarantine`; Linux'ta yok | `Zone.Identifier` akışı, `ZoneId=3` |
| P2P | açık | kapalı: arayüz adı bilinmiyor, TCP kullanılır (ADR 0009) |
| Yayın kimliği | `(dev, ino)` | `GetFileInformationByHandle`: birim seri no ve 64 bit dosya dizini |
| Süreç canlılığı | `kill(pid, 0)` | `OpenProcess(QUERY_LIMITED)` + `GetExitCodeProcess == STILL_ACTIVE` |

Windows ACL ayrıntısı:

- `%LOCALAPPDATA%` altındaki profil dosyalarına varsayılan olarak yalnız kullanıcı, SYSTEM ve
  Administrators erişir.
- Hedef dizindeki `.part` dosyası o dizinin ACL'ini alır; yayımlanan dosya da aynı ACL'i alır.
- Açık DACL yazılmaz.

FAT ve exFAT birimlerde hard link yoktur. macOS'ta üzerine yazmayan yeniden adlandırma da çalışmaz (40 MB'lık
exFAT ve FAT disk görüntülerinde denendi, 27.12.2026). Dosya orada yeni bir ada kopyalanır ve özeti geri okunarak
denetlenir. Kopya bitene kadar iki kat yer gerekir; istemci bunu indirmeden önce hesaba katar. Kopya yarıda
kesilirse alma günlüğü yarım dosyayı bilir, sonraki açılışta silinir ve baştan yazılır. Dosyanın kendisinin olduğundan emin olamazsa silmez, yeni dosyayı yanına kaydeder. Hedef klasör her
indirmeden önce küçük bir dosyayla denenir. Windows ve Linux'ta gerçek FAT/exFAT birimi denenmedi.

Alınan dosya gönderenin yazdığı adla değil, temizlenmiş adla kaydedilir: görünmez karakterler atılır, art arda
boşluklar teke iner, baştaki nokta `_` olur, ad NFC'ye çevrilir. İmzalı tanımdaki ad değişmez.

Masaüstü (`guide-desktop`) Cargo değişiklikleri:

- `rfd`: `default-features=false, features=["xdg-portal"]`. `wayland` özelliği pkg-config ile
  libwayland'e bağlanıyordu ve çapraz derlemeyi kırıyordu. XDG portal Wayland'de de çalışır.
- `eframe`: Linux'ta winit için `x11` ve `wayland` özellikleri eklendi. Bunlar olmadan Linux derlemesi
  hiç olmuyordu.

Doğrulama komutları (macOS üzerinde, zig sarmalayıcıları scratchpad'de) şunlardır:

```
cargo check -p guide-client -p guide-desktop --target x86_64-unknown-linux-gnu --all-targets   # hatasız, uyarısız
cargo check -p guide-client -p guide-desktop --target x86_64-pc-windows-gnu --all-targets      # hatasız, uyarısız
cargo build -p guide-client --bin guide --target x86_64-unknown-linux-gnu  # CC/AR/linker = zig; ELF x86-64 üretildi
cargo build -p guide-client --bin guide --target x86_64-pc-windows-gnu     # BAĞLANMADI (aşağıya bakın)
```

Windows bağlama sorunu: düz `zig cc` sarmalayıcısı rustc'nin `-lwindows.0.52.0`, `-lsynchronization`,
`-lmsvcrt` ve benzeri kitaplık adlarını bulamıyor. Bunun için cargo-zigbuild ya da mingw-w64 gerekir;
ikisi de bu makinede kurulu değil.

Windows kodu yalnız derleme düzeyinde doğrulandı. Windows'ta çalıştırılmadı.

## Testler (`cargo test -p guide-client`, `tests.rs::p2p_engine`)

- `loopback_datachannel_3mib_plus_one`:
  - aynı süreçte iki gerçek DataChannel kurulur; sinyal bellek içinde gider;
  - 3 MiB + 1 bayt (4 parça) gerçek spool ve `Opener` ile aktarılır; çıktı bire bir aynıdır;
  - iki uçta seçili çift `host` türünde ve yerel kapsamdadır;
  - kanal ve ICE sayaçları en az şifreli boyut kadardır.
- `stall_without_acks_is_progress_timeout`: alıcı READY gönderir ama ACK vermez. Enjekte edilen
  400 ms sınırıyla `PROGRESS_TIMEOUT` döner.
- `no_answer_is_connect_failed_within_setup`: yanıt gelmez; 500 ms kurulum sınırıyla `CONNECT_FAILED` döner.
- `frames_reject_malformed_overlap_and_bounds`: bozuk çerçevelerin hepsi reddedilir.
- `locality_rules`: IPv4, IPv6, ULA, link-local, eşlemeli IPv6 ve genel adres durumları denenir.

Gerçek edge üzerinden iki istemciyle: `tests/system/src/p2pcases.rs` (doğrudan aktarım, ortada kesilince
TCP yedeği) ve `tests/system/tests/client.rs` (doğrudan alım sürerken sıraya giren aktarım ve gelen mesaj).

## Açık işler

- `watch` aynı anda tek alım çalıştırır. Otomatik alımlar kuyruğa girer, WS pompası onları beklemez;
  bir alım sürerken gelen doğrudan teklif `rtc.failed` ile reddedilir ve gönderen TCP'ye geçer.
- İki gerçek cihaz ve gerçek yerel ağ üzerinde P2P denemesi yapılmadı (sistem testleri loopback'te).
- Windows ikilisi için bağlama araç zinciri gerekiyor (cargo-zigbuild veya mingw-w64).
