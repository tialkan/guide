# Kabul sürücüsü (A8) — istemci ↔ edge uçtan uca

Crate: `tests/system` (`guide-system`). Gerçek `guide-edge` süreci (ayrı port, ayrı veri dizini, 2 GB APFS sparse disk imajı), `guide-client` kütüphanesi ve ayrı istemci süreçleri (`acceptance agent send|receive|watch`). Test anahtarları yalnız bu crate'teki `FileKeyStore`'da (0600, imaj içinde); üretim `guide` ikilisi bunu seçemez. `GUIDE_MIN_FREE_PERCENT` verilmez.

## Komutlar

```bash
export PATH=/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH
export GUIDE_A8_SCRATCH=<geçici dizin>               # disk imajlarının yeri (yoksa sistem temp)
export GUIDE_A8_TESTCLOCK_TARGET=<geçici hedef dizini> # T07/T11 test-clock edge derlemesi (yoksa $TMPDIR/guide-a8-target-testclock)
cargo test -p guide-system                                   # kısa durumlar: T01 T02 T03 T05 T06 T08 T09
cargo run -p guide-system --bin acceptance -- --suite local  # tümü (T01–T13, T05B, M01–M06, D01)
cargo run -p guide-system --bin acceptance -- --case T07 --case M03
cargo run -p guide-system --bin acceptance -- --case D01 --report   # masaüstü worker katmanı
cargo run -p guide-system --bin acceptance -- compat --old-edge .. --old-client .. --new-client ..   # yayımlanmış v0.1.1 ile uyum
cargo run -p guide-system --bin acceptance -- load --clients 50 --seconds 120                        # kısa yük
cargo xtask verify:acceptance                                # son yerel koşuda listede olmayan KISMİ ya da başarısız durum varsa 1
cargo run -p guide-system --bin acceptance -- --report       # son koşunun özeti + results.json
```

`compat`, `load` ve kabul paketi haftada bir ve elle `.github/workflows/uyum.yml` ile de koşar.

Durumlar: `GEÇTİ`, `BAŞARISIZ`, `ÇALIŞTIRILAMADI`, `KISMİ` (tüm denetimler geçti ama durumun bir kısmı bu
makinede gözlenemedi; neden `partial` alanında ve özette yazılır). `results.json` özetinde `partial` sayısı da var.

Her koşu `artifacts/runs/<runId>/` altına `results.json` (makine okunur), `summary.txt` ve her test için `<T>/result.json` yazar: ortam (OS, rustc, edge ikilisi SHA-256, port, veri dizini), kaynak ağaç özeti (VCS yok: src, crates, tests, database, Cargo.* dosyalarının sıralı SHA-256'sı), komut, zaman, beklenen/gerçekleşen denetimler, kaynak/çıktı SHA-256 (Rust + `/usr/bin/shasum -a 256`). Disk imajı her test sonunda ayrılır ve silinir. T04/T05B ayrıca `p2p-evidence-{alice,bob}.jsonl`, T10 `audit-verify-*.txt`, T13 `lsof-samples.txt` yazar.

## Kayıt yolu (ADR 0005) — tüm durumlarda

`Edge::setup`: `pki:init --root` → `pki:issue-intermediate` (ara CA, varsayılan `<data>/keys/issuing-ca.*`, üretim dışı) →
yönetici tarayıcı sertifikası (`pki:issue-device --allow-ca-host-key`, yalnız yönetici) → `admin:create`.
Her istemci (`member::enroll_device`): `Guide::enroll_csr` (cihazda TLS anahtarı + CSR, challenge imzası CSR parmak izine bağlı,
istemci sertifikası yok) → `enrollmentId`/`pollSecret` KeyStore'a → onaydan önce yoklama PENDING ve giriş reddi
(`client_certificate_required`) → yönetici cihazın gösterdiği izi panel listesindeki `keyFingerprint` ile karşılaştırıp onaylar →
`wait_enrollment` (2 sn aralık; edge sınırı adres başına 30/dk, tüm istemciler 127.0.0.1'de) → yaprak + ara CA profile → giriş.
`pki:issue-device --csr` yolu sürücüde artık kullanılmıyor (istemcide elle akış duruyor).

## Kapsam

| Test | Durum (koşu `20261216T213438Z-local-57181`: 15 GEÇTİ, 5 KISMİ, 0 BAŞARISIZ, 0 ÇALIŞTIRILAMADI) | Kapsanan | Kapsanmayan / sınır |
|---|---|---|---|
| T01 | GEÇTİ | boş dizin, göç ×3 kayıpsız, serve, `/health/ready` 200 (gerçek disk), `/assets/*` 200, lsof ile yalnız loopback | panel WAN'sız açılış (tarayıcı yok) |
| T02 | GEÇTİ | CSR kaydı + onay + yoklama, onay öncesi giriş reddi, USER ile /admin 403, oturumsuz 401, logout; **ek:** `renew-cert` (yeni iz, eski sertifika TLS'de `CertificateRevoked`), rol değişikliği → açık WS'ye `session.revoked` + eski belirteçle 401, cihaz iptali → `session.revoked`, açık bağlantıda sonraki istek 401, yeni bağlantıda TLS `CertificateRevoked`, yeniden giriş reddi | — |
| T03 | GEÇTİ | 0, 1, 1 MiB−1, 1 MiB, 1 MiB+1; 1 GB+1 (istemci + edge 413); Unicode ad; ad çakışması | Electron/masaüstü profilleri |
| T04 | KISMİ | iki istemci **ayrı süreç** (`agent watch` / `agent send`, `--p2p-loopback`), 10 MB + 100 MB, rota `P2P`, seçili ICE çifti (adres/port/kapsam) ve kanal + ICE sayaçları iki uçta (`p2p-evidence-*.jsonl`), edge parça satırı 0 ve parça dosyası 0, tek makbuz, SHA-256 eşit | **aynı makine, loopback (test bayrağı); gerçek iki cihaz/LAN değil** |
| T05 | GEÇTİ | doğrudan yol yok → CONNECT_FAILED → TCP, aynı transferId, tek makbuz | izole test ağı |
| T05B | KISMİ | P2P 100 MB akarken (≥ 8 parça doğrudan, edge'de 0 parça) alıcı süreci SIGKILL → gönderen `PROGRESS_TIMEOUT` → TCP (QUEUED), alıcı yeni süreçte aynı transferId ile alır, SHA-256 eşit, tek makbuz | gönderenin kanalı kendisinin düşürmesi; loopback |
| T06 (K2) | GEÇTİ | önceki gibi (çevrimdışı alıcı, gönderen ve edge kapanır, imzalı makbuz, temizlik) | — |
| T07 | GEÇTİ | test-clock edge (ayrı hedef dizini), `serve --no-cleanup` (hazır = 503), TTL 300 sn, TTL'i 3600'e çıkarmak mevcut `expiresAt`'i değiştirmez, saat `=expiresAt−1 ms` → zarf 200 + QUEUED, `=expiresAt` → 410 + EXPIRED/TTL_EXPIRED, `+1 ms` → 410; işçi durmuşken parça dosyaları duruyor ve imha kaydı yok; `guide:cleanup` → `disposed=1`, parça dizini/satırları ve zarf gövdesi silindi, imha kaydı `physical_verified=1`, erişim kapalı | `serve` ile yeniden başlatma kolu (yalnız `guide:cleanup`) |
| T08 | GEÇTİ | önceki gibi | etiket/sıra/imza/zarf varyasyonları (edge testleri) |
| T09 | GEÇTİ | önceki gibi | makbuz yanıt kaybı |
| T10 | GEÇTİ | yönetici API ile TTL 600 + kullanıcı kotası 5 MiB, geri okuma, eski sürümle yazım 409, mevcut aktarım TTL'i sabit, yeni oturumda yeni TTL, kota aşımı 507 ve QUEUED yok, denetim filtresi (sır yok), `audit:checkpoint`, dış kontrol noktası dosyasıyla `audit:verify` 0, **izole kopyada** (tetikleyiciler düşürülüp) bir kayıt değiştirilince `audit:verify` çıkış 1 ve `seq N: event modified`, canlı zincir etkilenmez | panel sayfası (yalnız API), geçmiş filtresinin tüm alanları |
| T11 | GEÇTİ | başkasının belirteci + yanlış cihaz sertifikası → 401 `certificate_mismatch`, gönderici indirme kirası alamaz (403), servis anahtarı /metrics 200, /admin 403, iptal → 401 `key_revoked`, TLS 1.2 istemcisi el sıkışmada `ProtocolVersion`, test saatiyle +2 sa → 401 `token_expired`, izin dışı CIDR → 403 `address_not_allowed`, `admin:recover-network` ile dönüş | tam yetki matrisi (edge testleri) |
| T12 | KISMİ | disk imajı doldurulur (10 % taban) → 507, QUEUED yok; 60 MB yüklemede `kill -9` → gönderim tamamlanmış sayılmaz → yeniden başlatmada parça satırı = disk dosyası, `.tmp` yok (uzlaştırma sayaçları 0: öldürme yetim bırakmadı) → aynı transferId ile `drive_upload` → QUEUED → teslim, SHA-256 eşit, tek makbuz; **iki düğüm geçişinin yerel provası:** 1. süreç SIGINT ile durur, db + veri dizini ikinci köke taşınır (eski kökte kalmaz, eski adres yanıt vermez), aynı kimlikle 2. edge süreci, bekleyen aktarım tek teslim, tek makbuz, ikinci `receive` yeni kira/makbuz üretmez, yeni dosya yazmaz (günlükteki ilk teslimin yolunu döner) | **gerçek iki Pi değil**; arşivden dönüş, eşzamanlı kota, yarım yazım |
| T13 | KISMİ | kurulum ve kayıttan sonra başlayan 250 ms aralıklı `lsof -i -n -P` (edge + istemci süreci): STORE aktarımı (alıcı WS'siz), mesaj ve yönetim akışı; tüm uç noktalar loopback (`lsof-samples.txt`) | root/pcap yok: paket düzeyinde DNS/STUN/telemetri gözlemi yok; kurulum/kayıt örneklenmedi; TCP yedek yolu ve P2P bu koşuda yok |
| M01 | GEÇTİ | DIRECT tekliği, çevrimiçi: WS `message.new` ipucu içeriksiz, bob açar; çevrimdışı: bob kapalıyken edge'de bekleyen teslim satırı, yeniden açılınca alır, onay edge'e yansır | — |
| M02 | GEÇTİ | 3 üye 4 cihaz (carol iki profil), her alıcı cihaz açar, `message_deliveries` cihaz başına onaylı | — |
| M03 | GEÇTİ | carol çıkarılınca cihaz kümesinden düşer, yeni mesaj gövdesinde carol cihaz kimliği yok, teslim satırı yok, bekleyen listesinde yok, konuşmayı okuyamaz | — |
| M04 | GEÇTİ | bozuk imza 422 `message_invalid`, bozuk özet 422, eksik alıcı kümesi 409, hiçbiri saklanmaz; aynı yolla geçerli mesaj 201 | fazla alıcı, taklit gönderen (edge testleri) |
| M05 | KISMİ | tam onay sonrası serve işçisi gövdeyi siler, imha kaydı `physical_verified=1`, `message.purged` denetimi | TTL kolu (edge testi süreç içi saatle) |
| M06 | GEÇTİ | yönetici `/conversations/{id}`, `/messages`, `/messages/pending` → 403, denetim kayıtlarında ve panel görünümlerinde başlık/içerik yok, edge DB'de düz metin yok | — |
| D01 | GEÇTİ | iki `guide-desktop` worker (Cmd/Evt, UI yok, `test-harness` + FileKeyStore): sihirbaz CSR kaydı → ekran izi = panel izi → onay → yoklama → giriş; dosya gönder (Progress) → gelen kutusu → kabul/kaydet, SHA-256 eşit; "Teslim edildi" (`logic::state_label`) yalnız makbuzdan sonra; kişisel + grup mesaj; çıkış. Kanıt `artifacts/runs/20261217T015806Z-D01-65344/D01/D01-desktop-events.log` | egui çizimi (otomatik doğrulanmadı); MSI kurulumu Windows'ta ÇALIŞTIRILAMADI (MSI wixl ile üretildi, `msiinfo` ile File/Component/Shortcut/Upgrade tabloları doğrulandı) |

## Doğrulanan varsayımlar (uyumsuzluk bulunmadı)

- `/devices/challenge` gövdesi `{}` → 201 (enroll yolu çalışıyor).
- Kira yenileme gövdesi `{kind:"download", expectedVersion, leaseId}` → aynı `leaseId`, ileri `expiresAt`.
- Kabul = indirme kirası: QUEUED → DOWNLOADING.
- `If-Match` isteğe bağlı; istemci yalnız gövdede `expectedVersion` gönderiyor, kabul ediliyor.

Ayrıca doğrulandı: `POST /auth/refresh` (ayrı agent süreçleri yalnız saklı yenileme belirteciyle açılıyor), gövdesiz `logout` (sonra eski belirteçle `/me` 401), WS `Authorization: Bearer` + `presence.ready`.
Doğrulandı (bu tur): WS `session.revoked` (rol değişikliği, cihaz iptali). Doğrulanmadı: WS 401→refresh yolu, `directory?q=`.

## Düzeltilen edge hatası

- **Bozuk kuyruk yeniden teslim edilebilir görünüyordu (kılavuz 6.2.3 ihlali).** Parça GET'te depolanan özet tutmayınca edge 422 dönüyor ama aktarımı açık bırakıyordu; kira düşünce temizlik işçisi aktarımı yeniden QUEUED yapıyordu. Düzeltme (`src/transfers/mod.rs` `get_chunk`): özet uyuşmazlığında aktarım `FAILED` / `CHUNK_CORRUPT` olur, bildirim gönderilir, sonra 422 döner. T08 bunu kira süresi + bir temizlik tick'i sonrasında denetler. `cargo test -p guide`: 21/21.

## Değişen beklenti

- T06 "teslim sonrası zarf": ilk sürücü 404/410 bekliyordu (kılavuzda zorunlu değildi). Edge tüm terminal aktarımlar için 409 `terminal` dönüyor. Beklenti `409 terminal | 404 | 410` olarak yazıldı, kod da denetleniyor.

## A0'a bildirilen bulgular (düzeltilmedi)

1. **/assets sunumu:** `into_router` `public/`'i çatının taban yolundan sunar. `APP_BASE_PATH` (veya cwd = uygulama dizini) yoksa `/assets/guide.css` 404. Paket/systemd `WorkingDirectory` veya `APP_BASE_PATH` ayarlamalı.
2. **Terminal aktarımda zarf GET:** 409 `terminal` dönüyor; kılavuz 7'ye göre 410 daha uygun olabilir. Erişim kapalı.
3. **Dış ağ:** yalnız lsof örneklemesi (T13 KISMİ); paket düzeyi gözlem root/pcap ister.
4. **İstemci tarafı doğrulama hatası edge'e bildirilmiyor:** T08-B'de (kötü niyetli edge) istemci reddediyor, ama aktarım edge'de DOWNLOADING kalıyor ve kira düşünce QUEUED'a dönüyor. Kılavuz bunun için bir API tanımlamıyor.

## T07 için edge kancaları (A2+A4, 16.12.2026) — sürücüye bağlandı (17.12.2026)

`tests/system` T07'yi (ve T11'in süresi dolmuş oturum kolunu) test-clock ikilisiyle koşar; ikili `GUIDE_A8_TESTCLOCK_TARGET` hedef dizinine derlenir (5 GB altı boş alanda derleme reddedilir).

- **Enjekte saat yalnız test derlemesinde.** Cargo özelliği `test-clock` (varsayılan kapalı). Bu özellikle derlenen edge, `GUIDE_TEST_CLOCK=<dosya>` ile başlatılırsa dosyadaki tam sayıyı (milisaniye, negatif olabilir) **her saat okumasında** uygulama saatine ekler; `=<unix ms>` yazılırsa uygulama saati o ana dondurulur. TTL, kira, oturum, temizlik ve zamanlayıcılar bu saati kullanır. TLS sertifika süreleri gerçek saatle denetlenir, bu yüzden ofseti sertifika ömrünü aşmayacak kadar tutun (24 saat sorun değildir).
  - Üretim derlemesinde (özelliksiz) kanca derlenmez. `serve`, `GUIDE_TEST_CLOCK` tanımlıysa çıkış kodu 1 ile açılmayı reddeder. `APP_ENV=production` ise özellik olsa da reddeder.
  - Derleme: `cargo build -p guide --bin guide-edge --features test-clock`. Sürücünün mevcut `cargo build -q -p guide --bin guide-edge` çağrısı özelliksizdir. T07 için ayrı bir derleme ve ayrı bir hedef dizini (`CARGO_TARGET_DIR`) kullanın, yoksa diğer testler test saatli ikiliyle koşar.
- **Temizlik işçisini ayırma.** `serve --no-cleanup` süreç içi temizlik işçisini kapatır. Bu durumda `/health/ready` `cleanupWorker:false` gösterir (beklenen). İşçi elle `guide-edge guide:cleanup` ile çalışır: tek geçiş yapar ve JSON rapor basar (`expired, leasesReleased, disposed, retried, messagesPurged`). Komut aynı `DATABASE_URL` ve `GUIDE_DATA_DIR` ile çalıştırılmalıdır.
- **Önerilen T07 akışı:**
  0. Sürücü bu akışı `=<ms>` dondurulmuş saatle uygular (aşağıdaki ofset örneği elle deneme içindir); `--no-cleanup` ile `/health/ready` 503 döner.
  1. `echo 0 > $CLOCK`.
  2. `serve --no-cleanup` başlatın (`GUIDE_TEST_CLOCK=$CLOCK`, test-clock ikilisi).
  3. TTL'i 300 sn yapın ve çevrimdışı alıcıya aktarım kuyruğa alın.
  4. `echo 299000 > $CLOCK` yazın: zarf ve parça erişimi açık kalmalıdır.
  5. `echo 300000 > $CLOCK` yazın: işçi çalışmadan GET 410 `expired` dönmeli, durum `EXPIRED` olmalıdır.
  6. Parça dosyaları işçi çalışana kadar durur.
  7. `guide:cleanup` çalıştırın: dosyalar, zarf gövdesi ve imha kaydı (`physical_verified=1`) temizlenmiş olmalıdır.
- **İlgili edge testleri:** `transfers::ttl_boundary_with_injected_clock` (süreç içi zaman yolculuğu) ve `hardening::pki_commands_and_test_clock_guard` (özelliksiz ikili ortam değişkenini reddeder).

## Bu turda bulunan ve düzeltilen hatalar

- **Hazır denetimi `serve --no-cleanup`'ta işçiyi canlı gösteriyordu.** Başlangıç uzlaştırması `last_run`'ı ayarladığı için `/health/ready` 90 sn boyunca `cleanupWorker:true` ve 200 dönüyordu. Düzeltme (`src/services/health.rs`): işçi kapalıysa (`cleanup::enabled()`) hazır değil. T07 bunu 503 olarak denetler.
- **Test saati 1 ms sınırını sınayamıyordu.** Ofset gerçek saate eklendiği için istek süresi kadar kayıyordu. `GUIDE_TEST_CLOCK` dosyası artık `=<unix ms>` ile dondurulmuş mutlak zaman da kabul eder (yalnız `test-clock` özelliği; birim testi `offset_and_frozen`).
- **Yenileme yanıt kaybı (istemci).** Edge yenilemede eski sertifikayı aynı işlemde iptal ediyor; yanıt kaybolursa cihaz kilitlenir. İstemci yeni anahtarı istekten önce aday saklar, açılışta eşleşen adayı terfi ettirir; kalan risk `docs/desktop/client.md`'de (edge'de kesilmiş yenilemeyi geri veren uç yok — açık iş).

## Edge davranış değişiklikleri (bu sürücüyü etkileyenler)

- **Kayıt tipi birleşti:** `EnrollCsrRequest` kaldırıldı; `EnrollRequest.csr: Option<String>` (yoksa elle akış). Tel biçimi değişmedi.
- **Yeni konsol komutları:** `admin:set-cert --username .. (--cert <pem> | --cert-fingerprint <iz>)` (yalnız yerel konsol; yönetici oturumları biter, `admin.user.set_cert` denetimi) ve `admin:convert-ldap --username ..` (son yerel yönetici reddedilir). Edge testleri: `hardening::admin_set_cert_console_replaces_browser_certificate`, `hardening::admin_convert_ldap_console_keeps_last_local_admin`.

- **F-01:** `PATCH /admin/devices/{id}` onayı `keyFingerprint` olmadan 400 `fingerprint_required`, farklıysa 409 `fingerprint_mismatch` döner. `tests/system/src/admin.rs::approve` parmak izini `GET /admin/devices` listesinden okuyup gönderiyor. Panelde yönetici bunu cihaz ekranındakiyle karşılaştırır.
- **F-09:** `pki:issue-device` `--csr` olmadan yalnız `--allow-ca-host-key` ile çalışır ve uyarı basar. `tests/system/src/edge.rs` yönetici tarayıcı sertifikası satırına bu bayrak eklendi. `--ca-dir` `GUIDE_DATA_DIR` içinde olamaz; üretimde zorunludur.
- **T06:** Teslim edilmiş, terminal aktarımda `GET /envelope` artık **410** `terminal` döner.
- **T01:** `/assets/*` ikiliye gömülü (ADR 0007). `APP_BASE_PATH` olmadan da 200 döner.
- **Kapanma:** SIGINT/SIGTERM sonrası yeni bağlantı kabulü durur, açık istekler 5 sn içinde biter, soketler Close 1001 (`restart`) ile kapanır (oturum iptal edilmez, `session.revoked` gitmez; 0.1.1 `SHUTDOWN` nedenli ileti gönderirdi), işçi durur ve WAL kırpılır. Süreç 10 sn sınırının altında kapanır.

## 17.12.2026 sağlamlık turu — yeni kollar

- **T02:** yenileme yanıtı kaybı (aday anahtar + CSR saklı, yanıt atılır) → eski sertifika reddedilir → `renew_certificate` sertifikasız `/devices/certificate/recover` ile **aynı** sertifikayı alır (iz eşit), giriş; iptal edilen cihaz `reenroll` ile yeni kayıt → onay → yeni cihazla giriş (ADR 0008). Koşu `20261216T221525Z-local-75370`: GEÇTİ.
- **T05B kol 2:** gönderen kendi kanalını düşürür (`P2pConfig::test_drop_own_channel_after`, yalnız sürücü) → `RouteFallback ProgressTimeout` → TCP, tek makbuz, SHA-256 eşit; seçili çift kanal açılır açılmaz `CHANNEL_OPEN` satırıyla iki uçta kaydedilir ve uçlar birbirinin aynası. Aynı koşuda geçti (durum KISMİ: loopback).
- **M05 TTL kolu:** test-clock edge, mesaj TTL 1 gün, saat +24 sa 2 dk → serve işçisi okunmamış gövdeyi siler, imha kaydı ve `message.purged`. **Henüz koşmadı** (koşu disk sınırında durduruldu).
- **T12 (d)(e):** çalışan düğümde ikinci `migrate`/`serve` kilitle reddedilir, kilit dosyası nodeId+PID; çevrimiçi `backup:create`, serve açıkken `backup:restore` reddi, durmuşken geri yükleme → bekleyen aktarım `FAILED/RESTORED_WITHOUT_DATA`, oturumlar iptal, zarf gövdesi yok. Eşzamanlı kota ve yarım yazım edge testinde. **Henüz koşmadı.**
- **T13:** örnekleme kurulumdan önce başlar, sürücünün süreç ağacının tamamı (`pgrep -P`) örneklenir, P2P ve TCP yedek yolu koşu içinde; DNS yokluğu kod düzeyinde `hardening::no_dns_resolution_outside_configured_hosts`. KISMİ kalır (pcap yok). **Henüz koşmadı.**
