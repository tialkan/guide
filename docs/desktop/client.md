# GUIDE istemcisi (A6) — başsız kütüphane ve `guide` CLI

Kod: `crates/guide-client` (kütüphane `guide_client`, ikili `guide`). Masaüstü GUI
(`guide-desktop`) aynı kütüphaneyi çağırır; ağ, anahtar ve dosya işlemleri yalnız burada.

## Profil

`--profile <ad>` → `$GUIDE_PROFILE_DIR/profiles/<ad>` veya macOS'ta
`~/Library/Application Support/GUIDE/profiles/<ad>` (Linux: `$XDG_DATA_HOME/guide/...`). Dizinler 0700, dosyalar 0600.

| Dosya | İçerik |
|---|---|
| `config.json` | edge adresi, CA yolu, kullanıcı/cihaz kimliği, anahtar sürümü, cihaz anahtar parmak izi (açık; onay ekranı Anahtar Zinciri'ne dokunmadan gösterir) |
| `device.csr.pem`, `device.crt.pem` | TLS CSR ve cihaz sertifikası: yaprak + ara (issuing) CA; kök sunulmaz (açık veri) |
| `trust.json` | TOFU parmak izi deposu (alıcılar, mesaj ve dosya gönderenler) |
| `profile.lock` | profil başına tek süreç kilidi (içeriksiz; işletim sistemi kilidi) |
| `peers.json` | sohbetlerin bu cihazda sabitlenen kişileri; edge listesi bunu değiştiremez |
| `cursors.json` | sohbet başına son okunan yer |
| `cert-renewal` | son sertifika yenileme denemesi (24 saatte en çok bir deneme) |
| `local.enc` | şifreli yerel mesaj geçmişi ve aktarım adları. **Mesaj geçmişi yalnız cihazda durur**; cihaz kaybolursa sunucudan geri gelmez |
| `journal.json` | alma günlüğü: transferId, hedef dizin, aşama, imzalı makbuz. Dosya adı, yolu ve özeti yalnız alım sürerken açık durur; teslim bitince şifreli depoya geçer |
| `tmp/send-<id>/` | göndericinin şifreli parça kopyası (`NNNNNN.chunk`, `envelope.json`, `state.json`) |

**Özel anahtarlar** (cihaz anahtar paketi `DeviceKeys::to_pkcs8_bundle`, TLS anahtarı, yenileme belirteci)
yalnız `KeyStore` arkasında, macOS'ta Anahtar Zinciri'nde (`security-framework`, servis `GUIDE/<profil>`).
Linux'ta Secret Service, Windows'ta Kimlik Bilgisi Yöneticisi kullanılır. Korumalı depo yoksa istemci açık metne düşmez, hata ve kurulum yardımı verir.
Bellek içi depo yalnız `#[cfg(test)]` ve `tests/` içinde tanımlıdır; üretim ikilisi seçemez.
Erişim JWT'si yalnız bellekte, yalnız `Authorization` başlığında (HTTP ve WS yükseltmesi); URL'ye/loga girmez.

**Tek süreç.** Masaüstü uygulaması çalıştığı sürece, CLI de `health` dışındaki her komut boyunca `Profile::lock` ile
profil kilidini tutar. Süreç nasıl biterse bitsin işletim sistemi kilidi bırakır; dosyanın kalması bir şey ifade etmez.
CLI en çok 5 sn bekler, sonra `PROFILE_IN_USE` ile çıkar; masaüstü durumu ekranda söyler ve kilit boşalınca kendiliğinden
sürer. `guide watch` çalışırken aynı profille başka komut verilemez. `Guide::open` kilit almaz: mobil uygulamalar tek
süreçtir, test araçları da aynı profili bilerek birkaç süreçte açar.

## İlk kurulum (CLI)

```sh
guide --profile alice init --edge https://guide.test:8443 --ca ./ca.pem
guide --profile alice enroll --code ABCD-... --user alice [--device-name alice-mac]   # parola tty/stdin
#   ADR 0005: cihazda TLS anahtarı + CSR (Anahtar Zinciri), challenge imzası CSR parmak izine bağlı;
#   edge enrollmentId + pollSecret döner, ikisi de yalnız KeyStore'da (pollSecret sırdır).
#   Cihaz parmak izi 4'lü gruplarla basılır: yöneticiye ayrı kanaldan okunur.
guide --profile alice enroll --wait [--timeout 900]   # 3 sn'de bir yoklar (edge: adres başına 30/dk);
#   APPROVED → yaprak + ara CA profile yazılır, TLS istemcisi yenilenir; REJECTED → çıkış 3, zaman aşımı → 4
#   (--code ile --wait birlikte de verilebilir)
guide --profile alice renew-cert                      # elle yenileme; parolalı giriş, ömrün üçte ikisi geçince kendisi yeniler. Mevcut mTLS oturumuyla sertifika yenileme (yanıt kaybında aynı CSR ile kurtarır)
guide --profile alice enroll --reenroll --code K --user alice   # sertifika geçersiz/iptal → yeni anahtarlarla yeniden kayıt
# Eski elle akış (sertifika profilde varsa `enroll` bunu kullanır):
#   guide --profile alice csr ; kurum imzalar (pki:issue-device --csr) ; guide --profile alice import-cert ./alice.crt.pem
guide --profile alice login --user alice
guide --profile alice whoami
guide --profile alice directory
guide --profile alice send --to <cihazId|ad> [--trust] [--trust-new-key] dosya.bin
guide --profile bob inbox
guide --profile bob receive <transferId> --dir ~/İndirilenler [--trust-new-key <parmak izi>]    |   reject <id>
guide --profile bob watch --auto-accept --dir ~/İndirilenler      # kabul testleri
guide --profile alice status <id> | cancel <id> | outbox | resume | health | logout
```

`--json`: sonuç stdout'a tek JSON; ilerleme olayları stderr'e satır başına JSON; hata
`{"error":{code,message,suggestion}}` ve çıkış kodu 1.

## Akışlar

**Gönderme** — `spool::check_source` (≤ 1.000.000.000 bayt; 1 bayt fazlası ağ çağrısından önce red)
→ TOFU (ilk görüşte ve değişimde açık onay; dizin parmak izi anahtarlarla yeniden hesaplanır)
→ disk kontrolü → `POST /transfers` (Idempotency-Key) → `Header` (`random_nonce_prefix`)
→ tek geçiş, 1 MiB tampon, `Sealer` → `tmp/send-<id>` (0600, fsync) → `finish` → `PUT envelope`
→ döngü: `NEGOTIATING`/`DIRECT` ve doğrudan yol yok → `POST route {CONNECT_FAILED|PROGRESS_TIMEOUT}`;
`UPLOADING` → `storedChunks`'ta olmayan parçalar spool'dan (zarf özetiyle denetlenerek) yüklenir → `commit`
→ `QUEUED` → spool silinir. Yeniden şifreleme yok; spool kaybında aktarım iptal edilip yeni gönderim istenir.

**Alma** — durum/hedef/TTL kontrolü → zarf + başlık edge kaydıyla karşılaştırılır → gönderici anahtarı
`/devices/{id}/keys/{v}`, parmak izi `trust.json` ile karşılaştırılır (aşağıda) → journal `DOWNLOADING` → `lease download` (5 sn'de yenilenir; yenileme başarısızsa
indirme durur) → `Opener` ile sıralı doğrulama, hedef dizinde `.guide-<id>.part` (0600) → `finish` + fsync
→ journal `VERIFIED` → durum/TTL yeniden okunur → `link(2)` ile çakışmasız yayın (`ad (1).ext`, var olanın
üzerine yazmaz, hedefteki sembolik bağlantıyı izlemez; hedef dizin bağlantı olamaz) → imzalı makbuz journal'a
(`PUBLISHED`) → `POST receipt` → `RECEIPT_SENT`. Makbuz gönderilemezse durum
**"Kaydedildi, teslim onayı alınamadı"**; `guide resume` aynı
makbuz baytlarını yeniden gönderir. Makbuz dosyanın o anda doğrulanıp kaydedildiğini söyler; dosya sonradan taşınmış ya da
silinmiş olsa da gönderilir. Inode eşleşmesiyle ikinci kopya oluşmaz. Doğrulama hatasında
geçici dosya silinir, yayın ve makbuz yok.

**Gönderenin anahtarı:** mesajlardaki güven modeliyle aynıdır. Onaylı iz: alım sürer. İlk kez görülen cihaz: arayüzler indirmeden önce sorar (`incoming_trust`).
`guide receive` yalnız terminalde ve `--json` olmadan sorar; betikte sormadan alır ve sonunda izin onaylanmadığını yazar. Kütüphane alımı durdurmaz ve izi kendiliğinden onaylamaz (`ReceiveOutcome::sender_trust = New`);
`guide watch --auto-accept` sormadan alır ve onaylanmadığını yazar. Onaylanandan farklı iz: hiçbir şey indirilmeden
`ClientError::SenderKeyChanged(PendingTrust)` döner, aktarım kuyrukta kalır. Kullanıcı eski ve yeni izi görür; onaylarsa
`receive_approved(id, dir, &[(cihaz, iz)])` yalnız o iz için sürer ve izi `trust.json`'a yazar.

**Sohbette dosya paylaşımı:** `share_file_in_conversation` her alıcı cihaz için ayrı aktarım açar. Ulaşılamayan cihaz
diğerlerini durdurmaz: aktarımı iptal edilir ve `SharedFile::missed` içinde döner. Başka hiçbir üyeye ulaşmadıysa ya da
mesaj gönderilemediyse açılan bütün aktarımlar iptal edilir ve hata döner. Bağlantı yokken iptal edilemeyenler
`tmp/send-<id>/` boş dizini olarak işaretlenir, bağlantı gelince (`resume`, `watch`) iptal edilir.
Paylaşım sürerken aktarımları `tmp/share-<id>.json` tutar; uygulama mesajı göndermeden kapanırsa sonraki açılışta hepsi iptal edilir.

**Gerçek zamanlı** — `wss://<edge>/api/v1/ws`, `Authorization: Bearer`, ilk ileti `presence.ready`.
`transfer.available/changed` yalnız ipucu: durum her zaman `GET /transfers/{id}` ile okunur. Her bağlanışta
önce mesajlar çekilir, yarım kalan alımlar ve (otomatik kabulde) gelen kutusu sıraya alınır; aynı anda tek alım çalışır,
WS pompası onu beklemez. Bağlantı koparsa edge üzerinden süren indirme bitirilir, sonra yeniden bağlanılır. Kopmada 1,2,4,8,16, en çok 30 sn, rastgele sapmalı bekleme.
`session.revoked` → oturum kapanır. Sunucu planlı kapanırken bu iletiyi göndermez: Close 1001 (`restart`) gelir, oturum sürer ve istemci yeniden bağlanır.
0.1.1 sunucusunun `SHUTDOWN` nedenli iletisi de oturumu bitirmez. Parça yükleme ve indirme isteği 130 sn'de zaman aşımına uğrar.

## Edge API varsayımları (sözleşmede olmayanlar)

| Konu | Varsayım | Durum |
|---|---|---|
| Taban | `{edge}/api/v1` + kılavuz bölüm 7 yolları (`api::paths`) | doğrulandı: `src/routes/guide.rs` |
| Kimlik | `Authorization: Bearer <access>` | edge `services/auth.rs` ile uyumlu |
| Liste | `GET /transfers?direction=incoming|outgoing`, yanıt dizi | doğrulandı (`{items}` da kabul edilir) |
| Dizin | `GET /directory` dizinin tamamı; ada göre süzme istemcide (`Guide::directory(q)`) | doğrulandı |
| Cihaz anahtarı | `GET /devices/{id}/keys/{v}` → `DirectoryEntry` | doğrulandı |
| Challenge | `POST /devices/challenge` gövde `{}` | edge sertifika izini bağlantıdan alır |
| Enroll yanıtı | `{deviceId, status, keyVersion, keyFingerprint, certFingerprint}` | doğrulandı: `EnrollResult` camelCase, 202 |
| certFingerprint | base64url(SHA-256(leaf DER)) | `guide-pki::fingerprint` ile aynı |
| Parça PUT | gövde ham `application/octet-stream`, `Content-Length` | doğrulandı (özet edge'de zarftan denetlenir) |
| Parça GET | kira kimliği `guide-lease-id` başlığında | doğrulandı: `LEASE_HEADER` |
| Makbuz yanıtı | `{transferId,state,receipt,receivedAt,keyVersion}` | doğrulandı: `ReceiptView` |
| WS | `Authorization: Bearer`, `presence.ready` cihaz ister | doğrulandı: `system::ws`, `signaling::handle` |
| Kira yenileme | `{kind:download, expectedVersion: <son kira version>, leaseId}` | |
| commit/cancel/reject/route | `{expectedVersion}` gövdede (If-Match gönderilmez; edge isteğe bağlı) | doğrulandı |
| Logout | `POST /auth/logout` gövdesiz, Bearer | doğrulandı |
| Refresh | `POST /auth/refresh {refreshToken}`; önce Anahtar Zinciri'ndeki güncel belirteç okunur (süreçler arası rotasyon) | doğrulandı |
| Yenileme belirteci | süreçler arası CLI kullanımı için Anahtar Zinciri'nde | JWT kalıcı değil |
| Kabul | "kabul" = indirme kirası almak | |

## GUI giriş noktaları (`guide_client::Guide`)

Kurulum (ağsız): `Profile::open`, `Guide::init`, `Guide::ensure_tls_csr`, `Guide::import_cert`, `os_keystore`.
Kayıt (ADR 0005): `enroll_csr` → `poll_enrollment` / `wait_enrollment` → (APPROVED) sertifika kurulur; `enrollment_pending`; `renew_certificate`.
Kayıt isteği bir kez gönderilir, yinelenmez: edge isteği kabul edince kod harcanır. Yanıt alınamazsa
`ENROLLMENT_UNCONFIRMED` döner ve kullanıcıya yöneticiden yeni kod istemesi söylenir.
Oturum: `Guide::open(profile, store).await`, `.with_progress(sink)`, `enroll` (elle akış), `login`, `logout`, `whoami`, `device_fingerprint`, `tls_config`.

**Girişte yenileme.** `login`, sertifikanın üçte ikisi geçtiyse yeniler ve aynı parolayla yeniden girer. Yenilenemezse giriş yine sürer.
Yenileme cihazın imza ve sarma anahtarlarını değiştirmez (F-22).

**Sertifika yenileme ve yanıt kaybı (ADR 0008).** Edge yeni sertifikayı keserken aynı işlemde cihaz bağını
yeniye çevirir ve eskisini iptal eder (CRL + oturum sonu). İstemci yeni anahtarı **ve CSR'ı** istekten önce aday
olarak saklar (`tls-key-next`, `tls-csr-next`). Yanıt kaybolursa `renew_certificate` (veya `recover_renewal`)
istemci sertifikası olmadan `POST /devices/certificate/recover` ile aynı CSR için kesilmiş sertifikayı ister
(cihaz imza anahtarıyla imzalı, 5 dk pencere, sertifika hâlâ cihazınki olmalı) ve kurar; yeni sertifika üretilmez.
Bekleyen aday varken yeni CSR üretilmez, önce kurtarma denenir. `Guide::open` CSR'lı adayı silmez (kurtarma için
saklar); sertifika adayla eşleşiyorsa adayı terfi ettirir. Pencere kaçtıysa veya yönetici cihazı iptal ettiyse
**yeniden kayıt**: `Guide::reenroll(code, user, password, device_name)` / `guide enroll --reenroll --code .. --user ..`
eski TLS anahtarını, sertifikayı, CSR'ı, oturumu ve bekleyen yenilemeyi atar, yeni cihaz anahtarları üretir (eskileri
silinir; yerel geçmişin kendi anahtarı `local-store-key` kalır) ve yeni kayıt açar; yönetici yeni izi karşılaştırır.
Kanıt: T02 (yanıt kaybı ve yeniden kayıt kolları), edge `issuing_ca::e06_lost_renewal_response_is_recovered_idempotently`,
istemci `pending_renewal_candidate_is_kept_for_recovery`. REJECTED yoklamasında `deviceId` ve iz config'ten silinir (sihirbaz 2. adıma döner).
Gönder: `directory`, `resolve_recipient`, `trust_status` (onay ekranı için New/Known/Changed), `send_file(entry, TrustDecision, path)`, `drive_upload(id)`, `cancel`, `outbox`.
Al: `inbox`, `receive(id, dir)`, `receive_approved(id, dir, onaylar)`, `reject`, `status`, `journal()` (`JournalEntry::status_text`), `resume` (yarım kalan bütün alımlar ve gönderimler).
Canlı: `watch(Option<dir>)` (uzun süreli görev; iptal için tokio görevini durdurun).
P2P: `with_p2p(P2pConfig)` yerleşik WebRTC motoru (CLI ve masaüstü varsayılan açık; `GUIDE_P2P=off` kapatır; Windows'ta arayüz adı okunamadığı için kullanılmaz). Alıcı tarafında yalnız `guide watch --auto-accept` doğrudan yolu kabul eder. Ayrıntı: `docs/desktop/p2p.md`.

Kurum P2P politikası (ADR 0009, F-27): istemci her doğrudan denemeden önce `GET /me` yanıtındaki `p2pPolicy {allowedCidrs, allowMdns, version}` alanını okur ve `P2pConfig::apply_policy` ile uygular. Aday süzgeci ve seçili çift özel adres, tünel olmayan arayüz **ve** politika listesi koşullarının hepsini arar; iki uçtan biri listede değilse `CONNECT_FAILED` → TCP. Politika yoksa (eski edge, hata) P2P denenmez. mDNS yalnız politikadaki `allowMdns` ile belirlenir. Sayfalı liste: `Api::list_transfers_page(dir, state, cursor, limit)` (F-15).
İlerleme: `Progress::{Sealing, Uploading, Downloading, State, RouteFallback, Published, ReceiptSent, ReceiptPending, Event, Reconnecting, DirectPath}`
`ProgressSink = Arc<dyn Fn(&Progress) + Send + Sync>` üzerinden; GUI bunu kanal ile UI iş parçacığına aktarır.
Hata: `ClientError::{code(), suggestion(), suggestion_for(Surface::Gui)}` Türkçe eylem önerisi; `ReceiveFailed.suggestion` arayüz metnidir.

## Açık işler

- Linux Secret Service ve Windows Kimlik Bilgisi Yöneticisi bağdaştırıcıları yazıldı, bu platformlarda çalıştırılmadı.
- Dosya yazımı async görev içinde eşzamanlı `std::fs` kullanır; GUI için `spawn_blocking`'e taşınabilir.

Gerçek edge'e karşı istemci testi: `tests/system/tests/client.rs`.

## Mesajlaşma ve ikinci tur eklemeleri (A6)

- `messaging.rs`: `send_sealed` (GET devices → TOFU → seal → POST), `ingest`/`sync_conversation` (doğrula → yerel depo → ack). Ağ katmanı `MessageApi` arkasında; birim testleri sahte edge ile.
- **Yeniden mühürleme kuralı:** `409 conversation_version`/`recipients_mismatch` → cihazlar yeniden okunur, TOFU yeniden çalışır, **yeni messageId** ile mühürlenir (sözleşme: aynı id + farklı gövde → 409). `409 recipient_without_device` (karşı tarafta onaylı cihaz yok) kesindir, yeniden denenmez; istemci bunu göndermeden önce kendisi de denetler (`RECIPIENT_WITHOUT_DEVICE`). Kalan 409'larda bir kez yeni id. En çok iki yeniden mühürleme. Ağ yeniden denemesi aynı baytları gönderir (aynı id + aynı gövde → 200).
- **Grup TOFU:** tüm yeni/değişen cihazlar `ClientError::TrustRequired(Vec<PendingTrust>)` ile birlikte döner; onay (cihaz, parmak izi) çiftine bağlıdır. Kendi cihazın dizin kaydı yerel anahtarla karşılaştırılır. Onaylanmayan cihaz atlanmaz (edge tam küme ister), mesaj gönderilmez.
- **Gelen:** gönderen anahtarı `/devices/{id}/keys/{v}`; parmak izi güven deposuyla karşılaştırılır (Known/New/Changed olarak saklanır, otomatik onaylanmaz). Doğrulanamayan mesaj yerelde `Failed` olarak işaretlenir, ack edilmez, yeniden denenmez. Daha yeni protokol sürümündeki mesaj bozuk sayılmaz: `UNSUPPORTED_VERSION` ile atlanır, onaylanmaz ve sunucuda bekler. Edge başka kişinin cihazını listelerse gönderim `FOREIGN_DEVICE` ile durur. Okunmamış sayısı yereldir.
- **Yerel şifreli depo** `profil/local.enc`: satır başına AES-256-GCM (anahtar KeyStore'da `local-store-key`), mesaj içeriği, konuşma görünümü ve aktarım üst verisi (dosya adı, karşı taraf). Edge'e dosya adı gönderilmez. Dosyaya yalnız ekleme yapılır; açılışta, yerini yenisi almış satırlar en az 64 ve toplamın dörtte biri kadarsa dosya yeniden yazılır: güncel durum yeni rastgele nonce'larla mühürlenir, geri açılıp karşılaştırılır, geçici dosya + fsync + yeniden adlandırma ile yerine konur. Mesaj silinmez. Ekleme ve yeniden yazma `local.enc.lock` ile sıralanır.
  - **Bozulma.** Yarım kalmış son ekleme atılır. Tam ama çözülemeyen son satır, bir sonraki eklemeden önce kesilir; dosyanın o hali `local.enc.bozuk-<tarih>` adıyla kenarda saklanır. Başka yerdeki bozulmada ya da anahtar kaybında depo durur (`LOCAL_STORE`) ve dosyaya dokunulmaz: sessiz onarım, kurcalamayı da gizlerdi. `guide chat recover` (`Guide::recover_local_store`) yalnız istenince çalışır. Eski dosyayı saklar, okunabilen kayıtları bırakır, atlanan kayıt sayısını söyler. Yerel geçmiş silinirken bu kopyalar da silinir.
  - **Bellek kopyası.** Çözülmüş kayıtlar uygulama açıkken bellekte açık metin olarak durur; böylece yeni bir mesaj bütün geçmişi yeniden çözmez. Belleği okuyabilen biri zaten anahtarı da okuyabilir, yine de bu bilinçli bir tercihtir. Dosyanın kimliği, boyutu ya da değişme zamanı farklıysa dosya baştan okunur.
- **Makbuz:** gönderen istemci alıcının imzalı makbuzunu kendisi de doğrular ve sonucu aktarımla saklar. Eski sürümle ya da doğrudan yoldan giden dosyada sonuç "denetlenmedi"dir.
- **Yerel silme:** `Guide::wipe_local_messages` geçmişi, bozuk kopyaları ve yarım indirmelerin açık parçasını siler.
- **İki aşamalı gönderim:** `begin_send` (kimlik hemen, `Progress::SendStarted`) + `finish_send`.
- **Devam eden indirme:** doğrulanmış parçalar şifreli olarak `tmp/recv-<id>/sealed.bin`'e eklenir; yeniden denemede yeni bir `Opener`'dan geçirilerek `.part` yeniden kurulur, yalnız kalan parçalar indirilir. Geçici disk ~2× dosya boyutu (guide-crypto'ya "doğrulanmış düz metin önekinden devam" API'si eklenirse kalkar).
- **Bütünlük bildirimi:** edge kaynaklı doğrulama hatasında `POST /transfers/{id}/reject {expectedVersion, reason:"INTEGRITY_FAILED"}` (en iyi çaba).
- `ClientError::DevicePending` (403 `*pending*`), `suggestion_for(Surface::Cli|Gui)`.
- F-10: Linux Secret Service (zbus, saf Rust) ve Windows Credential Manager (doğrudan `CredWriteW`; kayıtlar `CRED_PERSIST_LOCAL_MACHINE` türündedir ve başka bilgisayara taşınmaz, v0.1.1 kayıtları okunurken bu türe çevrilir); sırlar 2048 baytlık parçalara bölünür. Yeni değer önce kullanılmayan parça adlarına yazılıp geri okunur, sonra başlık değişir, en son eski parçalar silinir; yarıda kalan yazma eski anahtarı bozmaz. Servis yoksa açık metne düşülmez.
- CLI: `guide chat list|new --with|group --title --members|send <konuşma> "metin" [--file] [--reply-to] [--trust cihaz=iz]|read|members [--add|--remove]|leave`, `--json`.
