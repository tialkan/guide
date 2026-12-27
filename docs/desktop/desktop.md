# GUIDE masaüstü (A6) — `guide-desktop`

Kod: `crates/guide-desktop` (ikili `guide-desktop`). ADR 0001 gereği Electron yerine Rust: eframe/egui 0.38
(`glow`, `default_fonts`, `clipboard`, `accesskit`), dosya seçici `rfd`. Ağ, anahtar, kripto ve dosya işleri yalnız
`guide_client::Guide` içinde; arayüz bunları görmez (bölüm 8 "süreç sınırı"nın Rust karşılığı).

```sh
cargo run -p guide-desktop -- --profile alice      # bölüm 9: dev:desktop --profile alice
cargo run -p guide-desktop -- --profile bob        # aynı makinede ikinci profil
cargo test -p guide-desktop
```

## Yapı

| Dosya | Görev |
|---|---|
| `src/main.rs` | `--profile <ad>` (varsayılan `default`), yerel saat ofseti iş parçacıkları başlamadan okunur, pencere |
| `src/worker.rs` | ayrı iş parçacığında tokio çalışma zamanı; `Guide`'ın tek sahibi. UI `Cmd` gönderir, `Evt` alır; `ProgressSink` olayları kanal + `request_repaint` ile UI'ya gelir. Oturumdan sonra arka planda `watch(None)` ve açılışta `resume()` |
| `src/app.rs` | ekranlar: ilk kullanım sihirbazı, Gönder, Gelen, Giden, Ayarlar, kapanış uyarısı |
| `src/logic.rs` | UI dışı mantık + birim testleri: durum→Türkçe etiket, tr-TR boyut/hız/süre/tarih, Türkçe büyük harf (i→İ), dosya doğrulaması, GUI hata metinleri |
| `src/assets.rs` | gömülü simge ve doku PNG'leri; düğme metnine göre simge |
| `src/theme.rs` | `public/assets/guide.css` renkleri; gömülü yazı tipleri (`include_bytes!`: Lato metin, Oswald başlık, Crimson Pro "GUIDE"); logo `logo.svg` path'leriyle elle çizilir (resvg yok) |

Anahtar deposu yalnız `guide_client::os_keystore` (macOS Anahtar Zinciri, servis `GUIDE/<profil>`). Depo yoksa
uygulama yalnız kurulum yardımını gösterir; açık metne düşmez. Sihirbaz adımı diskten türetilir
(`worker::derive_step`: `config.json` yok → 1; `deviceId` yok → 2; `deviceId` var, sertifika yok → 3 (CSR kaydı
onay bekliyor); ikisi de var → 5); adım belirlemek için Anahtar Zinciri'ne dokunulmaz.

## Akış (bölüm 8 sırası)

1. **Kurum adresi**: https adresi + CA dosyası → `Guide::init`.
2. **Kayıt**: kayıt kodu, kullanıcı (yerel veya kurum dizini/LDAP), parola, cihaz adı → `enroll_csr`
   (cihaz anahtarları, TLS anahtarı ve CSR cihazda; anahtarlar Anahtar Zinciri'nde). "Gelişmiş: elle CSR ve
   sertifika" altında eski akış kalır: "CSR üret" → "CSR'yi farklı kaydet…" → kurum imzalar →
   "İmzalı sertifikayı içe aktar…" → "Cihazı kaydet (içe alınan sertifikayla)" (`enroll`).
3. **Yönetici onayı bekleniyor**: cihaz parmak izi büyük, eş aralıklı yazıyla 4'lü gruplar halinde;
   "Yöneticinize bu izi ayrı kanaldan okuyun". İz `config.json`'dan okunur (Anahtar Zinciri açılmadan).
   Onay 3 sn'de bir kendiliğinden yoklanır (`poll_enrollment`); reddedilirse "Kayıt reddedildi" ve "Yeni kodla yeniden dene" (2. adıma döner).
   Elle akışla kaydedilmiş cihazda yoklama yoktur; "Durumu yenile" = `login`.
4. **Sertifika**: APPROVED olunca yaprak + ara CA profile yazılır (TLS'de ikisi sunulur), sertifika izi gösterilir.
5. **Giriş**. Sertifika ömrünün üçte ikisi geçtiyse istemci girişte kendisi yeniler ve aynı parolayla yeniden girer. Sertifika bitmiş ya da cihaz iptal
   edilmişse "Bu cihazı yeniden kaydet" sunulur: önce sunucu yoklanır, yeni kod istenir, eski mesajlar kalır. Yerel mesajlar durdukça başka kullanıcı adı her kayıtta ve girişte reddedilir (`OTHER_USER`); kayıt adımındaki "Bu cihazdaki mesajları sil…" ile geçmiş silinince kabul edilir.
   Giriş → sekmeler (Gönder, Gelen, Giden, Mesajlar, Ayarlar). Oturum açılamazsa "Mesajları çevrimdışı görüntüle" (veya `--offline-messages`) yerel şifreli kopyayı salt okunur açar.
   Çıkış önce sorar. Oturum bu cihazda hemen kapanır; sunucuya en çok 5 sn ulaşılmaya çalışılır, ulaşılamazsa bu yazılır. Çıkışta mesajları ve istenirse
   onaylanmış cihazları silme seçeneği vardır, varsayılan silmemektir.
   Çıkışta önceki kullanıcının listeleri, seçimleri ve sonuçları bellekten temizlenir. Canlı bağlantı kalıcı olarak
   biterse (oturum iptali, yenileme reddi) "Bağlantı sona erdi. Yeniden giriş yapın." şeridi ve "Girişe dön" düğmesi çıkar.

- **Gönder**: dizinden alıcı (kendi cihazı hariç), parmak izi 4'lü gruplar; `trust_status` New/Changed ise
  açık onay kutusu (`TrustDecision`). Dosya seçici ve sürükle-bırak aynı `logic::validate_source`
  (= `guide_client::spool::check_source`: normal dosya, ≤ 1.000.000.000 bayt). Boyut, beklenen rota
  ("Uygunsa doğrudan, değilse kurum sunucusu üzerinden"), beklenen süre (son ölçülen hız; yoksa "Ölçüm yok").
  Birden çok dosya bırakılırsa yalnız ilki alınır ve bu yazılır. Aynı anda birden çok gönderim: `begin_send` aktarım kimliğini mühürlemeden önce `Progress::SendStarted` ile verir, `finish_send` mühürler ve yükler. Dosya ve alıcı adı yalnız yerel şifreli depoda (`local.enc`) tutulur.
  Masaüstü alıcısı doğrudan yolu bugün kullanmaz: bir masaüstüne giden dosya her zaman kurum sunucusu üzerinden gider ([p2p.md](p2p.md)).
- **Gelen**: parmak izi hiç onaylanmamış gönderenin dosyası, indirilmeden önce bir kez sorulur. Kabul → hedef klasör seçici → `receive` → doğrulama sonucu; reddet. "Alınanlar" listesi journal'dan:
  kayıtta "Klasörde göster" düğmesi vardır (dosyayı açmaz, klasörü açar). `Kaydedildi ve teslim onaylandı` ile `Kaydedildi, teslim onayı alınamadı` ayrı; ikincisi için
  "Teslim onayını yeniden gönder" (`resume`).
- **Giden**: durum rozeti (renk + metin), aşama (Hazırlama/Aktarım/Kuyruk/Teslim), ilerleme çubuğu, hız,
  kalan süre, rota, son değişim; bitmemiş aktarımda "İptal et" ve duruma göre "Devam et". "Yeni gönderim" yalnız kapanmış
  (başarısız ya da süresi dolmuş) aktarımda vardır; bitmemiş aktarımı istemci bağlantı gelince kendisi tamamlar.
  **"Teslim edildi" yalnız `DELIVERED`** ve makbuz bu cihazda doğrulanmışsa yazılır. Doğrulama yapılmadıysa "Teslim edildi (makbuz bu cihazda
  doğrulanmadı)", doğrulama başarısızsa "Sunucu teslim edildi diyor, makbuz doğrulanamadı" yazar.
- **Mesajlar**: solda konuşmalar (yerel okunmamış sayısı, son mesaj), "Kişisel mesaj"/"Grup oluştur" (dizinden kullanıcı seçimi);
  sağda akış: gönderen, saat (tr-TR; bugün değilse tarih), giden mesajda tek tik (gönderildi), çift gri tik (teslim edildi), çift mavi tik (okundu), yanıt (alıntı), dosya
  ekle/sürükle-bırak (grupta alıcı cihaz başına ayrı aktarım, Giden'de izlenir), sahip için üye ekle/çıkar, gruptan ayrıl.
  Gönderimde yeni/değişen cihaz varsa tüm cihazlar tek pencerede (gruplanmış parmak izi, önceki iz) listelenir; onaylanmadan gönderilmez.
  Aynı pencere, gönderenin onaylanmış izi değiştiğinde dosya alımında da çıkar ("Onayla ve al"); dosya o ana kadar indirilmez.
  Paylaşılan dosya bazı cihazlara ulaşmadıysa üst şeritte hangileri olduğu yazar.
  Değişen her cihaz kendi onay kutusunu ister. Taslak, ek ve yanıt sohbet başına saklanır. Uzun sohbette önce son 200 mesaj çizilir ("Öncekileri göster").
  Mesaj yalnız pencere odaktayken ve sohbet açıkken okundu sayılır. Doğrulanamayan ya da daha yeni sürümden gelen mesajlar bir kez bildirilir.
  Gelen mesajda gönderenin parmak izi onaylanmamış/değişmişse rozet gösterilir.
- **Ayarlar**: cihaz kimliği ve parmak izi, anahtar deposu, profil, oturum, kurum adresi, bağlantı sağlığı
  (`health/live`+`ready`, canlı bildirim durumu), yerel geçici alan boyutu, sürüm, çıkış.
- **Hatalar**: ana metin öneridir (`UiError::text`); ham kod gösterilmez. Yöneticiye iletilecek istek kimliği varsa ikinci satırdadır.
- **Profil başka yerde açık**: aynı profil ikinci pencerede ya da `guide` komutunda açıksa sihirbaz yerine bu bilgi
  gösterilir; öteki süreç kapanınca uygulama kendiliğinden sürer.
- **Kapanış**: tamamlanmamış gönderim/indirme/teslim onayı varsa kapanış iptal edilir ve uyarı penceresi açılır. macOS'ta Cmd+Q bu uyarıyı atlayabilir (koddan görüldü, denenmedi); yarım iş sonraki açılışta sürer.

## Paketleme (`crates/guide-desktop/packaging/`)

| Hedef | Dosyalar | Durum |
|---|---|---|
| macOS | `macos/Info.plist`, `macos/bundle.sh`, `macos/make-icns.sh`, `macos/icon.svg` | `bundle.sh` release ikilisinden `GUIDE.app` + `GUIDE.icns` (qlmanage→sips→iconutil) üretir; `GUIDE_SIGN_IDENTITY` yoksa ad-hoc imza ve "TEST PAKETİ" uyarısı. Debug ikiliyle karalama dizininde denendi |
| Windows | `windows/guide-desktop.wxs` (WiX v4), `windows/guide-desktop.wixl.wxs` (wixl/WiX v3 alt kümesi) | `cargo xtask package:desktop --only windows` zip + `dist/GUIDE_<sürüm>_windows_x86_64.msi` (wixl, imzasız test paketi) üretir; kurulum Windows'ta ÇALIŞTIRILAMADI |
| Linux | `linux/guide-desktop.desktop`, `linux/debian-control`, `linux/build-deb.sh` | `.tar.gz` ve `.deb` üretilir (`docs/release/platforms.md`); gerçek Linux makinede denenmedi |

## Kanıt

`docs/desktop/ui-mesajlar.png` — Mesajlar sekmesi, edge yokken boş durum + "Bağlantı yok" (`--offline-messages`, geçici profil, yalnız pencere `screencapture -l`).

`docs/desktop/ui-ilk-kullanim.png` — `GUIDE_PROFILE_DIR=<geçici> guide-desktop --profile ui-smoke`, ilk kullanım ekranı
(yalnız uygulama penceresi, `screencapture -l`).

`docs/desktop/ui-kayit-onay.png` — 3. adım "Yönetici onayı bekleniyor", gerçek edge'e (geçici, loopback) karşı
CSR kaydı yapılmış geçici profil (`GUIDE_PROFILE_DIR=<geçici>`), cihaz izi panelin bekleyen kayıt listesindeki
`keyFingerprint` ile aynı. Not: kayıt, config.json'a izi yazan değişiklikten önce yapıldığı için bu profilde
`deviceFingerprint` alanı CLI'nin bastığı izden elle eklendi; alanın kayıtta yazıldığı ve panel iziyle aynı
olduğu kabul sürücüsünde her istemci için denetlenir (`member::enroll_device`). Yalnız uygulama penceresi (`screencapture -l <pencere>`). Kayıt `guide` CLI ile
yapıldığı için masaüstü ikilisi Anahtar Zinciri öğelerine erişmek isteyince macOS erişim istemi açtı;
istem onaylanmadı, görüntü ilk yoklamadan önce alındı. Geçici profil ve dört Anahtar Zinciri öğesi
(`GUIDE/ui-kayit`) silindi.

## İkon ve dokular (A6 cila)

İkonlar `docs/design/kaynak/ikonlar/*.svg` kaynağından bir kez `rsvg-convert` ile 40 px PNG'ye (20 px'in 2x'i) çevrilip
`crates/guide-desktop/assets/icons/` altına kondu (birincil düğmeler için `-light` açık varyant); dokular WebP'den
PNG'ye (`assets/textures/`, egui'de WebP çözücü yok). Hepsi `include_bytes!` ile gömülü, `png` crate'iyle çözülür
(`src/assets.rs`); egui_extras/resvg yok. Sekmeler, durum rozetleri, rota, mesaj teslimi, parmak izi ve eylem
düğmeleri ikonludur; üst şerit `serit`, sihirbaz `giris`, konuşma listesi `yan-panel`, boş listeler `bos-durum`.
Pencere simgesi logodan (`assets/app-icon.png`). `ui-ilk-kullanim.png` ve `ui-mesajlar.png` bu sürümle yenilendi
(yalnız pencere, `screencapture -l`); `ui-kayit-onay.png` eski sürümden kalmadır (gerçek edge + kayıt gerekir).

## D01 — masaüstü uçtan uca (worker katmanı)

`guide-desktop` artık kitaplık + ikili: `src/lib.rs` `worker` ve `logic`'i dışa açar; `main.rs` egui ekranlarını
(`app`, `assets`, `theme`) tutar. `Worker::spawn_with_store(profile, store, …)` yalnız `test-harness` özelliğiyle
derlenir (tests/system bu özelliği açar; paket/release komutları açmaz, CLI argümanı yoktur) ve tests/system
`FileKeyStore`'u enjekte eder. Gerçek Anahtar Zinciri'ne dokunulmaz.

`acceptance --case D01` (tests/system/src/desktop_cases.rs): gerçek edge süreci, iki worker (alice, bob) —
sihirbaz `Init` → `EnrollCsr` → `Poll` (Pending; ekran izi = panel izi) → yönetici onayı → `Poll` (Approved,
adım Login) → `Login`; alice `Directory` + `Send` (22 `Progress` olayı) → bob `Refresh` (gelen kutusu) →
`Receive` hedef klasöre → SHA-256 kaynak = çıktı; alice tarafında `logic::state_label` makbuzdan önce
"Kuyrukta…", makbuz (edge `receipts` satırı) sonrası "Teslim edildi"; kişisel mesaj (TrustNeeded → onaylı
yeniden gönderim) iki yönlü, grup mesajı; `Logout` → giriş adımı. Sonuç: GEÇTİ (29/29 denetim), koşu
`artifacts/runs/20261217T015806Z-D01-65344/` — olay akışı `D01/D01-desktop-events.log`.

Sınır: egui pencere çizimi otomatik DOĞRULANMADI (egui_kittest eklenmedi: yerel önbellekte yok, ek bağımlılık).

## Açık işler

- Kayıt→onay→giriş, dosya ve mesaj akışları worker katmanında D01 ile edge'e karşı koşuldu; egui çiziminin
  kendisi (düğme/ekran) otomatik test edilmedi (egui_kittest yok).
- Ekran okuyucu desteği (`accesskit`) açıktır ve klavye ile gezinme penceresiz testle sınanır. VoiceOver, NVDA ve Orca ile denenmedi.
- Yerel depo bozulursa (`LOCAL_STORE`) ekranda kurtarma düğmesi yoktur; genel hata yazar.
- MSI: wixl ile üretildi, Windows'ta kurulum/kaldırma ve Authenticode imzası ÇALIŞTIRILAMADI.
- Windows/Linux `KeyStore` bağdaştırıcıları (`keyring`) ve Windows dosya kodu yazıldı, iki platform için derleme yapılır.
  Masaüstü bu platformlarda gerçek makinede denenmedi.
- Mesajlar sekmesi worker katmanında D01'de edge'e karşı denendi (ekran çizimi hariç).
- Variable Oswald/Crimson yazı tipleri varsayılan örnekle (400) çizilir.
