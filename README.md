# GUIDE: kurum içi güvenli dosya paylaşımı

GUIDE, bir kurumun kendi yerel ağında çalışan, uçtan uca şifreli dosya ve mesaj paylaşım
sistemidir. Dosyalar kurum dışındaki bir buluta gitmez. Kurum içinde küçük bir sunucu (ör.
Raspberry Pi 5) "edge" olarak çalışır; kullanıcılar masaüstü, komut satırı ya da mobil uygulama
ile bağlanır.

> Ankara Yıldırım Beyazıt Üniversitesi Bilimsel Araştırma Projeleri (BAP) kapsamında yürütülen **2026-3028** kodlu lisans öğrencisi katılımlı araştırma projesi (18.05.2026 ile 18.05.2027).
> Proje yöneticisi: Doç. Dr. Abdullah Orman. Araştırmacılar: Öğr. Gör. Tarık İsmet Alkan, Öğr. Gör. Rukiye Orman. Öğrenci araştırmacı: Buğra Yücel.
> Tanıtım sitesi: https://kurumici.com

## Durum

GUIDE bir **araştırma prototipidir**. Üretimde kullanıma hazır değildir.

- Paketler **imzasız test paketleridir** (macOS paketi ad-hoc imzalı, notarize edilmemiş;
  Windows ve Linux paketleri imzasız). İşletim sistemi uyarı gösterebilir.
- Bağımsız bir güvenlik değerlendirmesi yapılmadı. Bilinen bulgular:
  [docs/security/findings.md](docs/security/findings.md).
- Hukuki uygunluk (ör. KVKK) kurumun kendi değerlendirmesine bağlıdır; bu yazılım tek başına
  bir uygunluk güvencesi vermez.

**Doğrulananlar** (ayrıntı: [docs/status.md](docs/status.md), kanıtlar: [evidence/](evidence/)):

- Çalışma alanı testleri macOS'ta geçiyor (`cargo test --workspace`).
- Yerel kabul koşusu: 17 durum geçti, 4 kısmi, 0 başarısız.
- Edge sunucusu gerçek bir Raspberry Pi 5 (16 GB, SD kart, Wi-Fi) üzerinde kurulum betiğiyle
  kuruldu, systemd altında çalıştırıldı ve yükseltildi; aynı yerel ağda uzak kayıt ve aktarım
  denendi.
- v0.1.2 paketi aynı Pi'de ayrı bir deneme kurulumunda sınandı: v0.1.1'den yükseltme, şifreli yedek
  ve geri yükleme geçti.
- Aynı Pi üzerinde 24 saatlik dayanıklılık koşusu geçti: 1378 aktarımın tümü teslim edildi
  ([docs/research/soak.md](docs/research/soak.md)).
- iOS simülatöründe ve Android emülatöründe kayıt, giriş, dosya gönderme ve alma denendi.

**Doğrulanmayanlar:**

- Gerçek Windows ve Linux makinelerinde kurulum ve kaldırma.
- Gerçek iOS ve Android cihazlar.
- İki gerçek edge düğümü arasında geçiş.
- Kılavuzun hedef donanımı (NVMe disk ve kablolu ağ).
- Kurum pilotu.
- Kod imzalama ve notarize.

## Nasıl çalışır

- Dosya edge üzerinden gider (TCP). Alıcı çevrimdışıysa edge'de şifreli bekler (STORE).
- Doğrudan aktarım (P2P) bugün yalnız alıcı komut satırında otomatik kabulle dinliyorsa çalışır
  (`guide watch --auto-accept`). Masaüstü alıcısı edge yolunu kullanır; mobilde ve Windows'ta P2P
  kapalıdır ([docs/desktop/p2p.md](docs/desktop/p2p.md)).
- Edge dosya içeriğini çözemez; şifreleme ve çözme uçlarda yapılır.
- Alıcı dosyayı doğrulayıp imzalı makbuz gönderene kadar dosya "teslim edildi" sayılmaz. Makbuzu
  edge ve gönderenin istemcisi doğrular; doğrulanamayan makbuz ekranda ayrıca yazılır. Makbuz
  hukuki bir inkâr edilemezlik iddiası taşımaz.
- Mesaj geçmişi yalnız cihazlarda durur. Cihaz kaybolursa geçmiş sunucudan geri gelmez.
- Bağlantılar TLS 1.3 ve karşılıklı sertifika doğrulaması kullanır; sertifikaları kurumun kendi
  CA'sı verir. Yönetici işlemleri imzalı bir denetim zincirine yazılır.

## Hızlı deneme

### Hazır paketleri indirip kurmak

Paketler GitHub **Releases** sayfasındadır. Her sürümde `SHA256SUMS.txt` dosyası vardır;
indirdiğiniz dosyayı doğrulayın:

```sh
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
```

| Paket | Platform |
|---|---|
| `guide-edge_<sürüm>_arm64.tar.gz`, `_amd64.tar.gz` | Edge sunucusu (Raspberry Pi 5 / Linux) |
| `GUIDE_<sürüm>_macos_arm64.dmg` / `.zip` | Masaüstü, macOS (Apple Silicon) |
| `GUIDE_<sürüm>_windows_x86_64.msi` / `.zip` | Masaüstü, Windows |
| `guide-desktop_<sürüm>_amd64.deb`, `GUIDE_<sürüm>_linux_x86_64.tar.gz` | Masaüstü, Linux |

- İlk deneme (root gerektirmez): [docs/ops/ilk-deneme.md](docs/ops/ilk-deneme.md)
- Edge kurulumu: [docs/ops/install.md](docs/ops/install.md)
- Masaüstü kurulumu: [docs/ops/desktop-install.md](docs/ops/desktop-install.md)
- Paketler ve platformlar: [docs/release/platforms.md](docs/release/platforms.md)

### Kaynaktan derlemek (macOS veya Linux)

Önkoşullar: `rustup` (derleyici sürümünü `rust-toolchain.toml` seçer: 1.100.1), `curl`, `openssl`.

```sh
cargo xtask doctor                         # ortamı denetle
cargo xtask dev:init                       # yerel CA, yönetici ve iki deneme kullanıcısı
cargo xtask dev:up                         # edge: https://127.0.0.1:8443
cargo xtask dev:desktop --profile alice    # 1. terminal
cargo xtask dev:desktop --profile bob      # 2. terminal
cargo xtask dev:down                       # durdur
```

Kayıt kodları ve yerel parolalar `.guide-dev/secrets.json` dosyasına yazılır (depoya girmez).
Yönetim paneli `https://127.0.0.1:8443/admin/` adresindedir ve yönetici tarayıcı sertifikası
ister: [docs/admin/browser-certificate.md](docs/admin/browser-certificate.md). Panelde yeni
cihazı onayladıktan sonra alice'ten bob'a dosya gönderebilirsiniz.

Testler:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
```

Tüm `cargo xtask` komutları (paketleme, kabul testleri, ölçüm, mobil derleme) için
[docs/ops/operations.md](docs/ops/operations.md) ve `cargo xtask --help`.

## Mimari

| Yol | İçerik |
|---|---|
| `src/`, `database/`, `resources/`, `public/` | Edge sunucusu (`guide-edge`, Laravel for Rust): API, yönetim paneli, kuyruk, denetim zinciri |
| `crates/guide-contracts` | İstemci ve sunucu arasındaki protokol tipleri |
| `crates/guide-crypto` | Uçtan uca şifreleme ve imzalar |
| `crates/guide-pki` | Kurum CA'sı ve sertifika işlemleri |
| `crates/guide-client` | İstemci çekirdeği ve komut satırı istemcisi (`guide`) |
| `crates/guide-desktop` | Masaüstü uygulaması (macOS, Windows, Linux) |
| `crates/guide-mobile-core`, `mobile/` | iOS ve Android için ortak çekirdek (UniFFI) ve uygulamalar |
| `tests/` | Entegrasyon testleri; `tests/system` kabul sürücüsü |
| `xtask/` | Ortak komut arayüzü (`cargo xtask <komut>`) |
| `ops/` | Kurulum, systemd, yedekleme, geri alma betikleri |
| `docs/` | Mimari kararlar (ADR), güvenlik, işletim, araştırma, sürüm belgeleri |
| `evidence/` | Temizlenmiş test ve koşu kanıtları |

## Belgeler

- Mimari kararlar: [docs/adr/](docs/adr/)
- Kriptografi: [docs/crypto/](docs/crypto/)
- Güvenlik bulguları: [docs/security/findings.md](docs/security/findings.md)
- Kamu mevzuatı eşlemesi (hukuki görüş bekliyor): [docs/security/mevzuat-eslemesi.md](docs/security/mevzuat-eslemesi.md)
- İşletim: [docs/ops/](docs/ops/)
- Mobil: [docs/mobile/](docs/mobile/)
- Saha ve araştırma: [docs/research/](docs/research/)
- Durum tablosu: [docs/status.md](docs/status.md)

## Lisans

Kaynak kod **EUPL-1.2** (Avrupa Birliği Kamu Lisansı v1.2) ile lisanslanmıştır: [LICENSE](LICENSE).
Türkçe not: [LICENSE.tr.md](LICENSE.tr.md). Üçüncü taraf bileşenler ve lisans dışı görseller
(uygulama ikonu, logo, arka plan dokusu): [NOTICE.md](NOTICE.md).

Güvenlik açığı bildirimi: [SECURITY.md](SECURITY.md). Katkı: [CONTRIBUTING.md](CONTRIBUTING.md).

---

## English summary

GUIDE is a research prototype for end-to-end encrypted file and message sharing inside an
institution's own network. A small on-premises server (the "edge", e.g. a Raspberry Pi 5)
relays and stores encrypted data it cannot read; desktop, CLI and mobile clients connect over
mutually authenticated TLS 1.3 with certificates from the institution's own CA.

Status: research prototype, not production ready. Release packages are unsigned test builds.
Workspace tests pass on macOS. The edge has been installed, upgraded and run for a 24-hour soak
test on a real Raspberry Pi 5 (16 GB, SD card, Wi-Fi). Real Windows/Linux installs, physical mobile
devices, a second edge node, restore on the Pi, NVMe storage and an institutional pilot have not
been verified. No independent security audit has been done.

Try it: download packages from GitHub Releases and verify them with `SHA256SUMS.txt`, or build from
source with `cargo xtask dev:init && cargo xtask dev:up`. Documentation is mostly in Turkish.

License: EUPL-1.2 (see `LICENSE`). Images listed in `NOTICE.md` are not covered by the licence.
