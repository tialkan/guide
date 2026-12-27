# NOTICE

GUIDE
Telif hakkı (c) 2026 GUIDE proje ekibi

Bu yazılımın kaynak kodu Avrupa Birliği Kamu Lisansı (EUPL) v1.2 ile lisanslanmıştır.
Lisans metni: `LICENSE` (resmî İngilizce metin). Türkçe not: `LICENSE.tr.md`.
SPDX: `EUPL-1.2`

## Üçüncü taraf bileşenler

- **Rust bağımlılıkları:** Her bağımlılık kendi lisansına tabidir. Metinler paketin içindedir:
  - `.tar.gz`, `.zip` ve `.dmg`: `LICENSES/` dizini (`THIRD-PARTY.md` ve lisans metinleri) ve
    CycloneDX SBOM.
  - `.deb`, `.msi` ve `.apk`: tek dosya `LICENSES.txt`. Bu paketlerin SBOM'u ayrı dosyadır (`SBOM/`).
  - v0.1.0 ve v0.1.1'in `.deb`, `.msi` ve `.apk` dosyalarında bu metinler yoktu.

  Dosyaları `cargo xtask package:edge`, `package:desktop` ve `package:android` üretir.
- **UniFFI** (mobil bağlayıcı üreteci ve çalışma zamanı): Mozilla Public License 2.0 (MPL-2.0).
- **Yazı tipleri:** Lato, Oswald ve Crimson Pro, SIL Open Font License 1.1 (OFL-1.1). Lisans
  metinleri yazı tipi dosyalarının yanındadır (`public/assets/fonts/OFL-*.txt`,
  `docs/admin/screens/fonts/OFL-*.txt`).

## Lisans kapsamı dışındaki görseller

Aşağıdaki görseller EUPL-1.2 kapsamında **değildir**; tüm hakları saklıdır. Bu depodan
yapılan çalışmalarda yeniden kullanılamaz, değiştirilemez ve dağıtılamaz; kendi
türevinizde kendi görsellerinizi kullanın.

- `mobile/assets/kurulum-arka-plan-koyu.jpg` ve platform projelerindeki kopyaları (Midjourney ile
  üretilmiş doku).
- Yönetim panelinin dokuları `public/assets/textures/` altındaki `giris.webp`, `serit.webp`,
  `zemin.webp` ve `bos-durum.webp`; `docs/admin/screens/textures/` altındaki kopyaları,
  `crates/guide-desktop/assets/textures/` altındaki masaüstü kopyaları ve
  `docs/design/kaynak/dokular/` altındaki `kapak.png`, `kapak.webp`, `yan-panel.webp` (Midjourney
  ile üretilmiş dokular; kaynak kaydı `docs/design/dokular.md`).
- `mobile/assets/icon/` altındaki uygulama ikonu ve iOS/Android projelerindeki türevleri.
- GUIDE logosu (nerede yer alırsa).

Kurum ve üniversite adları ile logoları ilgili kurumlarındır; bu depoda yer almaları bir
lisans verildiği anlamına gelmez.
