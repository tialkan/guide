# ADR 0007 — Panel varlıkları ikiliye gömülür

**Durum:** Kabul edildi (2026-12-16, A2; T01 bulgusu, Pi paketi)

**Bağlam.** Çatı `public/`'i uygulama taban yolundan (`APP_BASE_PATH` veya çalışma dizini) sunar. systemd `WorkingDirectory` veya `APP_BASE_PATH` unutulursa `/assets/guide.css` 404 olur (T01 gözlemi). Pi paketi tek ikili + veri dizini olarak dağıtılacak.

**Seçenekler.** (a) `GUIDE_PUBLIC_DIR`/`APP_BASE_PATH` zorunlu kılmak; (b) derlemeye gömmek (`include_dir` benzeri crate); (c) yeni bağımlılık olmadan `build.rs` ile `include_bytes!` tablosu.

**Karar.** (c). `build.rs`, `public/` altındaki tüm dosyalar için `OUT_DIR/public_assets.rs` üretir; `GET /assets/{*path}` ve `GET /favicon.ico` (`src/http/handlers/assets.rs`) yalnız bu tablodan, tam yol eşleşmesiyle sunar (dizin gezinmesi mümkün değil), `Content-Type`, `Cache-Control: public, max-age=3600`, `X-Content-Type-Options: nosniff` ekler. Boyut ≈1,7 MB (yazı tipleri dahil). Yeni bağımlılık yok.

**Sonuç.** Varlıklar çalışma dizininden bağımsızdır; `APP_BASE_PATH` artık varlıklar için gerekmez. Varlık değişikliği yeniden derleme ister. MiniJinja şablonları (`resources/views`) A5 panelinde kullanılacaksa aynı sorun onlar için de geçerlidir: A5 şablonları da gömmeli veya `APP_BASE_PATH` kurulumda zorunlu olmalıdır. Test: `hardening::assets_are_served_from_the_binary`.
