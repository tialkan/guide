# ADR 0001 — Tüm bileşenler Rust, edge Laravel for Rust ile

**Durum:** Kabul edildi (2026-12-16)

**Bağlam.** Kılavuz bölüm 3 TypeScript/Node.js, Fastify, Socket.IO, React ve Electron öngörür. Proje sahibi tüm yazılımın Rust ile yazılmasını ve edge sunucusunun Laravel for Rust (laravel-rust 0.3, beta) ile kurulmasını istedi.

**Karar.**

| Kılavuz | Uygulama |
|---|---|
| Node.js + Fastify edge | `laravel-rust` 0.3 (Tokio + Axum), tek ikili `guide-edge` |
| pnpm çalışma alanı | Tek Cargo çalışma alanı, tek `Cargo.lock`, `xtask` komutları |
| Socket.IO | Aynı TLS portunda yalnız WebSocket, `/api/v1/ws`, aynı olay zarfı `{v,eventId,type,transferId?,version?,payload}` |
| React yönetim paneli | Sunucu tarafı MiniJinja şablonları, aynı kökenden, Node yok, dış kaynak yok |
| Electron masaüstü | Rust masaüstü istemcisi (`guide-desktop`), ağ/anahtar işlemleri `guide-client` kütüphanesinde |
| Vitest / Playwright | `cargo test`, `tests/system` Rust kabul sürücüsü |
| TLS sonlandırma | Framework TLS sunmaz. `into_router()` ile aynı süreçte rustls TLS 1.3 + karşılıklı sertifika dinleyicisi (ADR 0002) |
| Parola özeti | Framework bcrypt sunar; kılavuz Argon2id ister → `argon2` crate, GUIDE kendi kimlik tablosunu kullanır |

**Etki.** G02/G03/G04'teki teknoloji adları değişir, işlevsel gereksinimler değişmez. Kabul testleri aynı kimliklerle (T01–T19) uygulanır; Electron'a özgü ifadeler masaüstü istemcisine karşılık gelir.

**Risk.** laravel-rust beta (1.0 öncesi kırıcı değişiklik olabilir); sürüm `Cargo.lock` ile sabit.

**Ek (2026-12-27): yükseltme kuralı.**
- Çerçeve 0.3 sürümünde sabittir. Sonraki kırıcı sürümler (0.4 ile 0.7 arası) alınmadı.
- Her GUIDE sürümünden önce laravel-rust değişiklik günlüğü okunur. Güvenlik düzeltmesi varsa yükseltme ya da geri taşıma o sürüme girer; yoksa neden beklendiği sürüm kaydına yazılır.
- Yükseltme kendi dalında yapılır ve başka değişiklikle karıştırılmaz.
- RustSec duyuruları haftada bir ve `Cargo.lock` her değiştiğinde taranır (`.github/workflows/danisma.yml`). Kabul edilen istisnalar gerekçesiyle `deny.toml` içindedir.
- Derleyici sürümü `rust-toolchain.toml` ile sabittir; yükseltmesi ayrı bir değişikliktir.
