# Araç zinciri ve bağımlılık sürümleri

> **Kaynak 1: A0'ın bildirdiği ortam.** Aşağıdaki sürümler A0 tarafından bildirilmiştir. A9 bu oturumda `rustc --version` gibi komutlar çalıştırmadı.
>
> **Kaynak 2: dosyalar.** `Cargo.toml` ve `Cargo.lock` içeriği dosyalardan okunmuştur (16.12.2026; tablodaki sürümler 27.12.2026'da `Cargo.lock` ile yeniden karşılaştırıldı).
>
> **Not.** Kılavuz §3 ARM64 uyumluluğunun bir derleme testiyle sınanmasını ister. Yapıldı: edge `aarch64-unknown-linux-gnu.2.36` hedefine `cargo zigbuild` ile derlendi ve Pi 5 (16 GB, Debian 13) üzerinde çalıştı (`evidence/pi/evidence.json`).

## Geliştirme ortamı (A0'ın bildirdiği)

| Araç | Sürüm | Not |
|---|---|---|
| rustc | 1.100.1 | `rust-toolchain.toml` ile sabit; `rustup` bu sürümü kendisi kurar. `Cargo.toml` alt sınırı `rust-version = "1.99"`, `edition = "2024"` |
| cargo | rustc ile aynı dağıtım | Tek çalışma alanı, tek `Cargo.lock` |
| laravel-rust | 0.3.0 | Beta, 1.0 öncesi. Kilit dosyasıyla sabit (ADR 0001). |
| Laravel CLI | 0.5.5 | `~/.laravel/bin` |
| İşletim sistemi | macOS 27.2, arm64 (Darwin 27.2.0) | Geliştirme makinesi. Hedef düğüm Raspberry Pi OS 64 bit; saha düğümü Debian 13 arm64. |
| Python | Sürüm kaydedilmedi | Yalnız `docs/crypto/verify_vectors.py` (pyca/cryptography + OpenSSL) için ikinci doğrulama profili |

## `Cargo.lock` içindeki önemli paketler

Toplam 833 paket kaydı var (`grep -c '^name = ' Cargo.lock`).

| Alan | Paket | Sürüm |
|---|---|---|
| Çatı | laravel-rust | 0.3.0 |
| HTTP | axum | 0.8.9 |
| | hyper | 1.13.1 |
| | hyper-util | 0.1.22 |
| | tower | 0.5.3 |
| Çalışma zamanı | tokio | 1.54.2 |
| TLS | rustls | 0.23.49 |
| | tokio-rustls | 0.26.6 |
| | rustls-pki-types | 1.16.0 |
| | ring | 0.17.14 |
| PKI | rcgen | 0.14.12 (GUIDE); 0.13.2 dolaylı bağımlılık |
| WebSocket | tokio-tungstenite | 0.28.0 ve 0.29.0 (iki sürüm) |
| | tungstenite | 0.28.0 ve 0.29.0 (iki sürüm) |
| Kimlik | jsonwebtoken | 10.4.0 |
| | argon2 | 0.5.3 |
| Kripto | aes-gcm | 0.11.1 (GUIDE); 0.10.3 dolaylı bağımlılık |
| | rsa | 0.10.0 |
| | ed25519-dalek | 3.0.0 |
| | ed25519 | 3.0.0 |
| | sha2 | 0.11.3 (GUIDE); 0.10.9 dolaylı bağımlılık |
| | zeroize | 1.9.2 |
| Rastgelelik | getrandom | 0.2.17, 0.3.4, 0.4.4 (üç sürüm) |
| | rand_core | 0.6.4, 0.9.5, 0.10.1 (üç sürüm) |
| JSON | serde | 1.0.230 |
| | serde_json | 1.0.157 |
| | serde_json_canonicalizer | 0.4.1 (RFC 8785 JCS) |
| Veritabanı | libsqlite3-sys | 0.40.0 |
| Şablon | minijinja | 2.24.0 |
| Ağ | ipnet | 2.12.3 |
| Kimlik numarası | uuid | 1.29.3 |
| CLI | clap | 4.6.10 |
| İstemci (macOS) | security-framework | 3.7.0 |
| Kayıt | tracing | 0.1.45 |

## Açık işler

| İş | Sorumlu |
|---|---|
| Yinelenen sürümlerin (getrandom, rand_core, tungstenite) gözden geçirilmesi | A0 |
| `rsa` için Marvin yan kanal riskinin izlenmesi (`docs/crypto/protocol.md` §12) | A3 |

Tamamlananlar: haftalık RustSec taraması (`.github/workflows/danisma.yml`, istisnalar `deny.toml`), SBOM ve lisans listesi (`dist/SBOM`, `dist/LICENSES`), ARM64 çapraz derleme ve Pi 5 üzerinde çalıştırma.
