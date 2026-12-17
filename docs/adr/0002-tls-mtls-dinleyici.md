# ADR 0002 — Uygulama içi TLS 1.3 ve karşılıklı sertifika doğrulaması

**Durum:** Kabul edildi

Laravel for Rust HTTPS'i yük dengeleyiciye bırakır. GUIDE (G07, bölüm 4.1) TLS 1.3 ve her istekte cihaz sertifikası ister. `Application::into_router()` çıktısı rustls ile yalnız TLS 1.3, istemci sertifikası isteğe bağlı doğrulanarak (kayıt ve yönetici tarayıcısı istisnaları uygulamada) sunulur. Doğrulanan sertifikanın SHA-256 parmak izi ve bağlantı IP'si her isteğe sunucu tarafından eklenir; istemciden gelen eşdeğer başlıklar silinir. Düz HTTP dinleyici üretim yapılandırmasında açılmaz.
