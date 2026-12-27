# ADR 0005 — Edge üzerinde kısıtlı ara CA ile kolay cihaz kaydı ve LDAP girişi

**Durum:** Kabul edildi (2026-12-16, proje sahibinin kararı: "A olsun, LDAP girişini de ekle")

## Bağlam

Kılavuz 4.1.1 CA özel anahtarının edge'e konmamasını ister. Mevcut akışta çalışan CSR üretir, yönetici bunu ayrı CA makinesinde imzalar ve çalışan sertifikayı içe aktarır. Bu güvenli ama 50 kişilik bir kurumda zahmetlidir. Proje sahibi kurulumu kolaylaştırmak için edge'de kısıtlı bir ara CA'yı (seçenek A) ve kurum dizinine LDAP ile girişi seçti.

## Karar 1 — Kısıtlı ara CA

- **Kök CA çevrimdışı kalır.** Kök CA (`pki:init --root`) edge dışında, ayrı bir makinede veya çevrimdışı ortamda tutulur. Kök anahtar edge'e ve kurulum paketine girmez (kılavuz 4.1.1 korunur).
- **Ara CA'nın kısıtları.** Kök, edge için bir ara CA sertifikası imzalar (`pki:issue-intermediate`). Bu sertifika:
  - `pathLenConstraint=0` taşır, yani alt CA üretemez;
  - `nameConstraints` ile kurum alanıyla sınırlıdır;
  - en çok 1 yıl geçerlidir;
  - `keyUsage=keyCertSign,cRLSign` ve yalnız istemci kimlik doğrulaması amacı (EKU) taşır;
  - sunucu sertifikası imzalayamaz.
- **Ara CA anahtarının saklanması.** Anahtar edge veri dizininden ayrı, 0600 izinli bir dosyadadır (`GUIDE_ISSUING_CA_KEY`). Okuma hatasında yeniden üretilmez.
- **Kayıt akışı:**
  1. Yönetici panelden kullanıcı açar veya kullanıcı LDAP'tan gelir.
  2. Yönetici tek kullanımlık kayıt kodu üretir.
  3. Çalışan masaüstü uygulamasında kurum adresini girer, CA zincirini doğrular ve kodu ile parolasını girer.
  4. Uygulama cihazda TLS anahtarını, imza anahtarını (Ed25519) ve sarma anahtarını (RSA-3072) üretir.
  5. Uygulama `POST /api/v1/devices/enroll` isteğine bir CSR ekler. Bu istek, kayıt akışının sınırlı istisnası olarak istemci sertifikası olmadan TLS 1.3 üzerinden gelir; kod, parola, istek sınırı ve CIDR denetimi uygulanır.
  6. Edge CSR'nin imzasını, ortak adı (CN = cihaz kimliği, sunucu atar) ve anahtar türünü doğrular. Cihaz `PENDING` durumunda bekler, **sertifika henüz verilmez**.
  7. Yönetici panelde cihazın anahtar parmak izini çalışanın ekranındakiyle (ayrı kanaldan) karşılaştırıp onaylar. Parmak izi zorunludur (F-01).
  8. Edge yalnız bu onaydan sonra CSR'yi ara CA ile imzalar. Sertifika 90 gün geçerlidir ve izi cihaz kaydına bağlanır.
  9. Uygulama `GET /api/v1/devices/enrollment/{enrollmentId}` uç noktasını yoklar (kayıt sırasında verilen tek kullanımlık yoklama sırrı ile). Onay gelince sertifikayı ve zinciri alır ve Anahtar Zinciri'ne yazar.
  10. Uygulama ardından mTLS ile oturum açar.
- **Yenileme ve iptal.** Sertifika süresi dolmadan geçerli mTLS oturumuyla `POST /api/v1/devices/me/certificate` yenilenir. İptal edilen cihazın sertifika izi reddedilir. Ayrıca ara CA tarafından imzalanmış bir CRL `/pki/crl` adresinde yayımlanır ve edge kendi doğrulayıcısında bu listeyi uygular.
- **Elle akış.** Mevcut CSR + çevrimdışı imza akışı (`pki:issue-device`) kurum isterse kullanılmaya devam eder.

## Karar 2 — LDAP / Active Directory girişi

- **Yapılandırma** (`settings` ve ortam değişkenleri):
  - Bağlantı: `GUIDE_LDAP_URL` (yalnız `ldaps://` veya StartTLS; düz LDAP reddedilir), `GUIDE_LDAP_CA` (kurum LDAP CA'sı).
  - Servis hesabı: `GUIDE_LDAP_BIND_DN` ve `GUIDE_LDAP_BIND_PASSWORD_FILE` (parola dosyası 0600).
  - Arama: `GUIDE_LDAP_USER_BASE` ve `GUIDE_LDAP_USER_FILTER`; varsayılan filtre `(&(objectClass=user)(sAMAccountName={username}))`, `{username}` RFC 4515'e göre kaçışlanır.
  - Gruplar: `GUIDE_LDAP_USER_GROUP_DN` (GUIDE kullanıcısı olabilecekler), `GUIDE_LDAP_ADMIN_GROUP_DN` (yönetici rolü).
- **Doğrulama sırası:** servis hesabıyla kullanıcıyı ara → bulunan DN ile kullanıcının parolasıyla bind et → grup üyeliğini oku → roller. Parola edge'de **saklanmaz** ve loglanmaz. LDAP kullanıcısı için yerel Argon2id parolası yoktur.
- **Hesap eşleme:** İlk başarılı girişte yerel `users` kaydı açılır: `auth_source=ldap`, `ldap_dn`, `ldap_guid` (`objectGUID` veya `entryUUID`; DN değişse de aynı kişi). Görünen ad `displayName` alanından gelir.
- **Hesap kapatma:** Kullanıcı gruptan çıkarılır veya dizinde devre dışı bırakılırsa (AD `userAccountControl` ACCOUNTDISABLE) sonraki giriş veya yenilemede reddedilir. Ayrıca en geç 15 dakikada bir arka plan eşitlemesi çalışır; kapanan hesabın oturumları ve canlı soketleri kapatılır.
- **Yerel yönetici korunur.** Kurtarma için yerel yönetici hesabı her zaman kalır. Son yerel yönetici LDAP'a dönüştürülemez.
- **Deneme sınırı.** Başarısız LDAP girişleri yerel girişlerle aynı sınıra tabidir. Yanıt, kullanıcının var olup olmadığını sızdırmaz.
- **Denetim.** Denetime yazılanlar: `auth.ldap.login`, `auth.ldap.denied`, `ldap.sync.disabled`. DN ve parola yazılmaz; yalnız kullanıcı referansı yazılır.
- **Panel.** Güvenlik ve ayarlar ekranında LDAP ayarları, "Bağlantıyı sına" düğmesi (servis hesabıyla bind) ve son eşitleme zamanı gösterilir.

## Sözleşme eklemeleri (`guide-contracts`)

- `EnrollRequest` alanına `csr: String` (PEM) eklenir. Elle akış için alan isteğe bağlıdır; boşsa eski akış kullanılır.
- `EnrollResult` alanlarına `enrollmentId` ve `pollSecret` (tek gösterim) eklenir.
- Yeni `EnrollmentStatus {state: PENDING|APPROVED|REJECTED, certificatePem?, chainPem?}`.
- `LoginRequest` değişmez; edge kullanıcının `auth_source` değerine göre yerel veya LDAP doğrulama seçer.

## Kalan riskler

- **Ele geçirilmiş edge.** Ara CA anahtarıyla sahte cihaz sertifikası üretebilir. Ancak sahte cihaz yönetici onayı olmadan dizine ve aktarımlara erişemez. Onaylı cihaz listesi ve parmak izleri denetim izindedir.
- **LDAP servis hesabı parolası** edge'de bir dosyada durur. Yalnız okuma yetkili, en az yetkili bir hesap kullanılmalıdır.
- **LDAP erişilemezse** LDAP kullanıcıları giriş yapamaz. Mevcut oturumlar süreleri dolana kadar çalışır. Yerel yönetici etkilenmez.

## Testler

- **E01–E05 — ara CA:**
  - E01: CSR ile kayıt, onay öncesi sertifika yok.
  - E02: onay sonrası sertifika ve mTLS girişi.
  - E03: ara CA sunucu sertifikası imzalayamaz, `pathLen` zorlanır.
  - E04: iptal edilen cihaz reddedilir ve CRL'de görünür.
  - E05: yenileme.
- **L01–L06 — LDAP:**
  - Test ortamında gerçek bir LDAP sunucusu yoksa uyumlu, gömülü bir test LDAP sunucusu kullanılır (ör. `ldap3` istemcisi ile süreç içi test sunucusu veya `glauth`/OpenLDAP ikilisi). Dış servis kullanılmaz.
  - L01: giriş.
  - L02: yanlış parola.
  - L03: grup dışı kullanıcı reddi.
  - L04: yönetici grubu rolü.
  - L05: devre dışı bırakılan hesabın eşitlemede oturumunun kapanması.
  - L06: düz `ldap://` reddi ve filtre enjeksiyonu kaçışı.

## Ek: ara CA değişimi, kayıt sırası ve dizin eşitlemesi (2026-12-27)

**Ara CA değişimi.**
- Her ara CA'nın adı benzersizdir (ad, tarih ve anahtar özetinin ilk haneleri). v0.1.1 her ara CA'ya aynı adı veriyordu; aynı adlı değişim kayıtlı cihazları düşürür.
- CRL yalnız kendi ara CA'sının seri numaralarını içerir (`device_certificates.issuer_fingerprint`). Eski ara CA'dan çıkıp iptal edilen cihazı TLS değil, sunucudaki cihaz durumu denetimi reddeder.
- Cihaz sertifikası ara CA'dan uzun yaşamaz. Bu yüzden ara CA, bitmesine en az 120 gün kala değiştirilir. Yeni dosyalar için `serve` yeniden başlatılır.
- Süresi biten ara CA ile onay ve yenileme 503 `issuing_ca_expired` döner. Yenileme sertifikanın ömrünü uzatmayacaksa 409 `renewal_not_longer` döner.

**Kayıt sırası.** Sunucu önce anahtar sahipliği kanıtını ve sınamayı, sonra kayıt kodunu, en son parolayı denetler. Geçersiz kod ile yanlış parola aynı yanıtı alır; yanlış parolada kod harcanmaz.

**Dizin eşitlemesi.** Kullanıcı süzgeci eşitlemede de uygulanır; dışında kalan hesap kapanır. Eşitlemenin kapattığı hesap (`disabled_by = 'ldap'`), kişi dizine dönünce açılır; yöneticinin kilidi kalır. Eşitleme arka planda ve tek kopya çalışır (409 `ldap_sync_running`).
