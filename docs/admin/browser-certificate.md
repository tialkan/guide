# Yönetici tarayıcı sertifikası (kılavuz 4.1.2)

Yönetim paneli (`https://<edge>:8443/admin`) yalnız **kayıtlı yönetici tarayıcı sertifikasıyla** açılır.
Sertifika sunmayan veya sertifikası etkin bir yöneticinin `admin_cert_fingerprint` değeriyle eşleşmeyen
tarayıcı giriş sayfasını bile görmez; "Yönetici sertifikası gerekli" sayfası (HTTP 403) gösterilir.
Yönetim API'si (`/api/v1/admin/...`) de aynı sertifikayla açılan oturumu ister; kayıtlı cihazın oturumu 403 `admin_certificate_required` alır (0.1.2 ve sonrası).
Sertifika cihazı, parola kişiyi doğrular: oturum açmak için ikisi birlikte gerekir.

## 1. Sertifikayı hazırlama (sunucu tarafı, bir kez)

1. Kurum CA'sı ile tarayıcı için bir istemci sertifikası çıkarın. Laboratuvar CA'sında (CA makinesinde, edge'de değil):
   ```sh
   guide-edge pki:issue-device --ca-dir /guvenli/ca --label yonetici-tarayici --out yonetici.crt --allow-ca-host-key
   ```
   `--allow-ca-host-key` özel anahtarı CA makinesinde üretir (`yonetici.key`); yalnız yönetici tarayıcısı için kullanılır,
   tarayıcıya aktarıldıktan sonra dosya silinmelidir. CA özel anahtarı edge'e konmaz.
2. İlk kurulumda parmak izini yöneticiyle birlikte kaydedin (parola etkileşimli sorulur):
   ```sh
   guide-edge admin:create --username yonetici --display-name "Sistem Yöneticisi" --cert yonetici.crt
   ```
   `admin:create` yalnız ilk kurulumda çalışır. Sertifika yenilendiğinde veya kaybolduğunda yeni sertifikayı
   edge'in yerel konsolunda kaydedin:
   ```sh
   guide-edge admin:set-cert --username yonetici --cert yeni.crt
   ```
   Dosya yerine `--cert-fingerprint` ile parmak izi de verilebilir. Komutun HTTP karşılığı yoktur; yöneticinin
   açık oturumlarını kapatır ve işlemi denetim kaydına yazar.
   Sertifika 365 gün geçerlidir. `--cert` ile dosya verildiyse panel kalan günü gösterir ve sunucu 90, 60, 30 ve 7 gün kala günlüğe uyarı yazar;
   yalnız parmak izi verildiyse bitiş bilinmez. Bitmeden yenisini çıkarıp kaydedin.
3. Sertifika ve anahtarı parola korumalı bir PKCS#12 dosyasına koyun:
   ```sh
   openssl pkcs12 -export -inkey yonetici.key -in yonetici.crt -certfile ca.crt -out yonetici.p12
   ```
   Dosyayı yöneticiye ayrı bir kanaldan iletin; parolasını ayrı bir kanaldan söyleyin.
4. Sunucu sertifikasını imzalayan CA'yı (`ca.crt`) da yöneticiye verin; tarayıcı edge'in kimliğini bununla doğrular.

## 2. Windows (Edge, Chrome)

1. `yonetici.p12` dosyasına çift tıklayın → **Sertifika Alma Sihirbazı** → *Geçerli Kullanıcı*.
2. Dosya parolasını girin; "Özel anahtar korumasını güçlendir" seçeneğini işaretleyin; *dışa aktarılabilir* seçeneğini **işaretlemeyin**.
3. Depo: **Kişisel**. Bitirin.
4. `ca.crt` dosyasını aynı sihirbazla **Güvenilen Kök Sertifika Yetkilileri** deposuna alın (yalnız kurum CA'sı).
5. Tarayıcıyı tamamen kapatıp açın, panel adresine gidin; açılan pencerede yönetici sertifikasını seçin.

Firefox kendi deposunu kullanır: *Ayarlar → Gizlilik ve Güvenlik → Sertifikaları Göster → Sertifikalarınız → İçe Aktar* (`.p12`),
*Yetkililer → İçe Aktar* (`ca.crt`, "web sitelerini tanımlamak için güven").

## 3. macOS (Safari, Chrome, Edge)

1. `yonetici.p12` dosyasına çift tıklayın → **Anahtar Zinciri Erişimi** açılır → anahtar zinciri **giriş (login)** → dosya parolası.
2. `ca.crt` dosyasını da içe aktarın; çift tıklayıp **Güven → Bu sertifikayı kullanırken: Her Zaman Güven** seçin.
3. İsteğe bağlı: anahtar zincirinde sertifikaya sağ tıklayıp **Yeni Kimlik Tercihi** ile panel adresini (ör. `https://edge.kurum.local:8443/`) bu kimliğe bağlayın; tarayıcı her seferinde sormaz.
4. Tarayıcıyı yeniden başlatın, panel adresine gidin, istendiğinde sertifikayı seçin ve anahtar zinciri erişimine **İzin Ver** deyin (her zaman izin vermeyin).

## 4. Linux (Chrome/Chromium, Firefox)

- **Chrome/Chromium** (NSS deposu): *Ayarlar → Gizlilik ve güvenlik → Güvenlik → Sertifikaları yönet → Sertifikalarınız → İçe aktar* (`.p12`);
  *Yetkililer → İçe aktar* (`ca.crt`, "web sitelerini tanımlamak için güven"). Komut satırıyla:
  ```sh
  pk12util -d sql:$HOME/.pki/nssdb -i yonetici.p12
  certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "GUIDE Kurum CA" -i ca.crt
  ```
- **Firefox**: Windows bölümündeki Firefox adımlarıyla aynıdır.
- Tarayıcıyı yeniden başlatın ve sertifikayı seçin.

## 5. Sorun giderme

| Görülen | Neden | Çözüm |
|---|---|---|
| "Yönetici sertifikası gerekli · sertifika sunmadı" | Sertifika yüklenmemiş ya da seçim penceresinde iptal edildi | Tarayıcıyı tamamen kapatıp açın, sertifikayı seçin |
| "… etkin bir yöneticiye kayıtlı değil" | Başka bir sertifika seçildi, yönetici kilitli veya parmak izi değişti | Doğru sertifikayı seçin; sertifika yenilendiyse `guide-edge admin:set-cert` ile kaydedin (bkz. bölüm 1) |
| Yönetici parolası unutuldu | Panel tek yöneticinin parolasını değiştiremez | Düğüm konsolunda `guide-edge admin:set-password --username <ad>` (0.1.2 ve sonrası) |
| Sayfa hiç açılmıyor, hata sayfası da yok | Adres `GUIDE_ALLOWED_CIDRS` dışında; bağlantı TLS'den önce kapanır (0.1.2 ve sonrası) | `/etc/guide/guide.env` içindeki listeyi düzeltin, servisi yeniden başlatın |
| "Bu ağdan erişim izni yok" | Panelde kayıtlı izinli ağ (CIDR) listesi bu adresi kapsamıyor | Sunucuda yerel olarak `guide-edge admin:recover-network` |
| Tarayıcı bağlantı hatası (TLS) | `ca.crt` güvenilir değil veya saat yanlış | CA'yı içe aktarın, sistem saatini düzeltin |

## 6. Oturum kuralları (4.1.6)

- Çerez `guide_panel`: `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/admin`. JWT tarayıcıya hiç verilmez.
- Oturum sunucudaki `auth_sessions` kaydına ve bu sertifikanın parmak izine bağlıdır: 10 dakika hareketsizlik veya
  girişten 8 saat sonra kapanır. Çıkış, "Oturumları kapat", kilitleme, rol veya parola değişikliği açık panel oturumunu da bitirir.
- Her POST hem CSRF belirteci hem de `Origin: https://<aynı adres>` ister; biri eksikse 403.
- Yanıtlar `Content-Security-Policy: default-src 'self'`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`,
  `Cache-Control: no-store` taşır. Tek gösterimlik kayıt kodu ve servis anahtarı yalnız oluşturma yanıtında görünür.
