# Tel kafesler: yönetim paneli ve masaüstü

> **Durum.** Bu çizimler ilk tasarım taslağıdır (16.12.2026, tarihsel). Panel ve masaüstü sonradan yazıldı; aşağıdaki **[PLANLI]** etiketleri ve bulgu notları taslağın yazıldığı güne aittir.
>
> **Bugünkü düğme adları (27.12.2026).** Panelde cihaz için "Eşleşiyorsa onayla", "Reddet" (bekleyen) ve "Cihazı kapat" (etkin); servis anahtarında "Anahtarı kapat"; kullanıcıda "Kilitle", "Kilidi aç", "Oturumları kapat", "Parolayı değiştir". Aşağıdaki çizimlerde geçen "İptal et" ve "Doğrula ve onayla" kalktı. Masaüstünde "Klasörü aç" yerine "Klasörde göster", kapanan aktarımda "Yeniden gönder" yerine "Yeni gönderim" yazar.
>
> **Veri kaynakları.** Ekranlardaki her alan bugün var olan bir API ucuna veya servis fonksiyonuna bağlanmıştır. Bağlanamayan alanlar **[PLANLI]** olarak işaretlidir.
>
> **Gerçek görünüm.** Panelin ekranları `docs/admin/screens/` altındadır; `docs/design/panel-onizleme.html` ilk tasarım önizlemesidir.

## Tasarım dili (`public/assets/guide.css`)

| Öğe | Değer |
|---|---|
| Başlık yazı tipi | Oswald (`--display`), büyük harf, yerel `public/assets/fonts` |
| Metin | Lato 400/700 (`--font`) |
| Kurum adı | Crimson Pro (`--serif`) |
| Renk: üst şerit | `--night #0a0d12`, altında 3 px `--accent #355e93` çizgisi |
| Renk: birincil | `--ink #0B1F37` (koyu lacivert): başlık, birincil düğme |
| Renk: vurgu | `--steel #355E93` (çelik mavisi): bağlantı, odak halkası |
| Durum renkleri | `--ok`, `--warn`, `--err`, `--info`. Her durum **renkle birlikte metin ve simgeyle** gösterilir (§8). |
| Köşe | 2 px |
| Biçim | Tarih ve sayılar `tr-TR`: `16.12.2026 18:50`, `1.000.000.000 bayt` |
| Erişilebilirlik | Atlama bağlantısı (`.skip`), `:focus-visible` halkası, klavye ile tam kullanım |

Her ekran şu durumları göstermelidir (§8):
- yükleniyor,
- boş,
- yetkisiz,
- bağlantı koptu,
- başarısız kayıt.

Örnek hata metinleri A1 ve bazı ekranların altında verildi. Diğer ekranlar için aynı beş durum A5 ve A6 tarafından tamamlanmalıdır.

---

## A. Yönetim paneli (kılavuz §8 tablosu)

### A1. Oturum

```
┌──────────────────────────────────────────────────────────────────────┐
│ ▓▓ GUIDE  ·  Ankara Yıldırım Beyazıt Üniversitesi TBMYO              │ ← --night şerit
├══════════════════════════════════════════════════════════════════════┤ ← --accent çizgi
│                                                                      │
│        YÖNETİM PANELİ — OTURUM AÇ                                    │
│                                                                      │
│        Tarayıcı sertifikası:  ✔ Algılandı  (iz: Xy3k…9Qa)            │
│                                                                      │
│        Kullanıcı adı  [______________________]                       │
│        Parola         [______________________]                       │
│                                                                      │
│        [  OTURUM AÇ  ]                                               │
│                                                                      │
│   ⚠ Sertifika yoksa: "Bu tarayıcıda yönetici sertifikası yok.        │
│     Kurulum rehberindeki adımları izleyin." (giriş düğmesi pasif)    │
└──────────────────────────────────────────────────────────────────────┘
```

- **Bağlantı:** `POST /api/v1/auth/login` (yönetici sertifikası, `admin_cert_fingerprint`). Çıkış `POST /auth/logout`.
- **[PLANLI]:** çerez, CSRF ve Origin denetimi (F-23).
- **Durumlar:** 401 "Kullanıcı adı veya parola hatalı". 429 "Çok fazla deneme. 15 dakika sonra tekrar deneyin." 403 "Bu ağdan erişim izni yok."

### A2. Genel bakış

```
┌ GUIDE ─ Genel bakış │ Kullanıcılar ve cihazlar │ Güvenlik ve ayarlar │ Denetim ─┐
│ Son ölçüm: 16.12.2026 18:50:12                                [Yenile]          │
├──────────────┬──────────────┬──────────────┬──────────────┬──────────────────────┤
│ ETKİN CİHAZ  │ ÇEVRİMİÇİ    │ KUYRUK       │ EN ESKİ      │ P2P / AKTARMALI      │
│     12       │     5        │ 3 · 1,2 GB   │ 16.12 14:02  │ %0 · 0 / 7           │
├──────────────┴──────────────┴──────────────┴──────────────┴──────────────────────┤
│ DİSK  ███████████░░░ 412 GB boş / 931 GB  ✔ Yeterli (≥ %10)                      │
│ CPU (1 dk)  0,42      BELLEK  5,1 / 7,8 GB      ISI  Ölçülemiyor                 │
│ TEMİZLİK GECİKMESİ  0 sn  ✔                                                      │
│ HAZIR OLMA  ✔ Veritabanı  ✔ Şema  ✔ Disk  ✔ Saat  ✔ Temizlik işçisi             │
└──────────────────────────────────────────────────────────────────────────────────┘
```

- **Bağlantı:** `GET /admin/dashboard` (`health::dashboard`): `activeDevices`, `onlineDevices`, `queue`, `routes.p2pRatio`, `disk`, `cpuLoad1`, `memory`, `temperatureC`, `cleanupLagSecs`. Hazır olma kutusu `GET /health/ready` çıktısını gösterir.
- **Değer yoksa:** `"unavailable"` gelirse **"Ölçülemiyor"** yazılır.

### A3. Kullanıcılar ve cihazlar

```
┌ Kullanıcılar ve cihazlar ───────────────────────────────────────────────────────┐
│ Ara [__________]   Durum [Tümü ▾]                  [+ Kullanıcı]  [Kayıt kodu]   │
├────────────┬──────────────────┬────────────┬──────────┬──────────────────────────┤
│ Kullanıcı  │ Görünen ad       │ Rol        │ Durum    │ İşlem                    │
├────────────┼──────────────────┼────────────┼──────────┼──────────────────────────┤
│ ayse.k     │ Ayşe K.          │ USER       │ ● Etkin  │ [Düzenle] [Oturumu kapat]│
│ admin      │ Yönetici         │ ADMIN,USER │ ● Etkin  │ [Düzenle]                │
├────────────┴──────────────────┴────────────┴──────────┴──────────────────────────┤
│ CİHAZLAR                                                                         │
│ Cihaz        Kullanıcı  Durum            Anahtar izi          İşlem              │
│ ayse-laptop  ayse.k     ◐ Onay bekliyor  q8Zt…Lm2 (v1)        [Doğrula ve onayla]│
│ ali-mac      ali.y      ● Etkin          4KfP…aa0 (v1)        [İptal et]         │
└──────────────────────────────────────────────────────────────────────────────────┘

  ┌ Cihazı doğrula ───────────────────────────────────────────┐
  │ Kullanıcının ekranında görünen parmak izini ayrı kanaldan │
  │ (telefon / yüz yüze) alın ve buraya yazın:                │
  │ [___________________________________________]  (zorunlu)  │
  │ Sunucudaki iz:  q8Zt…Lm2                                  │
  │                         [Vazgeç]  [Eşleşiyorsa onayla]    │
  └───────────────────────────────────────────────────────────┘
```

- **Bağlantı:**
  - Kullanıcılar: `GET/POST /admin/users`, `PATCH /admin/users/{id}`, `POST …/revoke-sessions`.
  - Kayıt kodu: `POST /admin/enrollments` (kod bir kez gösterilir).
  - Cihazlar: `GET /admin/devices`, `PATCH /admin/devices/{id}` (`approve` ile `keyFingerprint`, ya da `revoke`).
- **[PLANLI] arama ve sayfalama:** API'de sayfalama yok (F-15).
- **Parmak izi alanı zorunlu:** F-01 düzeltmesi bunu sunucuda da zorunlu kılmalı.
- **Son yönetici:** son yönetici kilitlenmeye çalışılırsa 409 döner. Ekranda "Son etkin yönetici kilitlenemez" yazılır.

### A4. Güvenlik ve ayarlar

```
┌ Güvenlik ve ayarlar ─────────────────────────────────── Ayar sürümü: 4 ─────────┐
│ Aktarım süresi (TTL)     [ 24 ] saat     (5 dk – 7 gün; mevcut aktarımlar değişmez)│
│ Kullanıcı kotası         [ 5 ] GB                                                │
│ Düğüm kotası             [ 50 ] GB                                               │
│ İzinli ağlar (CIDR)      [10.10.0.0/16              ] [+]                        │
│   ⚠ Boş liste tüm adreslere izin verir.                                         │
│   ⚠ Bu değişiklik sizin adresinizi (10.20.3.4) dışarıda bırakıyor. Yerel        │
│     kurtarma komutu: [PLANLI, F-05]                                              │
│                                                                                  │
│ DEĞİŞİKLİK ÖZETİ  TTL 24 sa → 12 sa                       [Vazgeç] [Onayla ve kaydet]│
├──────────────────────────────────────────────────────────────────────────────────┤
│ SERVİS ANAHTARLARI (metrics:read)                                 [+ Yeni anahtar]│
│ prom-collector  iz 7Hc…  bitiş 16.03.2027  ● Etkin                  [İptal et]   │
│  Yeni anahtar yalnız bir kez gösterilir: gsk_…  [Kopyala]                        │
└──────────────────────────────────────────────────────────────────────────────────┘
```

- **Bağlantı:**
  - Ayarlar: `GET/PATCH /admin/settings` (`expectedVersion`). Sürüm çakışmasında 409: "Ayarlar başka bir yönetici tarafından değişti. Sayfayı yenileyin."
  - Servis anahtarları: `GET/POST/DELETE /admin/service-keys`.

### A5. Denetim

```
┌ Denetim ────────────────────────────────────────────────────────────────────────┐
│ Zincir durumu: ✔ Tutarlı · 1.284 olay · son kontrol noktası #1280                │
│ Olay [transfer.delivered ▾]  İşlem ref [________]  Sonraki sayfa: seq > 1200     │
├──────┬──────────────────────┬──────────────────────┬────────┬──────────┬─────────┤
│ Sıra │ Zaman                │ Olay                 │ Sonuç  │ Aktör    │ İşlem   │
├──────┼──────────────────────┼──────────────────────┼────────┼──────────┼─────────┤
│ 1201 │ 16.12.2026 18:44:01  │ transfer.delivered   │ ok     │ 3f2a9c1e…│ 85191ad6│
│ 1202 │ 16.12.2026 18:44:01  │ transfer.disposed    │ ok     │ —        │ 85191ad6│
│ 1203 │ 16.12.2026 18:45:10  │ auth.login           │ denied │ 9a0b77e2…│ —       │
└──────┴──────────────────────┴──────────────────────┴────────┴──────────┴─────────┘
  Salt okunur. Dosya içeriğine ve adına erişim yok. Maskeli değerler takma kimliktir.
```

- **Bağlantı:** `GET /admin/audit?type=&transfer=&after=&limit=` (imleç `nextAfter`, maskeli alanlar, `chain.ok`, `chain.problems`).
- **[PLANLI] zaman ve sonuç filtresi:** API'de yok.

---

## B. Masaüstü uygulaması (A6, Rust)

**Veri kaynağı:** `guide_client::Guide` API'si (`docs/desktop/client.md`).

### B1. İlk kullanım akışı

```
 (1) Kurum adresi ve güven       (2) Cihaz kaydı                 (3) Yönetici onayı
┌───────────────────────────┐  ┌───────────────────────────┐  ┌───────────────────────────┐
│ Kurum adresi              │  │ Kullanıcı adı [________]  │  │ ◐ Onay bekleniyor         │
│ [https://guide.test:8443] │  │ Parola        [________]  │  │                           │
│ Kurum CA dosyası [Seç…]   │  │ Kayıt kodu    [XXXX-XXXX] │  │ Bu parmak izini yöneticiye│
│ CA izi: 9f…E2  ✔          │  │ Cihaz adı     [________]  │  │ ayrı kanaldan okuyun:     │
│ Anahtar deposu:           │  │ Sertifika: CSR üretildi,  │  │   q8Zt-…-Lm2              │
│  ✔ macOS Anahtar Zinciri  │  │  kurum aracına iletin     │  │ [Durumu yenile]           │
│  ✖ yoksa: kurulum yardımı │  │ [Kaydol]                  │  │                           │
└───────────────────────────┘  └───────────────────────────┘  └───────────────────────────┘
 (4) Oturum → (5) Alıcı seçimi → (6) Dosya seçimi → (7) Hedef/boyut onayı → (8) Aktarım → (9) Makbuz
```

Linux ve Windows'ta anahtar deposu yoksa akış (1)'de durur ve kurulum yardımı gösterilir. Açık metne düşülmez (F-10).

### B2. Gönder

```
┌ GUIDE ─ [Gönder] Gelen  Giden  Mesajlar  Ayarlar ───────────────────────────────┐
│ ALICI        [Ali Y. — ali-mac ▾]                                               │
│              Anahtar izi 4KfP…aa0 (v1)  ✔ Doğrulandı (ilk görüş: 12.12.2026)    │
│              ⚠ İz değiştiyse: "Alıcının anahtarı değişti. Yeniden doğrulayın."   │
│ DOSYA        ┌ - - - - - - - - - - - - - - - - - - ┐                            │
│              ╎ Sürükleyip bırakın veya [Dosya seç] ╎                            │
│              └ - - - - - - - - - - - - - - - - - - ┘                            │
│              rapor.pdf · 104.857.600 bayt (100 parça)                           │
│ BEKLENEN YOL Alıcı çevrimiçi → doğrudan; olmazsa kurum sunucusu üzerinden        │
│ SÜRE         Sunucuda en geç 17.12.2026 18:50'ye kadar bekler                    │
│                                                     [Vazgeç]  [Gönder]           │
└──────────────────────────────────────────────────────────────────────────────────┘
```

1.000.000.001 bayt ve üstü dosyalar hazırlıkta reddedilir: "Dosya 1 GB sınırını aşıyor."

### B3. Gelen / Giden

```
┌ GUIDE ─ Gönder  [Gelen] Giden  Mesajlar  Ayarlar ───────────────────────────────┐
│ Durum [Tümü ▾]                                                                   │
├──────────┬──────────────┬───────────────────────┬──────────┬───────┬─────────────┤
│ Gönderen │ Boyut        │ Aşama                 │ Rota     │ Hız   │ İşlem       │
├──────────┼──────────────┼───────────────────────┼──────────┼───────┼─────────────┤
│ Ayşe K.  │ 100 MB       │ ⏸ Kuyrukta (bekliyor) │ Sunucu   │ —     │ [Al] [Reddet]│
│ Ali Y.   │ 10 MB        │ ⇣ İndiriliyor %64     │ Sunucu   │ 42 MB/s│ [Durdur]   │
│ Ali Y.   │ 300 MB       │ ✖ Süresi doldu        │ —        │ —     │ —           │
│ Ayşe K.  │ 5 MB         │ ✔ Kaydedildi ve       │ Doğrudan │ —     │ [Klasörü aç]│
│          │              │   doğrulandı (makbuz) │          │       │             │
│ Ali Y.   │ 1 MB         │ ⚠ Kaydedildi, teslim  │ Sunucu   │ —     │ [Tekrar dene]│
│          │              │   onayı alınamadı     │          │       │             │
└──────────┴──────────────┴───────────────────────┴──────────┴───────┴─────────────┘
 [Al] → Hedef klasör seç → doğrulama → çakışmada "rapor (1).pdf" (üzerine yazmaz)
```

- **Giden listesi:** aynı yapıdadır. Aşamalar: Hazırlanıyor / Görüşülüyor / Aktarılıyor / Kuyrukta (dayanıklı onay alındı) / Teslim edildi (makbuz) / İptal / Reddedildi / Süresi doldu / Başarısız. İşlemler: "Gönderici bekleniyor", aktarım sırasında [İptal], terminal hatada [Yeniden gönder].
- **Bağlantı:** `inbox`, `receive`, `reject`, `status`, `journal()`, `resume` (`docs/desktop/client.md`).

### B4. Mesajlar: kişisel ve grup [PLANLI, ADR 0003; sunucu yok]

```
┌ GUIDE ─ Gönder  Gelen  Giden  [Mesajlar]  Ayarlar ──────────────────────────────┐
│ KONUŞMALAR          │ ◆ Proje Ekibi (grup · 3 üye · 4 cihaz)                     │
│ ● Ali Y.            │ ⓘ Grup adı sunucuda açık metindir. İçerik şifrelidir.      │
│ ◆ Proje Ekibi    2  │ ⚠ Yeni cihaz: "Ayşe K. — ayse-tablet" (iz r7…Q1) [Doğrula] │
│ + Yeni konuşma      │────────────────────────────────────────────────────────────│
│                     │ Ali Y.  18:40   Taslak ekte.   📎 rapor.pdf (ayrı aktarım) │
│                     │ Siz     18:42   Teşekkürler. ✔✔ 3/4 cihaz aldı             │
│                     │────────────────────────────────────────────────────────────│
│                     │ [Mesaj yazın…                         ] [📎] [Gönder]      │
│                     │ Üyeler: [Yönet] (yalnız grup sahibi)                       │
└─────────────────────┴────────────────────────────────────────────────────────────┘
```

- **Kişisel konuşma:** aşağıdaki B4b çizimine bakın.

#### B4b. Kişisel konuşma

```
┌ GUIDE ─ Gönder  Gelen  Giden  [Mesajlar]  Ayarlar ──────────────────────────────┐
│ KONUŞMALAR          │ ● Ali Y. (kişisel)                                         │
│ ● Ali Y.            │ Cihazları: ali-mac 4KfP…aa0 ✔  ·  ali-telefon —            │
│ ◆ Proje Ekibi    2  │ Kendi cihazlarınız da şifreli kopya alır.                  │
│ + Yeni konuşma      │────────────────────────────────────────────────────────────│
│                     │ Ali Y.  09:12   Toplantı 14:00'te.                         │
│                     │ Siz     09:13   Tamam. ✔ Ali Y.'nin cihazı aldı            │
│                     │ Siz     09:20   ⏸ Bekliyor (alıcı çevrimdışı, 30 gün)       │
│                     │────────────────────────────────────────────────────────────│
│                     │ [Mesaj yazın…                         ] [📎] [Gönder]      │
└─────────────────────┴────────────────────────────────────────────────────────────┘
 Hata (409, alıcı cihaz kümesi değişti): "Alıcının cihaz listesi değişti. Yeni cihazı
 doğrulayın; mesaj yeniden şifrelenip gönderilecek."
```

- **Teslim göstergesi:** her mesaj için "x/y cihaz aldı".
- **Dosya eki:** grupta her cihaza ayrı aktarım açılır (ADR 0003).

### B5. Ayarlar

```
┌ GUIDE ─ Gönder  Gelen  Giden  Mesajlar  [Ayarlar] ──────────────────────────────┐
│ CİHAZ        ayse-laptop · durum ● Etkin · anahtar v1                            │
│              Anahtar izi q8Zt…Lm2   Sertifika izi Xy3k…9Qa                       │
│ OTURUM       ayse.k · oturum bitişi 17.12.2026 02:50   [Çıkış yap]               │
│ SÜRÜM        guide 0.1.1 · protokol v1                                           │
│ YEREL ALAN   Geçici şifreli alan: 210 MB (2 bekleyen gönderim)                   │
│ BAĞLANTI     ✔ https://guide.test:8443 · TLS 1.3 · son yanıt 18:50:02            │
│ GÜVENİLEN ALICILAR (TOFU)  12 kayıt  [Listeyi gör]                               │
└──────────────────────────────────────────────────────────────────────────────────┘
 Kapanırken: "2 gönderim tamamlanmadı. Uygulama kapanırsa kaldığı yerden sürer."
```
