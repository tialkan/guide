# F-29 tarayıcı kanıtı (17.12.2026)

Claude masaüstü uygulamasının yerleşik Chromium tarayıcısında, `srv.py` ile 127.0.0.1:8765'te iki sayfa açıldı; her biri bir POST formu gönderdi.

| Sayfa politikası | Sunucunun aldığı `Origin` |
|---|---|
| `Referrer-Policy: no-referrer` (eski panel) | `null` |
| `Referrer-Policy: same-origin` (yeni panel) | `http://127.0.0.1:8765` |

Panelin köken denetimi `Origin == https://{Host}` ister; eski başlıkla gerçek tarayıcıdan her giriş reddediliyordu.
Bu deney GUIDE panelinin kendisinde değil, başlık davranışında yapıldı: panel mTLS istemci sertifikası
istediği için bu makinede (Anahtar Zinciri'ne parolasız sertifika eklenemez) panelle tarayıcı girişi
ÇALIŞTIRILAMADI. Pi'de gerçek girişi sahibi deneyecek.
