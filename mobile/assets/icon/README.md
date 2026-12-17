# GUIDE uygulama ikonu

Sahibin Quiver, ChatGPT ve Gemini ile ürettiği taslaklardan Gemini'nin önerisi (üç satırlı belge ve kalkan, 17.12.2026) temel alınarak vektör olarak yeniden çizildi:
yapay zekâ çıktısındaki pişmiş köşe maskesi ve çizim kusurları yüzünden PNG doğrudan kullanılmadı.

| Dosya | Kullanım |
|---|---|
| `guide-icon.svg` / `-1024.png` | iOS açık ikon, Android adaptive (arka + glif), mağaza |
| `guide-icon-arka.svg` | Yalnız gradyan arka plan (Android adaptive background) |
| `guide-icon-glif.svg` / `-1024.png` | Yalnız beyaz glif, saydam (Android foreground ve monochrome, iOS katmanlı ikon) |
| `guide-icon-koyu.svg` / `-1024.png` | iOS koyu görünüm |
| `guide-icon-renkli.svg` / `-1024.png` | iOS renklendirilmiş görünüm (siyah üstünde gri tonlu glif) |

Köşeler yuvarlatılmaz, saydamlık yoktur (iOS kendi maskesini uygular). 58 px'te okunurluk denetlendi.
Android adaptive ikonda glif 108 dp tuvalin ortadaki 66 dp güvenli alanına sığacak biçimde küçültülmelidir.
