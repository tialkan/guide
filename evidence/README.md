# Temizlenmiş test kanıtları

Bu klasör, geliştirme sırasında yerel `artifacts/` klasöründe üretilen koşu kanıtlarının
yayına uygun, temizlenmiş kopyasıdır. Yapı aynıdır:

| Yol | İçerik |
|---|---|
| `report.json` | `cargo xtask report` özeti |
| `tests/*.json` | birim, sözleşme, entegrasyon ve kontrol test katmanlarının sonuçları |
| `release/verify-*.json` | `cargo xtask verify:release` çıktıları |
| `pi/evidence.json` | Raspberry Pi 5 kurulum ve çalıştırma kanıtı |
| `runs/<koşu>/results.json`, `summary.txt` | kabul ve ölçüm koşularının sonuç ve özetleri |
| `runs/<koşu>/README.md` | koşuya ait açıklama (varsa) |
| `research/README.md` | H1, H2 ve H3 ölçümlerinin maskeli verisi: içerik, üretme komutu ve yayın durumu |

## Çıkarılanlar ve nedenleri

- Ham loglar (`*.log`, `*.jsonl`), ara metin çıktıları ve CSV örnekleri: makine, yol ve ağ
  ayrıntısı taşırlar, boyutları büyüktür.
- Paket yakalamaları (pcap) ve onlardan alınan dökümler: yerel ağ trafiği içerir.
- Ekran görüntüleri: makine ve ağ bilgisi görünebilir.
- Koşu betikleri (`*.sh`, `*.py`, `*.nft`): yerel ortama bağlıdır; ilgili komutlar
  `docs/` altında anlatılır.

## Maskelemeler

- Proje dizininin mutlak yolu `<PROJE>`, kullanıcı ev dizini `<HOME>`, geçici dizinler `<TMP>`.
- Yerel ev ağı adresleri RFC 5737 belge aralığına çevrildi: `192.0.2.x`. Son hane korunduğu
  için aynı cihaz kanıtlar arasında izlenebilir.
- Kullanıcı adı `<USER>`; kişisel VPN sağlayıcı adı genel ifadeyle değiştirildi.

Maskeleme sonuçları değiştirmez; geçti/başarısız durumları ve sayılar özgün kanıtla aynıdır.
Ham kanıtlar proje ekibinde saklanır.
