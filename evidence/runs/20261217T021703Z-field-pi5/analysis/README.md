Yeniden üretim: bench özetleri `field bench` içindeki `summarize()` (tests/field/src/bench.rs) ile runs/transfers/probes/samples CSV'lerinden
üretilir; `report.md` tabloları summary.json'dan. T17 özeti: t17-raw.json + edge-transfers.json + edge-disposal-records.json
(pay = DELIVERED ve terminal_at ≤ expires_at; imha gecikmesi = disposal.created_at − expires_at). pcap özeti: `tcpdump -nn -e -r` ile
kurum dışı filtre (T13-field/README.md) → satır başına arayüz/yön/yerel/uzak/port sayımı. Edge DB sorguları: pisql.py (salt okunur).
