# ADR 0010 — Saklama süreleri, denetim dönem kapanışı ve düğüm dışı kontrol noktası

**Durum:** Kabul edildi (2026-12-17; bulgular F-06, F-07). Süre **değerleri** kurum kararıdır; kod yalnız varsayılanları ve alt sınırları taşır (`docs/security/retention.md`).

**Bağlam.** Denetim zinciri ekleme-yalnızdı ve süresiz büyüyordu; imha kaydı ve makbuzlar için süre yoktu. Kontrol noktalarının düğüm dışına aktarımı operatöre bırakılmıştı. Zincirin baştan kesilmesi ile meşru arşivleme ayırt edilemiyordu.

**Karar.**
- Ayarlar: `audit_retention_days` (varsayılan 1095, alt sınır 1095), `disposal_retention_days` (varsayılan 1095, alt sınır 1095; Yönetmelik m.7/3), `receipt_retention_days` (varsayılan 1095, alt sınır 365); üst sınır 3650. Sınır dışı değer 400.
- Temizlik işçisi (`services::retention::enforce(now)`, her geçişte) süresi dolan denetim olaylarını **imzalı dönem kapanışıyla** arşivler: satırlar önce doğrulanır (bozuk dönem kapatılmaz), `audit.period.close` olayı + kontrol noktası eklenir; olaylar `<data_dir>/audit-archive/period-<ilk>-<son>.jsonl` dosyasına atomik ve `fsync`li yazılır; dönem kaydı (`audit_periods`: ilk/son seq, son özet, arşiv SHA-256) denetim anahtarıyla imzalanır; ancak ondan sonra satırlar silinir. Silme tetikleyicisi yalnız imzalı bir dönemin kapsadığı seq'lere izin verir; `audit_periods` ekleme-yalnızdır. En yeni satır hiçbir zaman arşivlenmez, yeni olaylar zincire bağlanmaya devam eder.
- `audit:verify` geçerli dönemleri sırayla doğrular ve kalan zinciri son dönemin son özetine bağlar (`archivedTo`). İmzası bozuk ya da sırası kopuk dönem hatadır; dönem kapsamadığı halde eksik satır yine "kesilme"dir.
- İmha kayıtları ve makbuzlar süreleri dolana dek silinemez; işçi aynı işlemde bir izin satırı (`retention_permits`) yazıp yalnız süresi dolanları siler, izni kaldırır ve `retention.purge` denetim olayı yazar.
- `audit:checkpoint --export-dir <dizin>`: dizin yoksa hata (oluşturulmaz), dizindeki tüm kontrol noktaları zincire karşı doğrulanır, sorun varsa yazılmaz, yeni dosya atomik yazılır. `audit:verify --checkpoint-dir <dizin>` dizindeki tüm dosyalarla doğrular; okunamayan dosya sorun sayılır. `ops/systemd/guide-audit-export.{service,timer}` günlük çalıştırır; hedef bağlama yoksa `AssertPathIsMountPoint` birimi başarısız kılar.

**Sonuç.** Zincir sürekliliği arşivden sonra da kanıtlanabilir; arşiv dosyası ve dış kontrol noktaları düğüm dışında tutulmalıdır (operatör). DB'ye yazma yetkisi olan biri tetikleyicileri kaldırabilir; bunun tespiti dış kontrol noktalarına dayanır (değişmedi). Diğer sınıflar (oturum, belirteç, aktarım üst verisi, hesap) için süre ve temizlik hâlâ yoktur. Testler: `findings::retention_archives_audit_periods_and_keeps_disposal_records_for_their_period`, `findings::checkpoints_are_exported_off_node_and_verified_as_a_set`.

**Ek (2026-12-27).**
- `disposal_retention_days` varsayılanı ve alt sınırı 1096 gündür (üç yılın içine 29 Şubat girebilir). Göç 001000 daha kısa ayarı yükseltir. Yönetmelik m.7/3 imha kayıtlarını kapsar; denetim izinin üç yılı teknik ekibin seçimidir ve hukuk görüşü bekler.
- Dönem kapanışı eksik satırın üzerinden geçmez. Yarıda kesilen kapanış sonraki turda tamamlanır. Var olan arşiv dosyasının üzerine yazılmaz.
- Oturumlar, yenileme belirteçleri ve panel oturumları artık temizlenir. Aktarım ve mesaj üst verisi ile hesaplar için süre hâlâ yoktur (`docs/security/retention.md`).
- Kısa ömürlü sınıflarda silinen satır sayısı gün gün toplanır (`purge_counts`) ve ertesi gün `retention.purge` olayıyla denetim izine yazılır.
- Sistem saati şüpheliyse bu işlerin hiçbiri çalışmaz (`src/transfers/clock.rs`).
