# Geri alma (kılavuz 9)

`/opt/guide/releases/<sürüm>` altında her sürüm ayrı ve salt okunur durur. `install.sh` önceki
sürümü `/opt/guide/previous` bağlantısına, yenisini `/opt/guide/current` bağlantısına yazar.

## 1. Yalnız paketi geri al (şema uyumluysa)

```sh
sudo /opt/guide/current/ops/rollback.sh
```

Betik servisi durdurur, `current` ile `previous` bağlantılarını değiştirir, servisi başlatır ve
hazır durumunu doğrular. Hazır olmazsa 16 ile çıkar.

## 2. Paket + göç öncesi yedekten geri yükleme

Yeni sürümün göçü eski ikiliyle uyumsuzsa bu yol kullanılır:

```sh
sudo /opt/guide/current/ops/rollback.sh --restore-pre-migration --key-file /etc/guide/backup.key
```

Göç edilmiş veritabanı önce kenara alınır, çünkü yükseltmeden sonraki verinin tek kopyasıdır. Önceki sürüm hazır olunca yedek anahtarıyla şifrelenir
(`backups/guide.sqlite.rolledback-<UTC>.tar.gz.gbk`) ve şifresiz hali silinir. Şifreli kopya 30 gün saklanır, sonra günlük kontrol noktası birimi siler.
Daha uzun gerekiyorsa düğüm dışına alın. Açmak için `backup:open-archive`
([backup-restore.md](backup-restore.md#denetim-arşivini-açma)). Bu kopya mesaj gövdelerini ve sarılmış anahtarları içerir; içerik uçtan uca şifrelidir, ama silindiği kaydedilmiş
mesajlar da burada 30 gün daha durabilir. 0.1.1 ve öncesinin bıraktığı şifresiz `guide.sqlite*.rolledback-*` dosyaları da 30 günü geçince silinir.

Yedek çalışan sürümün ikilisiyle, o yükleyemezse önceki ikiliyle `backup:restore` edilir. Sonuçlar ve
sonrasında yapılacaklar [backup-restore.md](backup-restore.md) ile aynıdır: oturumlar biter, bütün cihazlar
yönetici onayına döner, açık aktarımlar `RESTORED_WITHOUT_DATA` olur.

| Çıkış | Anlam |
|---|---|
| 0 | geri alındı ve hazır |
| 2 | kullanım / root değil |
| 20 | önceki paket yok |
| 21 | göç öncesi yedek ya da anahtar yok, ya da yedek başka bir sürüme ait; servis durdurulmaz |
| 22 | geri yükleme başarısız; veritabanı yerine konur ve çalışan sürüm yeniden başlatılır |
| 16 | hazır olmadı |
| 23 | geri alındı ve hazır, ama geri yüklemeyi eski ikili yaptı ve cihazlar onaya dönmedi: panelde cihazları gözden geçirin, yedekten sonra iptal ettiklerinizi yeniden iptal edin |
| 24 | geri alındı ve hazır, ama kenara alınan veritabanı şifrelenemedi: düz kopya `backups/` altında duruyor. Nedenini giderin (çoğunlukla disk ya da bellek), dosyayı elle `backup:seal-archive` ile şifreleyip düz halini silin. Dokunmazsanız 30 gün sonra silinir |

Hazır olmazsa (16) kenara alınan veritabanı şifrelenmez; inceleme için düz halde kalır ve aynı süre sonunda silinir.

## 3. Kaldırma

```sh
sudo /opt/guide/current/ops/uninstall.sh      # servis, birimler, /opt/guide, guide kullanıcısı
```

`/var/lib/guide` (veri, denetim) ve `/etc/guide` (ayar, anahtarlar) **silinmez**. Kalıcı silme ayrı
ve bilinçli bir adımdır: önce yedek ve kontrol noktaları düğüm dışına alınır, sonra yönetici bu iki
dizini elle siler.

## Prova durumu

- macOS'ta `backup:create` → `backup:restore` yolu geçti. Kayıt: backup-restore.md.
- Ubuntu x86_64 üzerinde gerçek systemd ile `tests/ops/kurulum.sh` geçiyor (`.github/workflows/ops.yml`, betikler her
  değiştiğinde çalışır): yükseltme, yarıda kalan kurulum, sürekli çöken sürümden dönüş, `--restore-pre-migration`,
  eksik ve yanlış anahtar, kaldırıp yeniden kurma. Şifreli saklama ve 30 günlük silme adımları betiğe 27.12.2026'da eklendi; Ubuntu koşusu bekleniyor.
- Raspberry Pi 5 üzerinde `rollback.sh` **ÇALIŞTIRILAMADI**. Tekrar: yukarıdaki iki komut Pi'de çalıştırılır, her adımda
  hazır durumu ve `audit:verify` kontrol edilir.
