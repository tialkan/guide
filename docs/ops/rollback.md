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

Göç edilmiş veritabanı silinmez; `backups/guide.sqlite.rolledback-<UTC>` adıyla kenara alınır.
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
  eksik ve yanlış anahtar, kaldırıp yeniden kurma.
- Raspberry Pi 5 üzerinde `rollback.sh` **ÇALIŞTIRILAMADI**. Tekrar: yukarıdaki iki komut Pi'de çalıştırılır, her adımda
  hazır durumu ve `audit:verify` kontrol edilir.
