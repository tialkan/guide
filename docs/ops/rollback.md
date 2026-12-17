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
Yedek önceki ikiliyle `backup:restore` edilir. Sonuçlar [backup-restore.md](backup-restore.md)
ile aynıdır: oturumlar biter, yedekten sonra açılan aktarımlar `RESTORED_WITHOUT_DATA` olur.

| Çıkış | Anlam |
|---|---|
| 0 | geri alındı ve hazır |
| 2 | kullanım / root değil |
| 20 | önceki paket yok |
| 21 | göç öncesi yedek yok |
| 22 | geri yükleme başarısız |
| 16 | hazır olmadı |

## 3. Kaldırma

```sh
sudo /opt/guide/current/ops/uninstall.sh      # servis, birimler, /opt/guide, guide kullanıcısı
```

`/var/lib/guide` (veri, denetim) ve `/etc/guide` (ayar, anahtarlar) **silinmez**. Kalıcı silme ayrı
ve bilinçli bir adımdır: önce yedek ve kontrol noktaları düğüm dışına alınır, sonra yönetici bu iki
dizini elle siler.

## Prova durumu

- Bu makinede (macOS) `backup:create` → `backup:restore` yolu geçti. Kayıt: backup-restore.md.
- `rollback.sh` ve systemd bağlantı değiştirme Pi'de **ÇALIŞTIRILAMADI**. Tekrar için Pi 5'te şu adımlar uygulanır:
  1. 0.1.0 kurulur.
  2. Sürüm numarası artırılmış ikinci bir paket kurulur.
  3. `rollback.sh` ve `rollback.sh --restore-pre-migration` çalıştırılır.
  4. Her adımda hazır durumu ve `audit:verify` kontrol edilir.
  5. Sonuç `artifacts/pi/evidence.json` dosyasına yazılır.
