# İlk üretim kurulumu — Raspberry Pi 5 / Debian (kılavuz 9)

Bu rehber paketi doğrulamaktan panelin açılmasına kadar her adımı **gerçek komutlarla** verir.
Kurulum internet gerektirmez. Örnek değerler: hizmet adı `guide.kurum.local`, kurum içi adres
`10.20.0.5`, kurum ağı `10.20.0.0/16`, sürüm `0.1.1`.

**Kanıt durumu (17.12.2026, macOS arm64, release ikilisi):**
- §3–§6 bu belgedeki biçimiyle çalıştırıldı (yollar geçici bir kök altına taşındı, `sudo`/`runuser` yok).
  Çalıştırılan komutlar: `pki:init --root`, `pki:issue-intermediate` (ayrı `ca-out/`), `pki:issue-device`,
  `.p12`, dosya kopyalama, `migrate` ×2, `admin:create`, `serve`, `admin:recover-network`,
  `backup:create`, durdurma, DB'yi kenara alıp `backup:restore`, yeniden `serve`, `audit:verify`.
  Hepsi beklenen çıktıyı verdi; panel ve gömülü varlıklar 200 döndü.
- **Hazır denetimi (çözüldü, A0 17.12.2026):** İlk denemedeki 503 bir hata değildi. Üretimde boş disk eşiği en az
  %10'a zorlanır (`GUIDE_MIN_FREE_PERCENT`), geliştirme Mac'inin diski %98 doluydu; `disk=false` idi. Artık hangi
  denetimin düştüğü günlüğe yazılıyor (`GUIDE hazır değil database=… disk=…`). Aynı betik boş alanı olan 1 GB'lık bir
  disk imajında `APP_ENV=production` ve %10 eşikle koşuldu: `/health/ready` 200, beş denetim true; geri alma sonrası da 200.
- `ops/install.sh`, systemd birimleri ve göç öncesi yedekli yükseltme Raspberry Pi 5'te çalıştırıldı (17.12.2026,
  16 GB, SD kart, Wi-Fi; kanıt `evidence/pi/evidence.json`). NVMe, kablolu ağ ve ikinci düğüm denenmedi.
- Kurulum, yükseltme, geri alma ve kaldırma ayrıca Ubuntu x86_64 üzerinde systemd ile sınanır (`tests/ops/kurulum.sh`).

## 0. Önkoşullar

- Raspberry Pi 5 8 GB, Raspberry Pi OS 64 bit (bookworm, glibc 2.36). Donanım: [hardware.md](hardware.md).
- NVMe disk, `/var/lib/guide` olarak bağlı. Edge SD karta yazmaz.
- Paket: `guide-edge_0.1.1_arm64.tar.gz`. Laboratuvar x86_64 sunucusu için `_amd64` paketi.
- Ayrı ve çevrimdışı bir **CA makinesi**. Bu bir dizüstü bilgisayar olabilir; aynı paketin ikilisi
  ya da `cargo build --release` ile çalışır. Kök CA anahtarı edge'e hiç kopyalanmaz.
- Araçlar: `sha256sum`, `findmnt`, `curl`, `systemctl`. Raspberry Pi OS'ta hazır gelir.

## 1. Paketi doğrula

USB veya kurum içi ağ ile gelen dosyalar:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing  # sürüm sayfasındaki özetler; kendi derlemenizde dist/SHA256SUMS
tar xzf guide-edge_0.1.1_arm64.tar.gz
cd guide-edge_0.1.1_arm64
sha256sum -c --quiet SHA256SUMS                # paket içindeki her dosya
cat VERSION.json                               # sürüm, hedef, en düşük glibc, ağaç özeti
```

`dist/MANIFEST.json` içinde paketin mimarisi, boyutu, imza durumu (imzasız: SHA-256 ile bütünlük)
ve derlendiği kaynak ağacının özeti yazılıdır.

## 2. Kapasite ve montaj

```sh
lsblk -o NAME,SIZE,MODEL,MOUNTPOINT
sudo mkfs.ext4 -L guide-data /dev/nvme0n1p1          # yalnız ilk kez; diski siler
sudo mkdir -p /var/lib/guide
echo 'LABEL=guide-data /var/lib/guide ext4 defaults,noatime,nofail,x-systemd.device-timeout=10 0 2' | sudo tee -a /etc/fstab
sudo mount /var/lib/guide
findmnt /var/lib/guide            # KAYNAK /dev/nvme0n1p1 olmalı, /dev/mmcblk0 OLMAMALI
df -h /var/lib/guide              # en az %10 serbest
```

Bu denetimleri `install.sh` de yapar. Disk bağlı değilse veya kaynak SD kartsa kurulum durur
(çıkış 13), serbest alan %10'un altındaysa da durur (çıkış 14). Birimdeki
`ConditionPathIsMountPoint=/var/lib/guide` ve `RequiresMountsFor=`, disk açılışta bağlanmazsa
servisin başlamasını engeller.

## 3. Kök CA (çevrimdışı) ve ara CA (ADR 0005)

**CA makinesinde** (edge'de değil). Kök CA dizini şifreli bir USB'de veya çevrimdışı bir diskte durur.

```sh
# edge-out/: sunucu sertifikası (pki:init bunu GUIDE_DATA_DIR/pki altına yazar)
# ca-out/:   ara CA ve yönetici sertifikası (GUIDE_DATA_DIR DIŞINDA olmalı)
mkdir -p edge-out ca-out
export APP_ENV=production APP_KEY=base64:$(head -c32 /dev/urandom | base64) GUIDE_DATA_DIR=$PWD/edge-out
export DATABASE_URL="sqlite://$PWD/ca-out/ca-host.sqlite?mode=rwc"
# 1) Kök (pathLen 1) ve edge sunucu sertifikası (adlar: guide.test, localhost, 127.0.0.1 + --name)
./bin/guide-edge pki:init --ca-dir /media/ca-offline --root --name guide.kurum.local --name 10.20.0.5
# 2) Kısıtlı ara CA: pathLen 0, nameConstraints, ≤ 365 gün, yalnız clientAuth
./bin/guide-edge pki:issue-intermediate --ca-dir /media/ca-offline --domain guide.kurum.local --days 365 \
    --out-cert $PWD/ca-out/issuing-ca.crt --out-key $PWD/ca-out/issuing-ca.key
# 3) Yönetici tarayıcı sertifikası (anahtar yalnız bu iş için CA makinesinde üretilir)
./bin/guide-edge pki:issue-device --ca-dir /media/ca-offline --label admin-browser \
    --out $PWD/ca-out/admin-browser.crt --allow-ca-host-key
openssl pkcs12 -export -name "GUIDE admin" -in ca-out/admin-browser.crt -inkey ca-out/admin-browser.key \
    -certfile edge-out/pki/ca.crt -out ca-out/admin-browser.p12
```

Edge'e götürülecek dosyalar ve hedefleri:

| Dosya | Edge'deki yer | Sahip / izin |
|---|---|---|
| `edge-out/pki/server.crt`, `ca.crt` | `/var/lib/guide/pki/` | guide:guide 0644 |
| `edge-out/pki/server.key` | `/var/lib/guide/pki/` | guide:guide 0600 |
| `ca-out/issuing-ca.crt` | `/etc/guide/pki/` | root:guide 0640 |
| `ca-out/issuing-ca.key` | `/etc/guide/pki/` | guide:guide 0600 |
| `ca-out/admin-browser.crt` | `/etc/guide/admin-browser.crt` (yalnız `admin:create` için) | root:guide 0644 |

Kök CA anahtarı (`/media/ca-offline/ca.key`) **edge'e kopyalanmaz.** Yönetici `.p12` dosyası
tarayıcıya aktarıldıktan sonra silinir (`shred -u ca-out/admin-browser.key ca-out/admin-browser.p12`).
`pki:issue-intermediate` üretimde ara CA anahtarının `GUIDE_DATA_DIR` içine yazılmasını reddeder;
bu yüzden `ca-out/` ayrı bir dizindir ve yollar mutlak verilir.

## 4. Kurulum betiği, ayar dosyası ve politika (CIDR)

```sh
sudo ./ops/install.sh --no-start
sudo install -d -o guide -g guide -m 0750 /var/lib/guide/pki        # install.sh da oluşturur
sudo install -o guide -g guide -m 0644 edge-out/pki/server.crt edge-out/pki/ca.crt /var/lib/guide/pki/
sudo install -o guide -g guide -m 0600 edge-out/pki/server.key /var/lib/guide/pki/
sudo install -o root -g guide -m 0640 ca-out/issuing-ca.crt /etc/guide/pki/
sudo install -o guide -g guide -m 0600 ca-out/issuing-ca.key /etc/guide/pki/
sudo install -o root -g guide -m 0644 ca-out/admin-browser.crt /etc/guide/admin-browser.crt
sudoedit /etc/guide/guide.env
```

`install.sh` şunları yapar:
- `guide` servis kullanıcısını oluşturur.
- Uygulamayı salt okunur olarak `/opt/guide/releases/0.1.1` altına kurar (`/opt/guide/current` bağlantısı).
- `/etc/guide/guide.env` dosyasını örnekten üretir (root:guide 0640). `APP_KEY` ve denetim anahtarı
  `/etc/guide/audit.key` bu adımda üretilir; var olanlar değiştirilmez.
- systemd ve journald dosyalarını kurar.

`/etc/guide/guide.env` içinde en az şunlar doldurulur:

```sh
APP_URL=https://guide.kurum.local:8443        # ZORUNLU: Host başlığı bu adla eşleşmezse 400
GUIDE_LISTEN=10.20.0.5:8443                   # yalnız kurum arayüzü; 0.0.0.0 değil
GUIDE_ALLOWED_CIDRS=10.20.0.0/16,127.0.0.0/8  # ADR 0006; panel politikasıyla kesişir; loopback hazır denetimi için
GUIDE_NODE_ID=edge-1
GUIDE_AUDIT_KEY=/etc/guide/audit.key          # üretimde zorunlu, veri dizini dışında
```

Dışarıya yalnız TLS portu açılır. Örnek (nftables):
`nft add rule inet filter input ip saddr 10.20.0.0/16 tcp dport 8443 accept`.

Panelden yanlış CIDR girildiğinde düğümün kendi konsolundan kurtarma yapılır:
`sudo bash -c 'set -a; . /etc/guide/guide.env; set +a; cd /var/lib/guide; runuser -u guide -- /opt/guide/current/bin/guide-edge admin:recover-network --cidr 10.20.0.0/16'`

## 5. Göçler

`install.sh` göçleri `migrate --force` ile uygular. Elle çalıştırmak için:

```sh
sudo bash -c 'set -a; . /etc/guide/guide.env; set +a; cd /var/lib/guide; runuser -u guide -- /opt/guide/current/bin/guide-edge migrate --force'
```

Göçler iki kez çalıştırılabilir; ikinci çalıştırmada değişiklik olmaz (T01). Yeni bir sürüm
kurulurken, veritabanı zaten varsa `install.sh` göçten önce `backup:create` ile bir yedek alır
(`/var/lib/guide/backups/pre-migrate-*.gbk`).

## 6. İlk yönetici ve yönetici tarayıcı sertifikası

```sh
sudo bash -c 'set -a; . /etc/guide/guide.env; set +a; cd /var/lib/guide; runuser -u guide -- /opt/guide/current/bin/guide-edge admin:create --username admin --cert /etc/guide/admin-browser.crt'
# parola terminalden iki kez sorulur (en az 10 karakter)
```

`admin:create` yalnız etkin bir yönetici yokken çalışır. Tarayıcıya `.p12` aktarma adımları
(Windows, macOS, Linux): [browser-certificate.md](https://github.com/tialkan/guide/blob/main/docs/admin/browser-certificate.md).

## 7. LDAP (isteğe bağlı, ADR 0005)

`/etc/guide/guide.env` içinde şunlar doldurulur:
- `GUIDE_LDAP_URL=ldaps://dc.kurum.local`
- `GUIDE_LDAP_CA=/etc/guide/pki/ldap-ca.crt`
- `GUIDE_LDAP_BIND_DN`
- `GUIDE_LDAP_BIND_PASSWORD_FILE=/etc/guide/ldap.pw` (guide:guide 0600)
- `GUIDE_LDAP_USER_BASE`, `GUIDE_LDAP_USER_FILTER`
- `GUIDE_LDAP_USER_GROUP_DN`, `GUIDE_LDAP_ADMIN_GROUP_DN`

Var olan bir yerel hesap şu komutla dizin hesabına çevrilir:
`guide-edge admin:convert-ldap --username <ad>`.

## 8. systemd: başlat ve doğrula

```sh
sudo systemctl start guide-edge guide-disk-alarm.timer guide-checkpoint.timer
systemctl status guide-edge --no-pager
curl -fsS --cacert /var/lib/guide/pki/ca.crt --resolve guide.kurum.local:8443:10.20.0.5 \
     https://guide.kurum.local:8443/api/v1/health/ready
# {"status":"ready","checks":{"database":true,"schema":true,"disk":true,"clock":true,"cleanupWorker":true},...}
```

Panel `https://guide.kurum.local:8443/admin/` adresindedir; tarayıcı yönetici sertifikasını ister.
Kurum DNS'inde `guide.kurum.local → 10.20.0.5` kaydı olmalıdır.

Birimin sertleştirmesi (`ops/systemd/guide-edge.service`):
- Ayrı `guide` kullanıcısı.
- `ProtectSystem=strict` ve `ReadWritePaths=/var/lib/guide`.
- `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`.
- Boş `CapabilityBoundingSet` (8443 > 1024; 443 için yalnız `CAP_NET_BIND_SERVICE` açılır).
- `Restart=on-failure` ve sınırlı tekrar (`StartLimitBurst=5` / 10 dk).
- `KillSignal=SIGTERM`, `TimeoutStopSec=30`.

## 9. İşletim denemeleri

| Deneme | Komut | Beklenen |
|---|---|---|
| Yeniden başlatma | `sudo systemctl restart guide-edge` ve §8'deki curl | hazır ≤ 60 sn |
| Sınırlı tekrar | `sudo kill -9 $(systemctl show -p MainPID --value guide-edge)` ×6 | 5 kez yeniden başlar, sonra `failed`; `systemctl reset-failed guide-edge` |
| Kontrollü kapanma | `sudo systemctl stop guide-edge; journalctl -u guide-edge -n 5` | "Kapanış: bağlantılar boşaltıldı, WAL kırpıldı." |
| Log | `journalctl -u guide-edge -e` | journald, en çok 500 MB / 30 gün (`ops/journald/guide.conf`) |
| Disk alarmı | `systemctl list-timers guide-disk-alarm.timer; journalctl -t guide-disk-alarm` | serbest alan %20'nin altında UYARI, %15'in altında KRİTİK |
| Sertifika yenileme | [operations.md §Sertifikalar](operations.md#sertifikalar-ve-ara-ca) | yeni sertifika, `systemctl restart`, hazır |
| Yedek | `sudo /opt/guide/current/ops/backup.sh` | `/var/lib/guide/backups/guide-*.gbk` |

Geri alma: [rollback.md](rollback.md). Yedek ve kurtarma: [backup-restore.md](backup-restore.md).
İki düğüm: [two-node.md](two-node.md).

## 10. Doğrulama kaydı

| Adım | Ortam | Sonuç |
|---|---|---|
| §3–§6 komutları, `serve`, panel/varlık, `backup:create`, DB kenara alınıp `backup:restore`, `audit:verify` | macOS arm64, `APP_ENV=production`, ayrı dizinler | geçti (17.12.2026) |
| `/health/ready` | aynı, veri dizini boş alanı olan disk imajında | geçti: 200 `ready`, beş denetim true (eşik %10) |
| `GUIDE_ALLOWED_CIDRS` loopback içermezken düğümün kendi hazır denetimi | aynı | 403 `address_not_allowed`. Liste politika ile kesişir; `admin:recover-network` genişletemez. Bu yüzden örnek ayarda `127.0.0.0/8` var |
| Üretimde `APP_URL` olmadan `127.0.0.1` ile istek | aynı | **400 Bad Request** (TrustHosts): bu yüzden `APP_URL` zorunlu ve curl `--resolve` kullanıyor |
| Üretimde `GUIDE_AUDIT_KEY` olmadan `serve` | aynı | başlamaz (beklenen); `install.sh` anahtarı `/etc/guide` altında üretir |
| `install.sh`, systemd, hazır yanıtı, yedekli yükseltme | Raspberry Pi 5 16 GB, SD kart, Wi-Fi | geçti (17.12.2026; `evidence/pi/evidence.json`) |
| Kurulum, yükseltme, geri alma, kaldırma ve hata yolları | Ubuntu x86_64, systemd (`tests/ops/kurulum.sh`) | geçti (22.12.2026) |
| NVMe, kablolu ağ, iki düğüm | — | **ÇALIŞTIRILAMADI** |
