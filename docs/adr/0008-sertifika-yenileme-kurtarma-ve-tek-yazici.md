# ADR 0008 — Kesilmiş sertifika yenilemesinin kurtarılması, yeniden kayıt ve tek yazıcı kilidi

**Durum:** Kabul edildi (2026-12-17, A2/A4/A6)

## 1. Kesilmiş yenileme

**Bağlam.** `POST /devices/me/certificate` (ADR 0005) yeni sertifikayı keser, cihaz bağını yeniye çevirir ve eski
sertifikayı aynı işlemde iptal eder (CRL + oturum sonu). Yanıt kaybolursa cihazın elinde iptal edilmiş eski
sertifika kalır; yeni sertifika edge'dedir. Tekrar isteği eski sertifikayla gelemez (TLS el sıkışmasında
`CertificateRevoked`).

**Seçenekler.** (a) Eskinin iptalini 5 dk ertelemek — iptal denetimini gevşetir, reddedildi. (b) Yalnız yeniden
kayıt — her ağ kesintisinde yönetici onayı ister. (c) Sertifikasız, cihaz imza anahtarıyla kanıtlı, kısa pencereli
"aynı CSR → aynı sertifika" ucu.

**Karar.** (c).
- Edge her yenilemeyi `certificate_renewals (device_id, csr_fingerprint, cert_fingerprint, certificate_pem, issued_at)`
  tablosuna yazar (yeni migration `2026_12_17_000500`).
- Aynı (cihaz, CSR izi) için 5 dk (`RENEWAL_REPLAY_WINDOW_SECS = 300`) içinde gelen yenileme yeni sertifika
  kesmez, saklı sertifikayı onu imzalayan zincirle döndürür (idempotent; arada ara CA değişmiş olabilir).
- `POST /api/v1/devices/certificate/recover` istemci sertifikası istemez. Gövde `{deviceId, csr, signature}`;
  imza cihazın **geçerli** imza anahtarıyla `guide.renewal-recover.v1\n{deviceId}\n{csrİzi}` üzerindedir
  (`guide_contracts::renewal_recover_bytes`). Cihaz ACTIVE olmalı, kayıt 5 dk içinde olmalı ve kesilen sertifika
  hâlâ cihazın bağlı sertifikası olmalı. Her başarısızlık aynı 404'tür; adres başına dakikada 30 istek sınırı
  (kayıt yoklamasıyla ortak). Başarı `device.certificate.recover` denetim olayı yazar.
- Dönen yalnız sertifikadır (kamuya açık bilgi); özel anahtar cihazdan çıkmaz. Yeni sertifika üretilmez, iptal
  kuralı değişmez.
- İstemci aday anahtarı ve CSR'ı istekten **önce** KeyStore'a yazar (`tls-key-next`, `tls-csr-next`), bekleyen
  aday varken yeni CSR üretmez, önce kurtarmayı dener; `Guide::open` CSR'lı adayı silmez.

## 2. Yeniden kayıt

Pencere kaçtıysa, sertifika iptal edildiyse veya yönetici cihazı iptal ettiyse istemci `Guide::reenroll` /
`guide enroll --reenroll` ile yeni kayıt kodu kullanır: eski TLS anahtarı, sertifika, CSR, yenileme belirteci,
bekleyen kayıt/yenileme silinir; **yeni cihaz anahtarları** üretilir (iptal edilmiş cihazın anahtarları
yeniden kullanılmaz; ele geçirilmiş olabilir). Eski cihaz anahtarı 0.1.1'den beri saklanmaz: yerel geçmişin ayrı
anahtarı vardır (`local-store-key`), v0.1.0'dan kalan `device-keys-previous` öğesi de silinir. Edge'de yeni cihaz kaydı açılır; yönetici yeni parmak izini karşılaştırarak onaylar (F-01).
Eski cihaz kaydını iptal etmek yöneticinin işidir (varsayım).

Yerel geçmiş durdukça cihaz yalnız aynı kullanıcıyla kaydedilir ve açılır; başkası `OTHER_USER` alır. Yeni kodla yeniden
denemek serbesttir. Başka kullanıcıya geçmek için önce yerel mesajlar silinir. İstemci, zincirindeki ara CA'nın
imzalamadığı sertifikayı kurmaz. Süresi açık bağlantıda biten sertifika (401 `certificate_expired`) `CERT_EXPIRED` sayılır.

## 3. Tek yazıcı (kılavuz 9 "İki düğüm", 6.2 WAL yerel disk)

`serve`, `migrate*` ve `backup:restore`, `<GUIDE_DATA_DIR>/edge.lock` üzerinde süreç ömrü boyunca OS dosya
kilidi (`flock`, `std::fs::File::try_lock`) alır. Dosya kesilmeden açılır, kilitlenir, ardından `nodeId=` ve
`pid=` yazılır; reddedilen süreç sahibin satırını bozmaz. Kilit süreçle ölür (`kill -9` dahil), dosyanın
varlığı kilit sayılmaz. İkinci yazıcı açılışta "veri dizini başka bir yazıcı tarafından kilitli (… sahip:
nodeId=… pid=…)" ile 1 çıkar. Tek seferlik bakım komutları (`guide:cleanup`, `audit:*`, `admin:*`,
`backup:create`) kilit almaz; SQLite'ın kendi kilidi yeterlidir. Kilit yalnız aynı makine/aynı dosya sistemi
içindir; iki düğümün aynı ağ diskini paylaşması desteklenmez (WAL yerel disk ister).

## Sonuç ve testler

- Edge: `issuing_ca::e06_lost_renewal_response_is_recovered_idempotently`, `hardening::second_writer_is_refused_by_the_data_dir_lock`.
- İstemci: `pending_renewal_candidate_is_kept_for_recovery`.
- Kabul: T02 (yanıt kaybı → aynı sertifika; iptal → yeniden kayıt), T12 (çalışan düğümde ikinci `serve`/`migrate`/`backup:restore` reddi).
- Kalan risk: 5 dk sonra kaybolan yanıt yönetici onaylı yeniden kayıt gerektirir.

## Ek: yenilemeyi istemci başlatır (2026-12-27)

- Masaüstü, mobil ve komut satırı istemcisi parolalı girişte sertifikanın ömrüne bakar. Üçte ikisi geçtiyse yeniler. Deneme 24 saatte en çok birdir.
- Yenileme oturumu bitirir. İstemci aynı parolayla kendisi yeniden girer; kullanıcı ikinci kez parola yazmaz.
- Yenileme başarısız olursa giriş engellenmez. Yarım kalan yenileme önce tamamlanır.
- Akış istemcidedir, bu yüzden v0.1.1 sunucusuyla da çalışır. Süresi bitmiş sertifika yenilenemez; yeniden kayıt gerekir (§2).
- Bu yenileme cihazın imza ve sarma anahtarlarını değiştirmez. Sunucudaki anahtar yenileme ucunu (F-22) hiçbir istemci çağırmaz: önce istemcide sürümlü anahtar saklama gerekir, yoksa eski sürüme sarılmış bekleyen içerik açılamaz.
