# GUIDE güvenlik bulguları (A9)

> Hazırlayan: A9 (inceleme), 16.12.2026.
>
> **Yöntem.** Kaynak kod ve testler okunarak incelendi. **A9 kod derlemedi, test çalıştırmadı.** "Test" sütunundaki adlar kaynakta bulunan testlerdir. Bu testlerin geçtiği bilgisi A0'ın 16.12.2026 tarihli `cargo test --workspace` koşusundan gelir (proje dışı çalışma notları, "Edge sonucu": 54 geçti, 0 başarısız, 2 bilerek atlandı). A9 bu sonucu yeniden üretmedi.
>
> Bu belge bağımsız bir güvenlik değerlendirmesi **değildir**. Kılavuz bölüm 1'deki bağımsız değerlendirme ayrı bir çıktıdır ve yapılmamıştır.

## Önem ölçeği

| Önem | Anlamı |
|---|---|
| Kritik | Kılavuz §10 "Hata politikası" kapsamında doğrudan sürüm engeli: veri kaybı, yetkisiz erişim, yanlış kişiye teslim, doğrulanmamış başarı, dış ağa veri çıkışı ya da kriptografik doğrulama atlanması. Önkoşul olmadan istismar edilebilir. |
| Yüksek | §10 listesindeki bir sonuca makul bir önkoşulla (ör. çalınmış parola ve kayıt kodu) yol açar. Ya da kılavuzun zorunlu kıldığı bir güvenlik kontrolü atlanabilir. |
| Orta | Kullanılabilirlik, imha kanıtı, denetim bütünlüğü veya saklama alanında kılavuz şartından sapma. Doğrudan içerik ifşası yoktur. |
| Düşük | Sağlamlaştırma, bilgi sızıntısı veya ileride önemi artabilecek tasarım sapması. |

**Güncelleme 17.12.2026 (A2/A4/A6/A8 sağlamlık turu).** Durumlar güncel koda göre yeniden belirlendi; "Kanıt testi" sütunundaki testler `cargo test --workspace --exclude guide-desktop` koşusunda geçti (17.12.2026). Açık sayıları (düzeltildi dışı): **Yüksek 0, Orta 4 (F-06, F-07, F-10, F-27), Düşük 8 (F-14, F-15, F-16, F-18, F-19, F-21, F-24, F-26)**; F-17 kodda düzeltildi ama o tarihte olumsuz testi yoktu (test sonra eklendi, tabloya bakın). Aşağıdaki "Ayrıntılar" bölümü 16.12.2026 okuma incelemesinin metnidir (tarihsel); satır numaraları eskidir.

**Güncelleme 17.12.2026 (son bulgu turu).** F-07, F-14–F-19, F-21, F-24, F-26, F-27 koda göre kapatıldı, F-06 bu turun kapsamında (denetim, imha kaydı, makbuz) kapatıldı (tabloya bakın); kanıt testleri `cargo test --workspace --exclude guide-desktop` koşusunda geçti (17.12.2026, bu tur). Açık sayıları: **Yüksek 0, Orta 2 kısmi (F-06: oturum/belirteç/aktarım üst verisi/hesap sınıfları temizliği yok; F-10: gerçek Windows/Linux koşusu yok), Düşük 0.** Kurum kararı olarak kalanlar: saklama süreleri (`retention.md`), `directory_scope`, `p2p_cidrs`/`p2p_allow_mdns`, düğüm dışı bağlama.

**Güncelleme 17.12.2026 (Pi 5 saha sonrası).** F-27'ye proton0 kapsamı eklendi: ilk saha koşusunda kişisel bir VPN istemcisi arayüzü proton0'ın adresi ICE adayı olarak kullanıldı; tünel önekleri listesine `proton`, `ipv6leakintrf`, `mullvad`, `wt` ve `nebula` eklendi ve yeniden koşuda proton0'dan GUIDE paketi 0 görüldü. Mac tarafında utun dışlaması paket düzeyinde gözlenmedi. Yeni bulgu F-28 (T05'te asılı kalan gönderen) düzeltildi ve sahada tek gözlemle doğrulandı. Açık sayıları değişmedi: **Yüksek 0, Orta 2 kısmi (F-06, F-10), Düşük 0.** Kanıt: `docs/research/field-pi5.md`.

**Bilgi notu 17.12.2026 (dış ikinci görüş).** Projenin geneli hakkında dış bir ikinci görüş alındı. Geçerli bulunan noktalar yeni F numarası açılmadan, mimari kısıt olarak `threat-model.md` §4 "Bilinen mimari kısıtlar ve gelecek çalışma" bölümüne işlendi: (a) edge ele geçirilirse ara CA anahtarı da ele geçer (ADR 0005), (b) kötü niyetli yöneticinin gizli cihaz onayı (F-01'in kalan kısmı), (c) ileri gizlilik ve ihlal sonrası güvenlik yok, (d) cihaz kaybı ve P2P'de iptal (F-10), (e) denetim zinciri ve kontrol noktası aynı düğümde (F-07), (f) tek düğüm ve SD kart (T14), (g) mobilde arka plan ve anlık bildirim yok (ADR 0011), (h) üst veri ve dolgu yok. Dış görüşün iddia edip kodda zaten sağlanan noktalar (parça AAD bağlaması, nonce yapısı, kesme denetimi, imzalarda `kind` ayrımı) `threat-model.md` §5'te kod referansıyla doğrulandı. Karşılaştırma: `docs/research/karsilastirma.md`.

**Güncelleme 27.12.2026 (uzman kurulu incelemesi).** Kurulun doğruladığı ve kodda düzeltilen önemli bulgular F-35 ile F-57 arasında eklendi. F-22'nin durumu düzeltildi: önceki "düzeltildi" kaydı yalnız sunucu için doğruydu. F-06'da oturum ve belirteç temizliği eklendi. Kanıt sütunundaki adlar kaynakta bulunan testlerdir; bu güncellemeyi yazan test çalıştırmadı, sonuçlar sürüm notundadır. Açık sayıları: **Yüksek 0, Orta 2 kısmi (F-06, F-10), Düşük 1 kısmi (F-22).** Düzeltilmemiş zayıflıkların ayrıntısı bu herkese açık belgeye yazılmaz.

**Güncelleme 28.12.2026 (dış ikinci görüş, ikinci tur).** İstemci tarafında doğrulanan bulgular F-58 ile F-67 arasında eklendi ve düzeltildi. Toplam 67 bulgu: 64'ü düzeltildi, 3'ü kısmi.

**Pilot etkisi:** Açık Yüksek bulgu kalmadı (F-01 kapandı). Pilot yine **BLOKE**: kurum onayı, veri sorumlusu incelemesi ve bağımsız değerlendirme yok (bkz. `pilot-readiness.md`).

## Özet

| No | Önem | Başlık | Durum | Kanıt (kod) | Kanıt testi | Kalan |
|---|---|---|---|---|---|---|
| F-01 | Yüksek | Cihaz onayında anahtar parmak izi karşılaştırması isteğe bağlı | düzeltildi | onayda `keyFingerprint` yoksa 400 `fingerprint_required`, farklıysa 409 `fingerprint_mismatch`; panelde karşılaştırma | `identity::enrollment_approval_login_refresh_rotation`, `panel::device_approval_requires_the_key_fingerprint`, kabul T02 | — |
| F-02 | Orta | İmha kaydı fiziksel yok etmeyi kanıtlamıyor | düzeltildi | `secure_delete=ON`, temizlik sonrası `wal_checkpoint(TRUNCATE)`, mantıksal/fiziksel kanıt ayrı alanlar | `hardening::disposal_leaves_no_wrapped_key_on_disk`, kabul T07 | ortam düzeyi imha (NVMe/yedek) işletim belgesinde |
| F-03 | Orta | Dinleyici kararlılığı ve kapanma | düzeltildi | bağlantı semaforu, geçici `accept` hatasında devam, SIGTERM + süreli boşaltma | `hardening::shutdown_drains_within_the_grace_period` | — |
| F-04 | Orta | Hesap kilitleme ve kullanıcı adı ayrımı | düzeltildi | kaynak başına sayım (`login_failures`), tek tip yanıt, koşullu artış, retler denetimde | `hardening::login_lockout_is_per_source_and_uniform` | — |
| F-05 | Orta | CIDR politikası | düzeltildi | boş liste = özel ağ varsayılanı (ADR 0006), `policy.changed` açık soketleri yeniden denetler, `admin:recover-network` | `hardening::cidr_default_socket_recheck_and_console_recovery`, kabul T11 | üretimde boş liste reddi yerine ADR 0006 varsayılanı seçildi |
| F-06 | Orta | Saklama süreleri uygulanmıyor | kısmi (bu turun kapsamı tamam; değerler kurum kararı) | `settings.audit_retention_days`/`disposal_retention_days`/`receipt_retention_days` (varsayılan 1095/1096/1095, alt sınır 1095/1096/365); `services::retention::enforce` denetim dönemini imzalı kapanışla arşivleyip siler, imha kaydı ve makbuzu süresince tutar (izin satırlı tetikleyici); en fazla günde bir dönem; `ops/backup.sh` arşivi de yedekler; ADR 0010 | `findings::retention_archives_audit_periods_and_keeps_disposal_records_for_their_period`, `hardening::disposal_leaves_no_wrapped_key_on_disk`, `messaging::m05_purge_after_full_ack_and_ttl`, `review::ended_sessions_lose_their_tokens_and_live_ones_detect_reuse` | süre değerleri kurum onayına kadar varsayılan (`retention.md`); oturum satırları 30 gün, yenileme belirteçleri oturum bitince silinir (27.12.2026); aktarım ve mesaj üst verisi, konuşma, kayıt kodu ve hesap sınıfları için temizlik yok |
| F-07 | Orta | Denetim zinciri bütünlüğü | düzeltildi (işletim adımı kaldı) | `audit:checkpoint --export-dir` (hedef oluşturulmaz, mevcutların sürekliliği doğrulanır, atomik yazım), `audit:verify --checkpoint-dir` (tüm dış dosyalar, bozuk dosya = sorun), `ops/systemd/guide-audit-export.{service,timer}` (`AssertPathIsMountPoint`), dönem kapanışı zinciri bağlar (ADR 0010) | `findings::checkpoints_are_exported_off_node_and_verified_as_a_set`, `hardening::audit_checkpoints_all_verified_and_keys_not_regenerated`, kabul T10 | `/mnt/guide-audit` bağlamasının kurulması ve zamanlayıcının etkinleştirilmesi operatörde (`docs/ops/operations.md`) |
| F-08 | Orta | Denetim kapsamı | düzeltildi | `access.denied` (hız sınırlı, maskeli), ayar olaylarında `changed_fields` | `hardening::refusals_and_admin_probes_are_audited` | — |
| F-09 | Orta | CA anahtarının yeri ve iptal | düzeltildi | `--ca-dir` veri dizini dışında/üretimde zorunlu, `--csr`'sız cihaz anahtarı yalnız `--allow-ca-host-key`, CRL (ADR 0005) | `hardening::pki_commands_and_test_clock_guard`, `issuing_ca::e04_*`, kabul T02 | CA'nın çevrimdışı saklanması işletim rehberinde |
| F-10 | Orta | Anahtar deposu yalnız macOS'ta | kısmi | Windows/Linux `osring::OsKeyring` parça mantığı platformdan bağımsız `keystore::Parted<PartBackend>`'e taşındı (başlık parça en son yazılır, eksik parça hata); Windows hedefi için `cargo check` geçti (Linux çapraz denetimi `ring` için C derleyicisi olmadığından koşmadı) | `keystore::tests::parted_store_replaces_and_removes_secrets_of_any_length`, `keystore::tests::a_failed_replacement_keeps_the_old_secret` | gerçek Windows Credential Manager / Linux Secret Service üzerinde koşu kanıtı ÇALIŞTIRILAMADI |
| F-11 | Düşük | Makbuz durum koruması | düzeltildi | PREPARING/NEGOTIATING'de makbuz `no_delivery_permit` ile reddedilir | `hardening::receipt_during_negotiation_is_refused` | — |
| F-12 | Düşük | Kira kuralı ADR'si yok | düzeltildi | ADR 0004 | belge | — |
| F-13 | Düşük | Sunucu zamanlayıcıları yok | düzeltildi | 10 sn görüşme / 15 sn ilerlemesizlik zamanlayıcıları | `hardening::negotiation_and_stall_timers_fall_back_to_tcp` | — |
| F-14 | Düşük | Dizin görünürlüğü | düzeltildi (kapsam kurum kararı) | `settings.directory_scope` = `all` (varsayılan) \| `same_group`; grup `users.directory_group` (yönetici, `PATCH /admin/users/{id}` `directoryGroup`) ya da LDAP DN'inin üst girdisi; dizin, `POST /transfers`, konuşma üyeliği ve anahtar sorgusu (`/devices/{id}/keys/{v}`: kapsam ya da mevcut aktarım/konuşma ilişkisi) aynı denetimi uygular (`identity::may_reach`) | `findings::same_group_scope_refuses_recipients_outside_the_group` | kapsam seçimi ve grup kaynağı kurum kararı |
| F-15 | Düşük | Sayfalama | düzeltildi | `/transfers`, `/admin/users`, `/admin/devices` için `?cursor=&limit=` → `guide_contracts::Page {items,nextCursor}`; parametresiz istek eski çıplak dizi (geriye uyumlu); filtreler SQL'de LIMIT'ten önce; istemcide `Api::list_transfers_page` | `findings::list_endpoints_page_with_cursor_and_keep_the_bare_array`, `panel::transfers_are_masked_labelled_filtered_and_paged` | — |
| F-16 | Düşük | Denetim görünümü | düzeltildi | panel zaten önbellekli; `GET /admin/audit` artık `audit::verify_cached` (panelle ortak, ≤ 60 sn yeniden kullanım) | `panel::the_audit_view_is_masked_and_cursor_paged`, `transfers::startup_reconciliation_health_and_dashboard` | önbellek süresince (≤ 60 sn) kurcalama API ve panel görünümünde gecikmeli görünür; `audit:verify` her zaman tam doğrular |
| F-17 | Düşük | Kilitlenen kullanıcının aktarımları | düzeltildi | kilitlemede `fail_open_for_device(.., USER_LOCKED)`, oturum biter | `findings::locking_a_user_fails_their_open_transfers` | — |
| F-18 | Düşük | WebSocket kaynak sınırları | düzeltildi | giden kuyruk 256, hız sınırı; kullanıcı başına en çok 8 soket (`signaling::MAX_CONNECTIONS_PER_USER`): el sıkışmada 429 `too_many_connections`, kilit altında yeniden denetim (yarışta 4029 kapanış) | `findings::websocket_connections_are_limited_per_user` | — |
| F-19 | Düşük | CORS | düzeltildi | `config/cors.rs`: hiçbir yol kökenler arası isteğe yanıt vermez (API istemcileri yerel, mTLS; panel aynı köken + kendi Origin denetimi) | `findings::the_api_answers_no_cross_origin_request` | — |
| F-20 | Düşük | Sertifika seri numarası | düzeltildi | 128 bit CSPRNG seri | `guide-pki::tests::serials_are_random_and_positive` | — |
| F-21 | Düşük | `.env` kalıntıları | düzeltildi (yerel dosya hariç) | `.env.example` dış servis anahtarlarından arındırıldı, tüm `GUIDE_*` değişkenleri var; `.env` `.gitignore`'da; `cargo xtask audit:hygiene` | `findings::env_files_stay_local_and_the_example_is_current` | geliştirici makinesindeki yerel `.env` hâlâ iskelet anahtar **adlarını** taşıyor (depoya girmez; elle temizlenmeli) |
| F-22 | Düşük | Anahtar yenileme yok | kısmi: sunucu hazır, istemci çağırmıyor | sunucu `POST /devices/me/keys` ile yeni anahtar sürümünü kabul eder ve bekleyen aktarımları korur; hiçbir istemci bu ucu çağırmaz. TLS sertifikasının yenilenmesi ayrı konudur ve istemcide çalışır (F-35, ADR 0008) | `hardening::device_key_rotation_keeps_pending_transfers`, `issuing_ca::e05_renewal_over_mtls` | istemcide sürümlü anahtar saklama ve yenileme akışı; o zamana kadar cihaz anahtarı ancak yeniden kayıtla değişir |
| F-23 | Düşük | Panel oturumu yok | düzeltildi | çerezli oturum, CSRF, Origin | `panel::every_post_needs_the_csrf_token_and_the_same_origin`, `panel::login_sets_a_strict_secure_httponly_cookie_and_logout_ends_it` | — |
| F-24 | Düşük | Sözleşme dağınıklığı | düzeltildi | görünüm tipleri, `P2pPolicy`, `Page`, saklama sabitleri ve `LEASE_ID_HEADER` `guide-contracts`'ta; kira başlığı gerekçesi ADR 0004 ekinde | derleme (edge ve istemci sabiti paylaşır), `transfers::*` | — |
| F-25 | Düşük | Hazır olma ucu | düzeltildi | `/health/ready` izinli ağ (CIDR) denetiminden geçer; sertifika istemez (ADR 0006) | `transfers::startup_reconciliation_health_and_dashboard` | — |
| F-26 | Düşük | Test modülü üretim ikilisinde | düzeltildi | `app::testing` `#[cfg(any(test, feature = "testing"))]`; özellik yalnız kök paketin kendine dev-bağımlılığıyla açılır; `guide-edge` normal derlemesinde rustc'ye `feature="testing"` geçmez | `cargo xtask audit:hygiene` (cargo'nun `app` derlemesine verdiği özellikler; `--features testing` ile pozitif kontrol, geçici `default=["testing"]` ile olumsuz kontrol yakalandı) | `nm` ölü kod ayıklaması yüzünden ayırt edici değil (iki derlemede de 0 sembol). Not: `cargo test` sonrası `target/debug/guide-edge` özellik açık derlenmiş olabilir; dağıtım ikilisi ayrı derlenir |
| F-27 | Orta | P2P yerelliği kurum politikasına bağlı değil | düzeltildi; proton0 kapsamı eklendi, sahada doğrulandı | `/me` → `p2pPolicy {allowedCidrs, allowMdns, version}` (izinli liste ya da ADR 0006 varsayılanı; `p2p_cidrs` yalnız daraltır); istemci her denemede taze okur, yoksa TCP; aday süzgeci ve seçili çift = özel adres ∧ tünel değil ∧ politikada (ADR 0009) | `p2p::policy_filter_tests::*`, `tests::p2p_engine::pair_outside_the_policy_is_connect_failed`, `p2p::tunnel_filter_tests`, `findings::me_carries_the_p2p_policy_and_it_only_narrows` | Pi 5 sahasında ilk koşuda proton0 adayı kullanıldı; tünel önekleri (`proton`, `ipv6leakintrf`, `mullvad`, `wt`, `nebula`) eklendi, yeniden koşuda proton0'dan GUIDE paketi 0 (`docs/research/field-pi5.md`); Mac utun dışlaması paket düzeyinde gözlenmedi; link-local varsayılanda dışarıda (bilinçli daralma) |
| F-28 | Orta | P2P sırasında alıcı ölünce gönderen asılı kalıyor | düzeltildi; sahada doğrulandı (tek gözlem) | `crates/guide-client/src/p2p.rs`: `send_raw` `DIRECT_STALL_SECS` zaman aşımına bağlandı; `pc.close`, `get_stats`, `buffered_amount` ve Abort gönderimi `bounded` ile 5 sn'ye sınırlandı | saha T05 gerçek ağ kolu yeniden koşusu (`artifacts/runs/20261217T043823Z-field-pi5-rerun/`): 17 sn'de RouteFallback, aynı transferId ile TCP, DELIVERED, SHA eşit | tek gözlem; tekrar koşusu yok |
| F-29 | Orta | Panel girişi gerçek tarayıcıda reddediliyor | düzeltildi; Pi'de yeniden kuruldu | `src/http/middleware/panel.rs`: `Referrer-Policy: no-referrer` tarayıcıya form POST'unda `Origin: null` gönderttiği için köken denetimi her girişi reddediyordu (testler curl ile yapıldığından görülmedi). Politika `same-origin` yapıldı; köken denetimi gevşetilmedi | `panel::every_post_needs_the_csrf_token_and_the_same_origin`; tarayıcı başlık deneyi `evidence/runs/20261217T0800Z-F29-browser-origin/` | gerçek tarayıcıyla panele giriş sahibinin denemesini bekliyor |
| F-30 | Düşük | Pi açılışında edge ağdan önce başlıyor; sınırlı yeniden başlatma ayarı etkisiz | düzeltildi; Pi'ye kuruldu | Güç kesintisi sonrası (17.12 ~11:00Z) Wi-Fi adresi gelmeden bind `os error 99` ile düştü, systemd yeniden denemesiyle açıldı. `src/console/serve.rs` artık dinleme adresini en çok 120 sn bekliyor; `StartLimitIntervalSec/Burst` `[Service]`'ten `[Unit]`'e taşındı (`ops/systemd/guide-edge.service`) | otomatik test yok; Pi'de gözlendi: güç kesintisi sonrası edge kendiliğinden ready 200'e döndü, veri kaybı gözlenmedi | tek gözlem |
| F-31 | Düşük | `admin:create` / `admin:set-cert` tire ile başlayan parmak izini seçenek sanıyor | düzeltildi | base64url parmak izi 64'te 1 olasılıkla `-` ile başlar; komut `unexpected argument` ile düşüyordu (test koşusunda yakalandı, dönüşümlü). `--cert-fingerprint` artık `allow_hyphen_values` | `hardening::admin_set_cert_console_replaces_browser_certificate` (tire ile başlayan değeri sınıyor) | yok |
| F-32 | Orta | `DB_CONNECTION` verilmezse SQLite güvenlik ayarları sessizce devre dışı | düzeltildi | Çerçeve varsayılan bağlantı adını `postgres` sayıyor; `DB_CONNECTION=sqlite` olmayan ortamda `DATABASE_URL`'den ayarsız bir havuz kuruluyor, `secure_delete`, `foreign_keys` ve tek yazar sınırı uygulanmıyordu (GitHub CI'da `.env` olmadığı için 3 test düştü: secure_delete 0, eşzamanlı kazananda 500). Üretim etkilenmedi: `guide.env.example` ve Pi'deki ayar `DB_CONNECTION=sqlite` içeriyor. `src/config/database.rs` varsayılanı artık koda sabit `sqlite` | testler `.env` olmadan 92/92 geçti; CI `.env` olmadan koşar | yok |
| F-33 | Orta | Göç öncesi yedek, henüz göç edilmemiş veritabanında düşüyor | düzeltildi; Pi'de doğrulandı | 18.12'de Pi'ye kurulumda yakalandı: yedek kopyasından `message_reads` silinirken tablo henüz yoktu (000700 göçü sonra gelecekti). `src/services/backup.rs` tabloyu yalnız varsa temizliyor | `hardening::backup_works_before_the_read_receipts_migration` | yok |
| F-34 | Orta | Aynı sürüm yeniden kurulurken yedek hatası servisi kapalı bırakıyor | düzeltildi; Pi'de doğrulandı | `ops/install.sh` dosyaları yedekten ÖNCE kopyalıyordu; aynı sürümde eski ve yeni klasör aynı olduğundan yedeği yeni ikili aldı ve F-33'e düştü; betik servisi durdurmuş, ikiliyi değiştirmiş ve kapalı bırakmıştı. Pi'de elle tutarlı kopya alınıp göç uygulanarak kurtarıldı (kesinti yaklaşık 1 dk, veri kaybı yok). Betik artık yedeği dosyalara dokunmadan çalışan ikiliyle alıyor; başarısızlıkta servisi eski haliyle yeniden başlatıyor | otomatik test yok; düzeltilmiş paketle aynı sürümün yeniden kurulumu Pi'de başarılı | yok |
| F-35 | Yüksek | Cihaz sertifikası uygulamalarda kendiliğinden yenilenmiyor; onaydan 90 gün sonra cihaz dışarıda kalıyor | düzeltildi | Parolayla girişte, ömrün üçte ikisi geçmişse sertifika yenilenir ve yeniden girilir (`Guide::login`, `renew_if_due`); yarım kalan yenileme önce tamamlanır; biten sertifika `CERT_EXPIRED` olarak adlandırılır ve uygulamalar yeniden kayıt sunar (ADR 0008) | `tests/system/tests/client.rs::login_renews_a_certificate_that_is_due`, `crates/guide-client/src/api/tests.rs::an_expired_certificate_is_named_and_not_retried`, `issuing_ca::e06_lost_renewal_response_is_recovered_idempotently` | v0.1.1 ile onaylanan cihazlar sertifikaları bitmeden 0.1.2'ye geçmeli (`docs/release/v0.1.2.md`) |
| F-36 | Yüksek | Ara CA yenilenince eski ara CA'dan çıkan cihazlar TLS'de reddediliyor; cihaz sertifikası ara CA'dan uzun yaşayabiliyor | düzeltildi | her ara CA tekil ad taşır, CRL yalnız kendi CA'sının serilerini listeler, sertifika bitişi ara CA'nın bitişiyle sınırlanır; bitmiş ara CA ile onay 503 `issuing_ca_expired` (ADR 0005) | `issuing_ca::devices_of_the_previous_issuing_ca_keep_working`, `issuing_ca::a_short_lived_issuing_ca_caps_certificates_and_renewals`, `issuing_ca::expiry_is_announced_and_an_expired_issuing_ca_refuses_approval` | yeni ara CA'dan sonra sunucu yeniden başlatılmalı |
| F-37 | Yüksek | Sertifikasız kayıt ucu parola deneme aracına dönüşebiliyor; eşzamanlı istekler ve ad yazılışı deneme sınırını aşıyor | düzeltildi | geçerli kayıt kodu olmadan parola ve dizin denenmez, bütün retler aynı yanıtı alır, deneme denetimden önce sayılır, dizinin eşit saydığı yazılışlar tek sayaçtadır, eşzamanlı Argon2 sınırlıdır | `identity::a_refused_enrollment_does_not_say_what_was_wrong`, `identity::parallel_wrong_passwords_get_five_checks_together`, `ldap::enrollment_binds_only_for_the_owner_of_a_valid_code`, `ldap::spellings_the_directory_equates_share_one_limit` | Argon2 maliyeti Pi'de ayrıca ölçülmedi |
| F-38 | Yüksek | Sertifikasız tek makine bağlantı yerlerinin tümünü tutabiliyor | düzeltildi | el sıkışma, sertifikasız ve sertifikalı bağlantılar ayrı sayılır; sertifikasız bağlantı kısa ömürlü ve adres başına sınırlıdır; izinli ağ TLS'den önce denetlenir; istek gövdesinde bekleme sınırı var (`src/edge.rs`) | `listener::silent_connections_do_not_keep_devices_out`, `listener::the_address_limit_applies_only_without_a_certificate`, `listener::a_connection_without_a_certificate_is_short_lived`, `listener::an_outside_address_is_closed_before_tls`, `listener::a_half_sent_form_does_not_hold_a_connection` | sınırlar yük altında gerçek donanımda ölçülmedi |
| F-39 | Yüksek | Edge, kullanıcının kendi cihazı adına mesaj gösterebiliyor | düzeltildi | bu cihazdan görünen mesaj yalnız yerel anahtar, kullanıcı ve anahtar sürümüyle doğrulanır; uyuşmazsa `OWN_KEY_MISMATCH` ve gösterilmez | `crates/guide-client/src/messaging.rs::a_message_in_our_name_needs_our_own_key` | yok |
| F-40 | Yüksek | Parmak izi onayı kişiye bağlı değil; tanıdık bir cihaz birebir sohbete sessizce eklenebiliyor | düzeltildi | onay cihaz, kişi ve parmak izini birlikte karşılaştırır (`TrustStore::compare`); sohbetin kişileri `peers.json` içinde sabitlenir, yabancı cihaz gönderimi durdurur (`FOREIGN_DEVICE`), yeni grup üyesi bir kez sorulur | `crates/guide-client/src/messaging.rs::a_confirmation_holds_for_one_person_and_counts_their_devices`, `::a_known_device_cannot_slip_into_a_direct_chat`, `::a_new_group_member_is_shown_once_even_with_a_known_device` | grup üyeliği imzalı değildir (ADR 0003); ilk eşleşme kullanıcının karşılaştırmasına dayanır |
| F-41 | Orta | Gönderen, alıcının imzalı makbuzunu doğrulamıyor | düzeltildi | gönderen zarf özetini ve alıcı anahtarını saklar, teslimde makbuzu indirip doğrular; uygulamalar doğrulanmayan ve geçersiz makbuzu ayrı yazar (`verify_receipts`) | `crates/guide-client/src/client/tests.rs::delivered_means_the_recipient_signed_it` | eski sürümle ya da P2P ile giden dosyada makbuz bu cihazda doğrulanmaz, arayüz bunu yazar |
| F-42 | Orta | Yönetim API'si yönetici tarayıcı sertifikasına bağlı değil | düzeltildi | `/api/v1/admin` yalnız yönetici tarayıcı sertifikasıyla açılan oturumu kabul eder; aksi 403 `admin_certificate_required` | `identity::an_admin_user_cannot_call_admin_endpoints_from_a_device_session` | yok |
| F-43 | Orta | Mesajlarda kota, hız sınırı ve disk tabanı yok; açık aktarım sayısı sınırsız | düzeltildi | gönderen başına bekleyen 500 MB (507), cihaz başına dakikada 300 mesaj (429), kullanıcı başına 1000 açık aktarım (429), mesajda boş disk denetimi | `messaging::the_message_quota_is_507_and_an_ack_releases_it`, `messaging::messages_respect_the_free_disk_floor`, `messaging::posting_is_limited_per_device_and_minute`, `transfers::open_transfers_per_user_are_limited` | sınır değerleri kurum kararı |
| F-44 | Orta | Sistem saati sıçrarsa bekleyen içerik erken siliniyor | düzeltildi | çalışırken bir saatten büyük sıçrama ve geride başlayan saat, süre dolumunu ve silmeyi durdurur; `/health/ready` 503 (`src/transfers/clock.rs`) | `transfers::a_clock_jump_while_running_deletes_nothing`, `identity::a_clock_in_doubt_is_not_ready` | doğru saat kaynağı işletim sorumluluğudur (`docs/ops/operations.md`) |
| F-45 | Yüksek | Sunucunun düzenli kapanışı masaüstü oturumlarını bitiriyor; kesilen gönderim kendiliğinden sürmüyor | düzeltildi | kapanışta yalnız Close 1001 gider, oturum iptali gönderilmez; istemci yenileme belirtecini yalnız oturumu bitiren kodlarda siler ve yüklemeyi sürdürür | `listener::a_restart_closes_sockets_without_revoking_sessions`, `tests/system/tests/client.rs::a_restart_ends_neither_the_session_nor_the_upload` | yok |
| F-46 | Orta | Çözülemeyen mesajlar arkalarındaki iletileri tutuyor | düzeltildi | sayfa öğe öğe çözülür, bekleyenler imleçle okunur, okunamayan mesaj onaylanmadan atlanır | `crates/guide-client/src/messaging.rs::unreadable_messages_do_not_hide_the_ones_behind_them`, `messaging::pending_pages_with_an_optional_cursor` | yok |
| F-47 | Orta | Yerel mesaj deposunda tek hasarlı satır geçmişi ve yeni alımı kapatıyor; iOS boş bir işaret yüzünden anahtarları silebiliyor | düzeltildi | hasarlı son satır kenara alınır, daha büyük hasar istekle kurtarılır (`guide chat recover`); iOS, cihazda profil varken Anahtar Zinciri'ni silmez | `crates/guide-client/src/localstore.rs::a_damaged_last_line_is_put_aside_before_the_next_record`, `::recovery_keeps_the_readable_records_and_runs_only_when_asked`, `mobile/ios/GUIDETests::testKeysAreErasedOnlyWithoutAProfile` | masaüstü ve mobil arayüzde kurtarma düğmesi yok |
| F-48 | Orta | Dizin eşitlemesi kullanıcı süzgecini uygulamıyor; dizine dönen kişinin hesabı kapalı kalıyor | düzeltildi | süzgeç eşitlemede de geçerlidir; dizinin kapattığı hesap kişi dönünce açılır, yöneticinin kilidi kalır; ad değişikliği izlenir | `ldap::an_account_the_filter_excludes_is_closed_and_stays_closed`, `ldap::a_returning_person_is_reopened_but_an_administrators_lock_stays`, `ldap::a_renamed_person_keeps_the_session_and_gets_the_new_name` | toplu kapanma yalnız uyarı üretir; gerçek kurum dizininde denenmedi |
| F-49 | Yüksek | Sertifika bitişi ve eski yedek için uyarı yok; kurulum düzenli yedek almadığını söylemiyor | düzeltildi | 90, 60, 30 ve 7 gün kala günlüğe uyarı, panelde bitiş, yedek ve dizin tablosu, ölçümlerde aynı alanlar; `guide-backup.timer` kurulur ve kurulum etkinleştirilmediğini yazar | `panel::the_overview_warns_of_expiry_and_missing_backups`, `issuing_ca::expiry_is_announced_and_an_expired_issuing_ca_refuses_approval` | uyarılar düğümün günlüğünde ve panelde kalır; yedek hedefi ve zamanlayıcı operatörde |
| F-50 | Orta | Temizlenmemiş veritabanı kopyaları diskte kalabiliyor; yedek panel oturumlarını taşıyor | düzeltildi | `rollback.sh` kenara aldığı veritabanını şifreler ve 30 gün sonra sildirir, yarım yedek kopyaları temizlenir, yedekte oturum ve giriş izi bulunmaz, bozuk veritabanı yedeklenmez | `review::a_backup_carries_no_sessions_or_login_traces`, `review::stale_backup_copies_are_removed_and_a_running_one_is_not`, `review::a_corrupt_database_is_neither_backed_up_nor_restored_silently` | şifreleme başarısız olursa düz kopya kalır (çıkış 24) |
| F-51 | Orta | Sunucu eksik göçle ya da gevşek ortam ayarıyla açılabiliyor | düzeltildi | `serve` eksik göçte durur; `local` ve `testing` dışındaki her ortamda üretim kuralları geçerlidir, `APP_DEBUG=true` ve bozuk `APP_KEY` reddedilir | `listener::serve_refuses_an_unfinished_schema_and_unsafe_settings` | yok |
| F-52 | Orta | Hiç onaylanmamış gönderenin dosyası sorulmadan indiriliyor; alınan dosyada internet işareti yok; ad, uzantıyı gizleyebiliyor | düzeltildi | ilk dosyada gönderenin izi indirmeden önce sorulur; macOS karantina, Windows Zone.Identifier işareti; görünmez ve yön karakterleri addan çıkarılır | `crates/guide-client/src/client/tests.rs::the_sender_of_a_waiting_file_is_known_before_the_download`, `crates/guide-client/src/publish.rs::a_published_file_is_quarantined`, `::saved_names_show_the_real_extension` | Windows işareti gerçek Windows'ta denenmedi |
| F-53 | Yüksek | Denetim doğrulaması bütün geçmişi belleğe alıyor | düzeltildi | zincir sayfa sayfa doğrulanır, eşzamanlı istekler tek doğrulamayı paylaşır, denetim görünümü doğrulama başlatmaz | `review::the_chain_is_verified_in_pages`, `review::a_million_events_are_verified_in_bounded_memory`, `identity::the_audit_view_does_not_verify_the_chain` | yok |
| F-54 | Düşük | Kesinti ya da eşzamanlı iş denetim dönemini yanlış kapatabiliyor | düzeltildi | dönem boşluk üzerinden kapatılmaz, yarım kapanış tamamlanır, var olan arşivin üzerine yazılmaz (ADR 0010) | `findings::a_half_closed_audit_period_is_completed`, `findings::a_period_is_not_closed_over_a_gap`, `findings::two_processes_closing_one_period_keep_its_archive`, `findings::concurrent_checkpoints_keep_their_order` | boşluk varsa arşivleme durur, operatör incelemelidir |
| F-55 | Orta | Windows'ta özel anahtarlar başka bilgisayara dolaşabilen türde yazılıyor | düzeltildi; gerçek Windows'ta denenmedi | kayıtlar yalnız bu makineye bağlı türde yazılır, eski kayıt ilk okumada çevrilir | `crates/guide-client/src/keystore.rs::a_roaming_record_becomes_local_when_it_is_read` (bellek deposu) | F-10 ile birlikte gerçek Windows koşusu |
| F-56 | Orta | Mobil uygulama mesaj saatini gönderenin beyanından alıyor | düzeltildi | gösterilen saat sunucunun alma saatidir, fark 5 dakikayı aşarsa not düşülür | `crates/guide-mobile-core/src/model.rs::a_wrong_sender_clock_does_not_change_the_shown_time` | yok |
| F-57 | Orta | Dağıtılan Android paketi hata ayıklamaya açık | kodda düzeltildi | sürüm derlemesi kurum anahtarı ister, yoksa imzasız kalır; paket denetimi hata ayıklamaya açık APK'yı reddeder | `xtask/src/pkg.rs::audit_rejects_console_exe_debuggable_apk_and_builder_paths` | kalıcı imza anahtarı kurum kararı; o zamana kadar yayımlanmış APK gerçek veriyle kullanılmamalı |
| F-58 | Yüksek | Dosya paylaşımı, istenen sohbetten başka bir sohbetin cihaz listesini kabul ediyor | düzeltildi | listenin istenen sohbete ait olduğu şifrelemeden ve aktarım açılmadan önce denetlenir | `crates/guide-client/src/client/tests.rs::a_file_goes_only_to_the_devices_of_the_chat_it_was_shared_in` | üyeliği yine sunucu verir (ADR 0003) |
| F-59 | Yüksek | Başarısız yeniden kayıttan sonra başka kullanıcı yerel geçmişi devralabiliyor | düzeltildi | geçmiş silinene kadar cihaz yalnız aynı kullanıcıyla kaydedilir ve açılır (`OTHER_USER`, ADR 0008); denetim çekirdektedir | `crates/guide-client/src/client/tests.rs::the_history_stays_with_its_user_through_every_enrollment`, `::a_login_as_someone_else_does_not_open_the_history` | yok |
| F-60 | Yüksek | v0.1.1 profilinde bilinen sohbet, komut satırından ilk gönderimde yeni görülmüş sayılıyor | düzeltildi | her gönderim ve paylaşım önce yerel depodaki üyelere bakar | `crates/guide-client/src/client/tests.rs::a_chat_known_from_an_older_version_stays_with_its_person`, `::the_list_of_chats_does_not_erase_who_was_known` | yerelde hiç kaydı olmayan sohbette ilk görülen kişi esas alınır |
| F-61 | Orta | Eşzamanlı onaylar güven deposunda birbirini ezebiliyor | düzeltildi | okuma, karşılaştırma ve yazma tek kilit altındadır; bekleme sonrası depo yeniden okunur | `crates/guide-client/src/client/tests.rs::an_approval_keeps_the_confirmations_made_meanwhile`, `::confirmations_from_two_threads_are_both_kept` | kilit süreç içidir; aynı anda çalışan iki süreç arasında dosya değişimi atomiktir, birleştirme yoktur |
| F-62 | Orta | Karşı tarafta cihaz yokken mesaj teslim edilmiş görünüyor | düzeltildi | istemci göndermez, sunucu da 409 `recipient_without_device` döner | `crates/guide-client/src/client/tests.rs::a_direct_chat_without_a_device_of_the_other_person_takes_nothing`, `crates/guide-client/src/messaging.rs::a_message_nobody_could_read_is_not_tried_again` | yok |
| F-63 | Orta | Kesilen kopya kurtarılırken hedefteki değişmiş dosya silinebiliyor | düzeltildi | dosya ancak kimliği ve içeriği bize ait olduğunu gösteriyorsa silinir; emin olunmazsa kalır, alınan dosya yanına kaydedilir | `crates/guide-client/src/publish.rs::a_failed_copy_removes_only_its_own_file`, `crates/guide-client/src/client/tests.rs::a_file_changed_since_the_crash_is_kept_and_ours_saved_beside_it` | yarım dosya klasörde kalabilir |
| F-64 | Orta | Yanıtı kaybolan mesajın dosyaları iptal ediliyor | düzeltildi | mesajın ulaşıp ulaşmadığı sunucudan öğrenilir, kesin yanıt yoksa sonraki bağlantı beklenir | `crates/guide-client/src/client/tests.rs::a_lost_answer_to_the_message_does_not_undo_the_share`, `::a_share_is_undone_only_when_the_edge_does_not_have_its_message` | yok |
| F-65 | Orta | Zinciriyle uyuşmayan sertifika kurulup cihazı dışarıda bırakabiliyor | düzeltildi | sertifika, zincirdeki ara CA imzaladıysa kurulur | `crates/guide-client/src/client/tests.rs::a_certificate_is_installed_only_with_the_ca_that_signed_it` | yok |
| F-66 | Orta | Geçici hatayla okunamayan mesaj geçmişte atlanıyor | düzeltildi | geçmişin konumu o sayfanın başında kalır, sayfa yeniden istenir | `crates/guide-client/src/messaging.rs::a_page_with_a_message_put_off_is_pulled_again` | yok |
| F-67 | Düşük | Yeni indirme izni eski iznin yenilemesiyle düşebiliyor; kısa kesinti indirmeyi bitiriyor | düzeltildi | eski yenileme durdurulmadan yeni izin istenmez; süresi dolmamış izinle devam edilir | `crates/guide-client/src/client/tests.rs::a_new_permit_does_not_wait_for_the_renewals_of_the_old_one`, `::a_cut_connection_goes_on_with_the_permit_that_still_runs` | yok |

Kritik bulgu tespit edilmedi. Bu, kritik açık olmadığı anlamına gelmez. İnceleme yalnız okuma ile ve sınırlı sürede yapıldı.

## Ayrıntılar

### F-01 — Yüksek — Cihaz onayında parmak izi isteğe bağlı

- **Yer:** `src/services/identity.rs:437`: `if patch.key_fingerprint.as_deref().is_some_and(|f| f != key)`. Alan boşsa karşılaştırma yapılmaz ve cihaz `ACTIVE` olur.
- **Etki:** Kılavuz §4.1.3 parmak izlerinin ayrı kanaldan karşılaştırılmasını zorunlu tutar.
  - Parolayı ve kayıt kodunu ele geçiren biri CA'dan sertifika alarak kendi anahtarıyla cihaz kaydedebilir. Yönetici parmak izi girmeden onaylarsa bu anahtar dizine girer.
  - Sonraki gönderimler saldırgana şifrelenir. Bu, "yanlış kişiye teslim" sonucudur.
  - İstemci tarafındaki TOFU (`tofu_trust_store`) yalnız anahtar *değişimini* yakalar. İlk eşleşmede koruma sağlamaz.
- **Yeniden üretme:** `PATCH /api/v1/admin/devices/{id}` isteğini `{"action":"approve"}` gövdesiyle gönderin. Yanıt 200 döner. Test yardımcısı da tam olarak bunu yapar: `tests/support/mod.rs:238-240` cihazları parmak izi olmadan onaylar ve tüm entegrasyon testleri bu yolla geçer.
- **Düzeltme:**
  - Onayda `keyFingerprint` zorunlu olsun: eksikse 400, uyuşmazsa 409 dönsün.
  - Panel (A5) karşılaştırma adımını göstersin.
  - Olumsuz test eklensin.

### F-02 — Orta — İmha kaydı fiziksel yok etmeyi kanıtlamıyor

- **Yer:** `src/transfers/cleanup.rs:137`. Kayıt şunları yazar: `method = 'unlink+fsync; envelope body and wrapped key nulled'`, `verified = 1`.
  - `PRAGMA secure_delete` ve `wal_checkpoint(TRUNCATE)` yok. `src/config/database.rs` yalnız `foreign_keys` ayarlar.
  - Boşaltılan `envelopes.body` (sarılmış DEK dahil) WAL'da ve serbest sayfalarda kalabilir.
  - SSD/NVMe üzerinde `unlink` fiziksel silme değildir.
- **Etki:**
  - §6.2.5 mantıksal silme ile fiziksel yok etme kanıtının ayrı tutulmasını ister.
  - Sarılmış anahtar, alıcının özel anahtarı olmadan açılamaz. Bu nedenle doğrudan içerik ifşası yoktur.
  - Buna karşın imha kaydı, kanıt olarak gerçekte olduğundan güçlü görünür.
- **Yeniden üretme (A9 çalıştırmadı):** Bir aktarımı teslim edin, temizliği bekleyin. Ardından SQLite `-wal` dosyasında `wrappedKey` değerini arayın.
- **Düzeltme:**
  - `secure_delete=ON` ayarlayın. Temizlikten sonra `wal_checkpoint(TRUNCATE)` çalıştırın.
  - `disposal_records` içinde mantıksal silme ile fiziksel yöntem/kanıt ayrı alanlarda tutulsun.
  - Ortam düzeyindeki imhayı (NVMe, snapshot, yedek) A7 tanımlasın.

### F-03 — Orta — Dinleyici kararlılığı ve kapanma

- **Yer:**
  - `src/edge.rs:42`: `accepted = listener.accept() => accepted?`. Geçici bir hata (ör. dosya tanıtıcısı tükenmesi) `serve` döngüsünü bitirir.
  - Eşzamanlı bağlantı sınırı yok.
  - `src/console/serve.rs:38` yalnız `ctrl_c` bekler. SIGTERM ve bağlantı boşaltma yok.
- **Etki:** Tek düğümde hizmet kesintisi. Durum geçişleri işlem içinde yapıldığı ve açılışta `cleanup::reconcile` çalıştığı için veri kaybı beklenmez.
- **Düzeltme:**
  - Geçici `accept` hatasında kısa bekleyip devam edin.
  - Bağlantı sayısına üst sınır koyun.
  - SIGTERM'i dinleyin ve bağlantıları süreli boşaltın.

### F-04 — Orta — Hesap kilitleme ve kullanıcı adı ayrımı

- **Yer:** `src/services/auth.rs:213`, `:223`, `:230`.
  - Kurum CA'sından sertifikası olan herkes, beş yanlış denemeyle herhangi bir kullanıcıyı 15 dakika kilitleyebilir.
  - Kilitli hesap 429, olmayan hesap 401 döner. Bu fark kullanıcı adının varlığını ele verir.
  - `failed_logins` işlem dışında okunur. Eşzamanlı denemelerde sayım eksik kalabilir.
  - Bilinmeyen kullanıcı ve kilitliyken yapılan denemeler denetime yazılmaz.
- **Test:** `tests/guide/identity.rs::repeated_bad_passwords_lock_the_account` yalnız kilidin çalıştığını gösterir.
- **Düzeltme:**
  - Kilitlemeyi kullanıcı ve sertifika izi birlikte sayacak biçimde kurun.
  - Kilitli ve bilinmeyen hesap için aynı yanıtı verin.
  - Sayacı koşullu `UPDATE` ile artırın.
  - Tüm başarısız denemeleri maskeli olarak denetime yazın.

### F-05 — Orta — CIDR politikası

- **Yer:**
  - `database/migrations/2026_12_16_000100_create_guide_tables.rs:89`: varsayılan `allowed_cidrs` değeri `'[]'`.
  - `src/services/auth.rs:59`: boş liste her adrese izin verir.
  - `src/services/auth.rs:432`: `session_alive` açık WebSocket'lerde CIDR'i yeniden denetlemez.
- **Etki:**
  - §3 üretimde açıkça yapılandırılmış CIDR ister. `GUIDE_ALLOWED_CIDRS` de boşsa API, porta ulaşan her adrese açıktır (mTLS yine gerekir).
  - Yanlış CIDR giren yönetici kendini kilitler ve yerel kurtarma komutu yoktur.
- **Test:** `tests/guide/identity.rs::authorization_matrix_rejections` yalnız liste dışı adresin reddini sınar.
- **Düzeltme:**
  - Üretimde boş liste ile açılış reddedilsin.
  - `policy.changed` olayında açık soketler yeniden denetlensin.
  - Yerel bir politika sıfırlama komutu yazılsın (A2) ve işletim rehberine eklensin (A7).

### F-06 — Orta — Saklama süreleri uygulanmıyor

- **Yer:** `grep -rn "DELETE FROM" src` yalnız `src/transfers/cleanup.rs:130,132,189` satırlarını döndürür. Bu satırlar `chunks` ve `idempotency` kayıtlarını siler. Zarf gövdesi de boşaltılır.
  - Şu tablolar süresiz büyür: `challenges`, `refresh_tokens`, `auth_sessions`, `enrollments`, `leases`, `outbox`, `reservations`, `transfers`, `envelopes` (özet satırı), `receipts`, `audit_events`, `checkpoints`, `disposal_records` ve framework'ün `sessions`, `jobs`, `cache` tabloları.
  - Dönem kapatma (§4.3 imzalı dönem kapanışı) yok.
- **Etki:** §11.3 "tüm olaylara tek süresiz politika verme" der. Bugünkü fiili durumda içerik dışındaki her şey süresiz saklanıyor.
- **Düzeltme:**
  - `retention.md` içindeki süreler kurumca onaylansın.
  - Ardından her sınıf için temizlik işi ve zaman yolculuğu (`app.travel`) kullanan test yazılsın.

### F-07 — Orta — Denetim zinciri bütünlüğü

- İmza anahtarı `<data_dir>/keys/audit.key` dosyasında, günlükle aynı dizinde (`src/services/support.rs`, `secret_key`).
  - Düğüme yazabilen biri zinciri yeniden yazıp yeniden imzalayabilir.
  - Bunu yalnız düğüm dışına kopyalanmış bir kontrol noktası yakalar. Kopyalama operatöre bırakılmıştır.
- `src/services/audit.rs:198` yalnız son DB kontrol noktasını doğrular. Eski kontrol noktalarının silinmesi fark edilmez.
- Ekleme-yalnız tetikleyici yalnız `audit_events` tablosunda var. `checkpoints`, `disposal_records` ve `receipts` tablolarında yok.
  - Tetikleyiciler DB dosyasına yazabilen biri tarafından kaldırılabilir. Testler bunu kendileri yapar (`DROP TRIGGER`).
- `src/services/support.rs:209` (`load_or_create_key`) yalnız "dosya yok" durumunda değil, her okuma hatasında yeni anahtar üretir.
  - Bir izin hatası JWT ve denetim anahtarlarını sessizce değiştirir.
  - Sonuçta oturumlar düşer ve eski kontrol noktaları doğrulanamaz.
- **Test:** `tests/guide/identity.rs::audit_verify_detects_tampering`, `::audit_verify_detects_truncation`.
- **Düzeltme:**
  - Denetim anahtarını ayrı yetkili ve ayrı bir yerde saklayın.
  - Kontrol noktalarını düğüm dışına otomatik aktarın ve hepsini doğrulayın.
  - Diğer kanıt tablolarına da tetikleyici ekleyin.
  - Anahtarı yalnız `NotFound` durumunda üretin. Diğer hatalarda açılışı durdurun.

### F-08 — Orta — Denetim kapsamı

- **Yer:** `audit::append` yalnız şu durumlarda çağrılır: başarılı durum değişimi, bilinen kullanıcının yanlış parolası, geçersiz kayıt kodu ve yenileme belirtecinin yeniden kullanımı.
  - Şunlar kayda girmez: 403/404 retleri, CIDR retleri, bilinmeyen kullanıcı denemeleri, yöneticinin içerik erişim denemeleri.
  - `admin.settings.update` ve `admin.service_key.*` olayları neyin değiştiğini taşımaz.
- **Etki:** §4.3 her reddin kaydını ister. Olay incelemesi eksik kalır.
- **Düzeltme:**
  - Retleri hız sınırlı ve maskeli olaylar olarak yazın.
  - Ayar olaylarına değişen alanların kodunu ekleyin.

### F-09 — Orta — CA anahtarının yeri ve iptal

- **Yer:**
  - `src/console/admin.rs:66` ve `:111`: `--ca-dir` varsayılanı edge çalışma dizinindeki `storage/ca`. Kılavuz §4.1.1 "CA özel anahtarını edge'e koyma" der.
  - `crates/guide-pki/src/lib.rs:163`: istemci sertifikası el sıkışmada isteğe bağlı (`allow_unauthenticated`). Zorunluluk uygulama katmanında `Peer::fingerprint` ile sağlanır.
  - CRL ve OCSP yok. İptal, cihaz durumu ve sertifika izi üzerinden yapılır.
  - `pki:issue-device` komutu `--csr` verilmeden çalıştırılırsa cihazın özel anahtarını CA makinesinde üretip diske yazar (`src/console/admin.rs`, `pki_issue_device`). Kılavuz §4.1.3 cihaz anahtarının cihazda üretilmesini ister. Bu yol yalnız yönetici tarayıcı sertifikası için kabul edilebilir ve belgelenmelidir.
- **Etki:** Düğümü ele geçiren biri geçerli cihaz sertifikası üretebilir. Yine de cihaz kaydı için kod, parola ve yönetici onayı gerekir.
- **Düzeltme:**
  - Üretimde `--ca-dir` açıkça istensin. Veri dizini altında bir yol verilirse reddedilsin.
  - A7 CA'nın çevrimdışı saklanmasını rehbere yazsın.
  - İptal tasarımı ADR olarak kaydedilsin.

### F-10 — Orta — Anahtar deposu yalnız macOS'ta

- **Yer:** `crates/guide-client/src/keystore.rs:21-29`. macOS dışındaki platformlarda `KeyStoreUnavailable` döner. Açık metne geri düşme yoktur, bu güvenli bir varsayılandır.
- **Etki:** G04 ve T14'ün gerektirdiği Windows ve Linux istemcisi çalışamaz.
- **Düzeltme:**
  - Windows Credential Manager ve Linux Secret Service bağdaştırıcılarını yazın.
  - Korumasız arka uçta kurulum yardımı gösterin (§5.1).

### F-11 — Düşük — Makbuz durum koruması

- **Yer:** `src/transfers/mod.rs:726-769`. Bu bulgu kod okumasıyla elde edildi, çalıştırılarak doğrulanmadı.
  - `post_receipt` açık her durumda çalışır.
  - Tek koşul `:753`'tedir: o cihaza herhangi bir zamanda verilmiş herhangi bir kira yeterli sayılır. Etkin olmayan `direct` kira da buna dahildir.
- **Kılavuzla karşılaştırma:**
  - §6.1 tablosu DELIVERED'a yalnız DIRECT ve DOWNLOADING'den geçişi tanımlar.
  - "Yarışlar" maddesi kira düşmüşse (DOWNLOADING → QUEUED) veya rota değişmişse (DIRECT → UPLOADING) makbuzun kabulüne izin verir. Bu nedenle QUEUED ve UPLOADING'den kabul, kuralın kapsamındadır.
  - **Asıl sapma:** Yalnız DIRECT'e hiç geçmemiş bir aktarımda, NEGOTIATING sırasında alınmış bir `direct` kiraya dayanan makbuzun NEGOTIATING (veya ardından UPLOADING) durumunda kabul edilmesidir. Bu durumda "daha önce verilmiş teslim izni" kavramı fazla geniş yorumlanır.
- **Etki:** Makbuz imza, zarf özeti ve hedef cihazla doğrulandığı için yetkisiz teslim yoktur. Ancak durum belgesiyle uyumsuzdur ve H1/H2 rota sayımını etkileyebilir.
- **Test:** `tests/guide/transfers.rs::receipt_after_lapsed_lease_is_accepted`, `::concurrent_leases_and_cancel_receipt_race`.
- **Düzeltme:** Kabul edilen başlangıç durumlarını ve izin türünü açıkça listeleyin. Sapmayı ADR ile kaydedin.

### F-12 — Düşük — Kira kuralı ADR'si yok

- Kılavuz §6.2 "transfer başına tek etkin kira" der.
- Göç ise `leases_one_active ON leases (transfer_id, device_id) WHERE active = 1` kullanır.
- İndirme kirası yine tektir (`src/transfers/mod.rs:540-552`).
- `docs/adr/0004` yazılmadı. Sorumlu: A0.

### F-13 — Düşük — Sunucu zamanlayıcıları yok

- NEGOTIATING için 10 sn ve ilerlemesizlik için 15 sn zaman aşımı edge'de uygulanmıyor.
- Geçişi istemci `POST /route` ile bildirir (`src/transfers/mod.rs:463`).
- İstemci kaybolursa aktarım TTL dolana kadar NEGOTIATING'de kalır.
- Sorumlu: A4.

### F-14 — Düşük — Dizin görünürlüğü

- `src/services/identity.rs:509`: `directory` tüm etkin USER cihazlarını her USER'a döndürür. "İzinli alıcı" kavramı (§4.2) yok.
- `src/services/identity.rs:526`: `device_key` ilişkili aktarıma bakmadan herhangi bir onaylı sürümü döndürür. İptal edilmiş cihazınki de buna dahildir.
- Görünen ad ve cihaz adı kişisel veridir.
- Sorumlu: A2.

### F-15 — Düşük — Sayfalama

- `src/transfers/mod.rs:234`: `LIMIT 200` yön ve durum filtresinden önce uygulanır.
- Yönetici kullanıcı ve cihaz listelerinde sınır ve imleç yok.
- Sorumlu: A2.

### F-16 — Düşük — Denetim görünümü

- `src/services/health.rs:151`: her `GET /admin/audit` çağrısı tüm zinciri doğrular. Bu bir hizmet engeli riskidir.
- `src/services/health.rs:118`: maske UUID'nin ilk 8 karakterini gösterir. Bu **takma kimliktir, anonim değildir**. `transferRef` maskelenmez.
- Sorumlu: A2.

### F-17 — Düşük — Kilitlenen kullanıcının aktarımları

- `src/services/identity.rs:153`: kilitleme oturumları kapatır.
- Ancak cihaz iptalinden farklı olarak `fail_open_for_device` çağrılmaz. Açık aktarımlar TTL dolana kadar kuyrukta kalır.
- Sorumlu: A2.

### F-18 — Düşük — WebSocket kaynak sınırları

- `src/signaling/mod.rs:131`: giden kuyruk `unbounded_channel`.
- `:164`: hız aşımında yalnız hata olayı gönderilir, bağlantı açık kalır.
- Kullanıcı başına bağlantı sınırı yok.
- Sorumlu: A4.

### F-19 — Düşük — CORS

- `src/config/cors.rs:10`: `api/*` için `origins: Allowed::Any`.
- `credentials: false` ve Bearer belirteci zorunlu olduğundan bugün bir istismar yolu görülmedi.
- Panel çerez tabanlı oturuma geçtiğinde (F-23) yeniden değerlendirilmeli.
- Sorumlu: A2, A5.

### F-20 — Düşük — Sertifika seri numarası

- `crates/guide-pki/src/lib.rs:227`: seri, `SHA-256(zaman, gün, pid)` ile türetilir.
- Rastgele seri kullanılmalı.
- Sorumlu: A7.

### F-21 — Düşük — `.env` kalıntıları

- Kökteki `.env` (git dışında) iskeletten kalan şu anahtar adlarını içerir: `RESEND_API_KEY`, `SLACK_*`, `AWS_*`, `SQS_*`, `TELNYX_*`, `REVERB_*`, `OTEL_EXPORTER_*`.
- A9 bu anahtarların değerlerini okumadı.
- Kodda bu servislere çağrı görülmedi. Yine de G01 için yapılandırma yüzeyi temizlenmeli.
- Sorumlu: A0, A7.

### F-22 — Düşük — Anahtar yenileme yok

- `device_keys` tablosu sürümlü, ancak yenileme ucu yok (`src/routes/guide.rs`).
- Sorumlu: A2, A6.

### F-23 — Düşük — Panel oturumu yok

- `src/routes/web.rs` boş.
- §4.1.6'nın istediği çerez, CSRF ve Origin denetimleri yok.
- Sorumlu: A5.

### F-24 — Düşük — Sözleşme dağınıklığı

- `UserView`, `DeviceView`, `SettingsView` ve `ReceiptView` kök crate'te tanımlı.
- Kira kimliği `guide-lease-id` başlığında taşınıyor.
- Sorumlu: A1, A2.

### F-25 — Düşük — Hazır olma ucu

- `src/http/handlers/system.rs:20` (`ready`) `Peer` kullanmaz.
- Bu yüzden sertifikasız ve CIDR dışı istemciye disk ve temizlik işçisi durumunu döndürür.
- Sorumlu: A2.

### F-26 — Düşük, doğrulanamadı — Test modülü üretim ikilisinde

- `src/lib.rs` `pub mod testing;` satırını koşulsuz derler.
- §3 "test saati üretim paketinde etkinleştirilemesin" der. A9, zaman yolculuğunun üretimde dışarıdan tetiklenip tetiklenemeyeceğini doğrulayamadı.
- `#[cfg(any(test, feature = "testing"))]` önerilir.
- Sorumlu: A0, A2.

### F-28 (Orta): P2P sırasında alıcı ölünce gönderen asılı kalıyor

- Pi 5 saha çalışmasında T05 gerçek ağ kolunun ilk koşusu BAŞARISIZ oldu: P2P aktarım sırasında alıcı öldürüldü, gönderen 418 sn asılı kaldı ve TCP'ye geçmedi.
- Düzeltme `crates/guide-client/src/p2p.rs` içinde: `send_raw` `DIRECT_STALL_SECS` zaman aşımına bağlandı; `pc.close`, `get_stats`, `buffered_amount` ve Abort gönderimi `bounded` ile 5 sn'ye sınırlandı.
- Yeniden koşu GEÇTİ: 17 sn'de RouteFallback, aynı transferId ile TCP, DELIVERED, SHA eşit. Tek gözlemdir.
- Kanıt: `artifacts/runs/20261217T021703Z-field-pi5/`, `artifacts/runs/20261217T043823Z-field-pi5-rerun/`, `docs/research/field-pi5.md`.
- Sorumlu: A6.

## Eksik işlevler (bulgu değil)

Bunlar gereksinim matrisinde izlenir:

- **WebRTC P2P motoru yok.** `crates/guide-client/src/transport.rs` yalnız arayüz içeriyor. G05/T04 eksik. Sorumlu: A4, A6.
- **Mesajlaşma sunucusu yok.** Tablo, rota ve olay yok. ADR 0003 M01–M06 eksik. Yalnız kripto katmanı yazıldı.
- **Arayüzler ve uçtan uca test eksik.** Yönetim paneli (G03) ve masaüstü grafik arayüzü (G04) yok. İstemci–edge uçtan uca testi `#[ignore]` durumunda (`crates/guide-client/tests/e2e_edge.rs`).

## Yeniden test kuralı

1. Bulgu kapatılınca sorumlu ajan olumsuz bir test ekler.
2. A9 `tests/controls/README.md` dosyasını günceller.
3. "Kapandı" durumu, A0'ın tam koşusunda bu test geçtikten sonra yazılır.
