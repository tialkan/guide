# T13 — paket düzeyi (Pi, root)

Kurulum: `nft-guide_field.nft` (tablo `inet guide_field`, öncelik -300 çıkış kancası; accept + sayaç + `log prefix GF-*`).
Sahip sayaçları: `meta skuid guide` (edge servis kullanıcısı) ve `meta skuid gfield` (Pi istemcisini çalıştıran geçici kullanıcı).
Hedef 192.0.2.0/24, 127.0.0.0/8, ::1, fe80::/10 DIŞI her paket sayılır; ayrıca DNS (udp/tcp 53) ve STUN (udp 3478/19302).
Süre: 2026-12-17 02:17Z → 04:22Z (tcpdump `-i any -s 96`, 4 998 740 paket). Kapsanan akışlar: kayıt (bob CSR, 47 sanal kullanıcı
+ yönetici onayları), P2P (T04, T05, bench), TCP ve STORE (bench, T17), mesaj (bob→alice, `message-flow.txt`), yönetim
(admin API, panel girişi), temizlik/imha (T17: 20 imha kaydı), edge yükseltmesi ve yeniden başlatmaları (A0).

## Sonuç (`nft-counters-final.txt`)
| Sayaç | Paket | Bayt |
|---|---|---|
| guide_ext / guide_dns / guide_stun (edge) | 0 / 0 / 0 | 0 |
| client_ext / client_dns / client_stun (Pi istemcisi) | 0 / 0 / 0 | 0 |
| all_ext (tüm makine) | 14 527 | 2 361 303 |
| all_dns (tüm makine) | 333 | 21 918 |
| all_stun | 0 | 0 |
| edge tcp/8443 giriş / çıkış | 2 395 762 / 1 435 662 | 2,35 GB / 2,33 GB |

`GF-*` önekli çekirdek günlük satırı: 0. → GUIDE edge'i ve Pi istemcisi kurum ağı dışına hiçbir paket (DNS/STUN dahil) göndermedi.

## Pi'nin kendi sistem trafiği (GUIDE dışı; `pcap-nonlan-endpoints.json`)
- wlan0 → 154.47.24.193:443/UDP (16 662 paket): kiÅisel bir VPN istemcisi tünel taşıyıcısı.
- proton0 üzerinden IPv4/IPv6 443/TCP-UDP (Proton altyapısı 185.159.159.148, Google 2001:4860:…, 2a00:1450:…, vb.), 10.2.0.1:53 DNS, NTP (2a12:ab46:…:123).
- IGMP/DHCP yayınları.
Bunların hiçbiri `guide`/`gfield` sahip sayaçlarına düşmedi (sayaçlar 0) → GUIDE süreçlerine ait değil. Sahibi ölçülmedi (<USER>/root/sistem).

## Bulgu: proton0 adresi ICE adayı olarak kullanıldı
`pcap-proton0-candidate-checks.txt`: Pi istemcisi 3 P2P aktarımında **kaynak 10.2.0.2 (proton0)** ile Mac'in LAN adresine
STUN bağlantı denetimi gönderdi (toplam 7 paket, wlan0 üzerinden çıktı, yanıt yok). Seçili çift her seferinde
192.0.2.168 ↔ 192.0.2.190 oldu ve hedef LAN içinde olduğu için `client_ext` sayacı 0 kaldı; ancak proton0 adayı
toplama aşamasında dışlanmadı (`is_tunnel_interface` önek listesinde `proton` yok; politika süzgeci yalnız seçili çifte/uzak adaylara
uygulanıyor gibi). Düzeltme önerisi (guide-client sahibine): yerel adayları da politika CIDR'ine göre süz ve/veya arayüz adı
yerine "varsayılan rota dışı / point-to-point" ölçütü kullan. Mac tarafında utun* adayları yakalanmadı (Mac'te pcap yok) → doğrulanmadı.

Temizlik: tablo silindi (`nft delete table inet guide_field`), `gfield` kullanıcısı ve ev dizini silindi, pcap silindi
(yalnız kurum dışı satırlar `pcap-nonlan-packets.txt.gz` olarak saklandı), tcpdump paketi kurulu bırakıldı.
