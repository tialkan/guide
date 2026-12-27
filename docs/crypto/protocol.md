# GUIDE kripto protokolü — sürüm 1

Uygulama: `crates/guide-crypto` (A3). Tipler: `crates/guide-contracts`. Algoritma yazılmamıştır; RustCrypto crate'leri kullanılır: `aes-gcm 0.11`, `rsa 0.10`, `ed25519-dalek 3`, `sha2 0.11`, `serde_json_canonicalizer 0.4` (RFC 8785), `getrandom 0.4`, `zeroize`.

## 1. Genel kurallar

| Konu | Kural |
|---|---|
| İkili alanlar | Dolgusuz base64url (`=` ve kanonik olmayan son bitler reddedilir) |
| Özet | SHA-256 |
| Kanonik JSON | RFC 8785 JCS, UTF-8. Tüm sayılar işaretsiz tamsayı |
| JSON alan adları | camelCase (contracts serde), bilinmeyen alan reddedilir |
| İmza | Ed25519, `verify_strict` |
| Sarma | RSA-3072, OAEP, SHA-256, MGF1-SHA-256, boş etiket |
| Kayıt şifreleme | AES-256-GCM, 12 bayt nonce, 16 bayt etiket |
| Parça boyutu | 1 MiB (`CHUNK_SIZE`); en büyük dosya 1 000 000 000 bayt (954 parça) |
| Zarf / tanım sınırı | 256 KiB (`MAX_ENVELOPE_BYTES`) |

## 2. Cihaz anahtarları

- İmza: Ed25519. Açık anahtar = 32 ham bayt, base64url.
- Sarma: ayrı RSA-3072. Açık anahtar = SPKI DER, base64url. 3072 dışı boyut reddedilir.
- Parmak izi = `b64(SHA-256(signPub32 || wrapSpkiDer))`.
- Özel anahtar paketi (`to_pkcs8_bundle`): `0x01 || u32be(n1) || Ed25519 PKCS#8 DER || u32be(n2) || RSA PKCS#8 DER`. `Zeroizing` içinde döner; yalnız işletim sisteminin korumalı deposunda saklanır.
- Kayıt sınaması: imzalanan bayt `UTF8(JCS({kind:"guide.enroll.v1",challenge,certFingerprint}))`. CSR ile kayıtta cihazın henüz sertifikası yoktur; `certFingerprint` alanına CSR'nin parmak izi konur.
- Yenileme kurtarma (ADR 0008): imzalanan bayt JCS değil, düz metindir: `UTF8("guide.renewal-recover.v1\n" + deviceId + "\n" + csrFingerprint)`.

## 3. Başlık (`header`)

| Alan | Tip | Kural |
|---|---|---|
| protocol | u32 | `1` |
| transferId | UUID | edge verir |
| senderUserId, senderDeviceId | UUID | gönderen ≠ alıcı cihaz |
| senderKeyVersion | u32 | |
| recipientUserId, recipientDeviceId | UUID | |
| recipientKeyVersion | u32 | |
| sizeBytes | u64 | ≤ 1 000 000 000 |
| chunkCount | u64 | `ceil(sizeBytes / 1 MiB)`, boş dosyada 0 |
| expiresAt | string | RFC 3339 UTC |
| noncePrefix | b64 | tam 8 rastgele bayt (`random_nonce_prefix()`) |

## 4. Kayıt şifreleme

- DEK: aktarım başına 32 bayt OS rastgelesi. Bir DEK ile bir kez şifreleme yapılır; yeniden deneme aynı şifreli baytları kullanır.
- Nonce: `noncePrefix(8) || u32be(index)`. Gizli tanım index 0, parçalar 1..n.
- AAD: `UTF8(JCS({header, index, plainLength}))`.
- Çıktı: `ciphertext || tag(16)`. `cipher_len(p) = p + 16`.
- Tanımın açık uzunluğu = şifreli uzunluk − 16.

## 5. Gizli tanım (`Manifest`, kayıt 0)

| Alan | Açıklama |
|---|---|
| fileName | `safe_file_name` geçen temel ad (≤ 255 bayt) |
| plainHashes | her açık parçanın SHA-256'sı, 1..n |
| fileHash | tüm açık dosyanın SHA-256'sı (boş dosyada SHA-256("")) |

Şifrelenen bayt `JCS(Manifest)`'tir. Alıcı JSON'un kanonik olduğunu da denetler.

## 6. Zarf

```
body         = {header, wrappedKey, sealedManifest, cipherHashes}
envelopeHash = b64(SHA-256(UTF8(JCS(body))))
signature    = Ed25519_sender(UTF8(JCS({kind:"guide.envelope.v1", envelopeHash})))
```

| Alan | Kural |
|---|---|
| wrappedKey | RSA-OAEP(DEK), 384 bayt |
| sealedManifest | > 16 bayt |
| cipherHashes | uzunluk = chunkCount, her biri 32 bayt; `SHA-256(ciphertext||tag)` |

`verify_envelope` denetimleri: serileştirilmiş boyut ≤ 256 KiB, protokol, boyut, chunkCount tutarlılığı, 8 baytlık önek, liste uzunluğu ve özet biçimi, wrappedKey uzunluğu, `envelopeHash == SHA-256(JCS(body))`, gönderen imzası. Edge ayrıca sahiplik, rezervasyonla başlık eşitliği, anahtar sürümleri, süre ve "aynı transfer için farklı zarf yok" kurallarını kendi durumuna göre denetler.

1 GB ölçümü (`envelope_limit_at_1gb` testi, 255 baytlık ad ile): tanım 44 226 B, zarf 104 061 B — sınırın yarısının altında.

Başka protokol sürümü ayrı bir hatadır (`CryptoError::UnsupportedVersion`): içeriğin bozuk olduğunu göstermez, istemci aktarımı reddetmez ve güncelleme ister. Sürüm, özet ve imzadan önce denetlenir. Kabul edilen tek sürüm 1'dir.

## 7. Alım sırası (`Opener`)

1. `verify_envelope`.
2. `recipientDeviceId == beklenen cihaz`.
3. DEK'i RSA-OAEP ile aç (körleme ile), 32 bayt değilse reddet.
4. Kayıt 0'ı aç; JSON şeması, kanoniklik, `plainHashes` uzunluğu, ad güvenliği.
5. Her parça sırayla: index = beklenen, uzunluk, şifreli özet, GCM etiketi, açık özet.
6. `finish`: tüm parçalar, toplam boyut, dosya özeti.

Herhangi bir hata: dosya yayımlanmaz, makbuz üretilmez, zayıf yola geçilmez. Parçalar sırayla açılır (akış özeti). Sürdürmede alıcı `Opener`'ı baştan kurup kayıtlı şifreli parçaları yeniden doğrulamalıdır.

## 8. Makbuz

`body = {kind:"guide.receipt.v1", transferId, envelopeHash, recipientDeviceId, savedAt, result:"saved"}`; imza = Ed25519_alıcı(`UTF8(JCS(body))`). `verify_receipt` kind, result, transfer, zarf özeti, cihaz ve imzayı denetler. Makbuz açık özet veya sarılı anahtar içermez.

## 9. Denetim zinciri

`h0 = 0^32`, `hn = SHA-256(h(n-1) || UTF8(JCS(event_n)))` — `audit_next_hash`.

## 10. Dosya adı (`safe_file_name`)

Reddedilir: boş, `.`/`..`, > 255 bayt, `/ \ : < > " | ? *`, kontrol karakterleri, baştaki boşluk, sondaki nokta/boşluk, Unicode yön geçersiz kılma karakterleri (U+202A–202E, U+2066–2069), Windows ayrılmış adları (CON, PRN, AUX, NUL, CONIN$, CONOUT$, COM0–9, LPT0–9, ¹²³ dahil; uzantılı biçimleri de). Diğer Unicode izinlidir. Bağlantı/symlink ve var olan dosya denetimi kaydı yapan istemcinin işidir.

## 11. Test vektörleri

`crates/guide-crypto/tests/vectors/`: `test_keys.json` (yalnız test anahtarları), `empty`, `one-byte`, `full-chunk`, `short-last` (sabit DEK, sabit önek, ChaCha20 tohumlu OAEP) ve `negative.json` (değiştirilmiş başlık — imzasız ve yeniden imzalı, yanlış cihaz kimliği, yanlış cihaz anahtarı, parça yer değiştirme — imzasız ve yeniden imzalı, sıra dışı index, bozuk etiket — iki biçim, yanlış imza, bozuk zarf özeti, değiştirilmiş cipher hash — iki biçim, dosya özeti uyuşmazlığı, yanlış index ile tanım, eksik parça). Mesajlar için `message-direct` (iki cihaz), `message-group` (üç cihaz, yanıt ve ekli aktarım) ve `message-negative` (11 bozuk ya da yabancı mesaj; her örnek mesajın kendisini taşır) vardır. `signatures.json` teslim makbuzunu ve kayıt sınaması imzasını tutar. Bu mesajlar v0.1.1 biçimindedir ve v0.1.1 koduyla da açılır. Testler dosyalarla bayt bayt eşitlik ister; yeniden üretim `GUIDE_REGEN_VECTORS=1 cargo test -p guide-crypto`.

İkinci bağımsız profil: `python3 docs/crypto/verify_vectors.py crates/guide-crypto/tests/vectors` (pyca/cryptography + OpenSSL). Açık metni yeniden üretir, her parçayı yeniden şifreleyip cipherHashes ile karşılaştırır, DEK'i OAEP ile açar, tanımı açar, zarf özeti ve imzayı doğrular. Mesajları her alıcının anahtarıyla açar, aynı baytları kendisi de üretir ve bozuk mesajların her birini dosyada yazan nedenle reddeder. Makbuz ve kayıt imzası da burada denetlenir.

## 12. Kalan riskler ve sınırlar

- Python doğrulayıcının JCS'si `json.dumps(sort_keys)` yaklaşımıdır; ASCII anahtarlar ve tamsayılar için RFC 8785 ile eşdeğerdir, genel değildir.
- Süre (`expiresAt`) ve anahtar sürümü denetimi bu crate'te yok; çağıran saat/dizinle yapmalıdır.
- RSA (`rsa` crate) geçmişte zamanlama yan kanalı bildirimi (Marvin) almıştır; çözme körleme ile yapılır, ancak sabit zamanlı garanti yoktur. Çözme yalnız yerel cihazda, imzası doğrulanmış zarf üzerinde yapılır; bu saldırı yüzeyini daraltır.
- Ed25519 imzaları inkâr edilemezlik için hukuki kanıt değildir; ele geçirilmiş cihaz anahtarı geçerli makbuz üretebilir.
- `DeviceKeys` bellekte anahtarları tutar; `ed25519-dalek` ve `rsa` drop sırasında sıfırlar, ancak işletim sistemi takas/çekirdek dökümü koruması platformun işidir.
- 1 GB gerçek akış testi (`stream_1gb`) debug'da yavaş olduğu için `#[ignore]`dur.
- Protokol bağımsız insan incelemesinden geçmemiştir.

## Ek: Mesaj protokolü `guide.message.v1` (ADR 0003)

| Alan | Kural |
|---|---|
| `header` | `protocol, messageId, conversationId, conversationVersion, senderUserId, senderDeviceId, senderKeyVersion, sentAt` |
| Anahtar | Mesaj başına 32 bayt rastgele; her alıcı cihaza RSA-OAEP(SHA-256, MGF1-SHA-256) ile sarılır |
| `recipients` | `deviceId` sırasına göre, tekil; `{deviceId, keyVersion, wrappedKey}` |
| Şifreleme | AES-256-GCM, 12 bayt rastgele `nonce`, AAD = UTF8(JCS(header)), açık metin = UTF8(JCS(MessagePlain)) ≤ 64 KiB |
| Özet ve imza | `messageHash = SHA-256(UTF8(JCS(body)))`; Ed25519 imzası UTF8(JCS({kind:"guide.message.v1",messageHash})) üzerinde |
| Sınır | Serileştirilmiş mühürlü mesaj ≤ 256 KiB |
| Metin | Boş metin yalnız ekli dosya varken kabul edilir; satır sonu ve sekme dışında denetim karakteri reddedilir |

API: `seal_message`, `verify_message` (edge, özel anahtarsız), `open_message`, `message_hash`, `message_signing_bytes`. Mesaj anahtarı başına tek şifreleme yapıldığından rastgele nonce güvenlidir.
