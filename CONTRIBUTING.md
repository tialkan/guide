# Katkı rehberi

Katkılarınız için teşekkürler. GUIDE bir araştırma prototipidir; büyük değişikliklerden önce
bir issue açıp yaklaşımı konuşmanızı öneririz.

1. Depoyu çatallayın ve bir dal açın.
2. Değişiklikten önce ve sonra şunları çalıştırın:
   ```sh
   cargo fmt --all --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
3. Güvenlik ya da kriptografi davranışını değiştiriyorsanız ilgili ADR'yi (`docs/adr/`) ve
   `docs/security/findings.md` dosyasını güncelleyin.
4. Commit ve PR açıklamalarında neyi neden değiştirdiğinizi yazın.

Katkılar, projenin lisansı olan EUPL-1.2 kapsamında kabul edilir. Gerçek kişisel veri,
parola, anahtar ya da kurum içi adres içeren dosya göndermeyin. Güvenlik açıkları için
`SECURITY.md` dosyasına bakın.

## Sürüm kuralı

Yayımlanan dosya değişmez. Bir pakette hata bulunursa aynı adla yenisi yüklenmez; düzeltme yeni yama
numarasıyla çıkar ve eski sürümün notuna yeni sürüm önerisi yazılır. Çerçeve ve bağımlılık yükseltme
kuralı ADR 0001'dedir.
