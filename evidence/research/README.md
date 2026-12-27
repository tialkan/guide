# Araştırma ölçümlerinin maskeli verisi

**Durum: hazır, yayımlanmadı.** Yayımlama kararı proje sahibinindir. Karara kadar bu klasördeki veri
dosyaları `.gitignore` ile depo dışında tutulur; depoda yalnız bu açıklama ve üreten kod vardır.

## İçerik

| Yol | Dosyalar | Dayandığı sonuç |
|---|---|---|
| `20261217T025132Z-bench-remote-82670/` | `summary.json`, `runs.csv`, `transfers.csv`, `probes.csv`, `recomputed.json` | H2 yüzdeleri, H3'ün on hücresi |
| `20261217T041634Z-bench-remote-90876/` | aynı | 10 MB × 25 P2P ve 1 GB × 1 P2P |
| `t17/` | `summary.json` | H1 sayıları |

`summary.json` kayıtlı özettir ve değiştirilmez. `recomputed.json` aynı CSV'lerden sonradan
hesaplanan ek değerleri taşır: tekrar bazlı API p95 ve toplam iş yükündeki azalma.

Burada olmayanlar: `environment.json` ve `report.md` (makine, yol ve ağ ayrıntısı taşır), 1 saniyelik
`samples_raw.csv`, ölçüm planı ve soak kayıtları.

## Üretme

```sh
R=artifacts/runs
cargo run --locked -p guide-field --bin field -- evidence \
  --bench $R/20261217T025132Z-bench-remote-82670,$R/20261217T041634Z-bench-remote-90876 \
  --t17 $R/20261217T021703Z-field-pi5/T17-field/summary.json --out evidence/research
```

Komut hiçbir şey yazmadan önce iki denetim yapar. Maskelenen metinde kullanıcı adı, makine adı, ev
dizini ya da geçici dizin yolu veya `192.0.2.x` dışında bir IP adresi kalırsa durur. Maskeli
CSV'lerden yeniden hesaplanan H2 yüzdeleri kayıtlı özetle aynı değilse yine durur.

`transfers.csv` içindeki `bu01`…`bu51` adları ölçüm için açılan sanal kullanıcılardır.
