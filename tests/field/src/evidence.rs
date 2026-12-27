//! `field evidence`: masked copies of the recorded research runs for evidence/research. Only the
//! listed files are copied. Nothing is written unless the masked text is free of machine names,
//! paths and addresses and the masked CSVs still give the H2 values of the recorded summary.
//!
//! field evidence --bench DIR[,DIR...] --t17 FILE --out DIR

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::{Ctx, R, arg, bench};

const BENCH_FILES: [&str; 4] = ["summary.json", "runs.csv", "transfers.csv", "probes.csv"];

fn ip_char(c: char) -> bool {
    c.is_ascii_hexdigit() || c == '.' || c == ':'
}

/// Address-like tokens. `HH:MM:SS` and decimals are not addresses.
fn addresses(s: &str) -> Vec<&str> {
    s.split(|c| !ip_char(c))
        .map(|t| t.trim_matches('.'))
        .map(|t| {
            // 192.0.2.1:8443
            match t.split_once(':') {
                Some((a, b)) if a.contains('.') && !b.contains(':') => a,
                _ => t,
            }
        })
        .filter(|t| t.parse::<std::net::IpAddr>().is_ok())
        .collect()
}

/// Private words of this machine; they are read at run time and never written to the repository.
fn local_words() -> Vec<String> {
    let host = std::process::Command::new("hostname")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    let short = host.split('.').next().unwrap_or_default().to_owned();
    [std::env::var("USER").unwrap_or_default(), host, short]
        .into_iter()
        .filter(|w| w.len() > 2)
        .collect()
}

fn mask(s: &str, words: &[String]) -> String {
    let mut s = s.to_owned();
    let mut ips: Vec<String> = addresses(&s).into_iter().map(str::to_owned).collect();
    // Longest first: 10.0.0.12 before 10.0.0.1.
    ips.sort_by_key(|x| std::cmp::Reverse(x.len()));
    ips.dedup();
    for ip in ips {
        let to = match ip.strip_prefix("192.168.").and_then(|r| r.split_once('.')) {
            Some((_, last)) => format!("192.0.2.{last}"),
            None if ip.starts_with("192.0.2.") => continue,
            None => "<IP>".into(),
        };
        s = s.replace(&ip, &to);
    }
    if let Ok(home) = std::env::var("HOME") {
        s = s.replace(&home, "<HOME>");
    }
    for w in words {
        for root in ["/Users/", "/home/"] {
            s = s.replace(&format!("{root}{w}"), "<HOME>");
        }
        s = s.replace(w.as_str(), "<USER>");
    }
    s
}

fn leaks(s: &str, words: &[String]) -> Vec<String> {
    let mut l: Vec<String> = addresses(s)
        .into_iter()
        .filter(|a| !a.starts_with("192.0.2."))
        .map(str::to_owned)
        .collect();
    for p in [
        "/Users/",
        "/home/",
        "/private/",
        "/tmp/",
        "/var/",
        "/root/",
        "C:\\",
        "@",
    ] {
        if s.contains(p) {
            l.push(p.to_owned());
        }
    }
    let low = s.to_lowercase();
    l.extend(words.iter().filter(|w| low.contains(&w.to_lowercase())).cloned());
    l
}

fn masked(from: &Path, words: &[String]) -> R<String> {
    let what = from.display().to_string();
    let s = mask(&std::fs::read_to_string(from).ctx(&what)?, words);
    match leaks(&s, words) {
        l if l.is_empty() => Ok(s),
        l => Err(format!("{what}: maskelemeden sonra kalan iz: {}", l.join(" "))),
    }
}

fn h2_values(summary: &Value) -> Vec<(String, String)> {
    summary["h2"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|h| {
            let pct = h["h2Percent"].as_f64().map(|p| format!("{p:.6}"));
            (h["condition"].to_string(), pct.unwrap_or_default())
        })
        .collect()
}

fn write(dir: &Path, files: &[(String, String)]) -> R<()> {
    std::fs::create_dir_all(dir).ctx("--out")?;
    for (name, s) in files {
        std::fs::write(dir.join(name), s).ctx(name)?;
    }
    Ok(())
}

pub fn run(args: &[String]) -> R<()> {
    let out = PathBuf::from(arg(args, "--out")?);
    let words = local_words();
    let mut done = vec![];
    for d in arg(args, "--bench")?.split(',').map(PathBuf::from) {
        let id = d.file_name().ok_or("--bench eksik")?.to_owned();
        let mut files = vec![];
        for f in BENCH_FILES {
            files.push((f.to_owned(), masked(&d.join(f), &words)?));
        }
        // Checked on a scratch copy: the published CSVs alone must be enough.
        let scratch = std::env::temp_dir().join(format!("guide-evidence-{}", std::process::id()));
        write(&scratch, &files)?;
        let again = bench::summary(&scratch);
        let _ = std::fs::remove_dir_all(&scratch);
        let again = again?;
        let recorded: Value = serde_json::from_str(&files[0].1).ctx("summary.json")?;
        if h2_values(&again) != h2_values(&recorded) {
            return Err(format!(
                "{}: maskeli CSV'ler kayıtlı H2 değerlerini vermiyor",
                d.display()
            ));
        }
        files.push((
            "recomputed.json".into(),
            serde_json::to_string_pretty(&serde_json::json!({
                "h2": again["h2"],
                "controlApiP95PerRepetition": again["cells"].as_object().into_iter().flatten()
                    .map(|(c, v)| (c.clone(), v["control_api_p95_per_repetition"].clone())).collect::<serde_json::Map<_, _>>(),
            }))
            .unwrap(),
        ));
        done.push((out.join(id), files));
    }
    let t17 = masked(Path::new(&arg(args, "--t17")?), &words)?;
    done.push((out.join("t17"), vec![("summary.json".into(), t17)]));
    for (dir, files) in &done {
        write(dir, files)?;
        println!("{}: {} dosya", dir.display(), files.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_paths_and_addresses_are_masked_and_measurements_kept() {
        let words = vec!["ayse".to_owned()];
        let raw = "1797475941985,367.14,true 2026-12-17T02:43:20Z 192.168.1.168:8443 10.2.0.2 \
                   fe80::1 /home/ayse/x ssh ayse@192.168.1.19 192.168.1.1";
        assert!(!leaks(raw, &words).is_empty());
        let m = mask(raw, &words);
        assert_eq!(
            m,
            "1797475941985,367.14,true 2026-12-17T02:43:20Z 192.0.2.168:8443 <IP> <IP> <HOME>/x ssh <USER>@192.0.2.19 192.0.2.1"
        );
        // user@host stays a leak: the file is refused, not published half masked.
        assert_eq!(leaks(&m, &words), ["@"]);
        assert!(leaks("2d441e29-a576-48e6-97cf-33f0b8f639e9,P2p,12:30:45,0.5", &words).is_empty());
    }

    #[test]
    fn a_file_with_a_foreign_path_is_refused() {
        let f = std::env::temp_dir().join(format!("guide-leak-{}", std::process::id()));
        std::fs::write(&f, "error,/home/baskasi/dosya\n").unwrap();
        let r = masked(&f, &[]);
        std::fs::remove_file(&f).unwrap();
        assert!(r.unwrap_err().contains("/home/"));
    }

    /// Every product cell of the comparison names a listed source or says "belirsiz".
    #[test]
    fn comparison_cells_are_sourced_or_unclear() {
        let doc = include_str!("../../../docs/research/karsilastirma.md");
        let section = |name: &str| {
            let body = doc.split(name).nth(1).unwrap();
            body.split("\n## ").next().unwrap().to_owned()
        };
        let rows = |s: &str| -> Vec<Vec<String>> {
            s.lines()
                .filter(|l| l.starts_with("| "))
                .skip(1)
                .map(|l| l.trim_matches('|').split('|').map(|c| c.trim().to_owned()).collect())
                .collect()
        };
        let sources = rows(&section("## Kaynaklar\n"));
        for s in &sources {
            assert!(
                s.len() == 3 && s[1].contains("](") && !s[2].is_empty(),
                "eksik kaynak: {s:?}"
            );
        }
        let table = rows(&section("## Tablo\n"));
        assert_eq!(table.len(), 9);
        for row in &table {
            assert_eq!(row.len(), 7, "{}", row[0]);
            for cell in &row[1..] {
                assert!(
                    cell.contains('[') || cell.contains("belirsiz"),
                    "{}: kaynaksız hücre: {cell}",
                    row[0]
                );
                for id in cell.split('[').skip(1).filter_map(|x| x.split(']').next()) {
                    assert!(sources.iter().any(|s| s[0] == id), "{}: {id} kaynaklarda yok", row[0]);
                }
            }
        }
    }
}
