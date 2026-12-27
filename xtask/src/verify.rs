//! `cargo xtask verify:release --scope local|full` (kılavuz 12). Reads evidence, never re-runs
//! tests: the latest local acceptance run, artifacts/tests/*.json from `cargo xtask test:*`, the
//! latest bench runs and dist/ (MANIFEST.json + SHA256SUMS). Every evidence item is compared with
//! the current source tree digest. Layers are reported separately (geçti / kısmi / başarısız /
//! çalıştırılamadı); one layer never closes another.

use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

use crate::util::*;

/// KISMİ results accepted for the *local prototype* layer only, because the missing part is by
/// definition the target-platform layer (section 12: "T12'nin yerel bölümü"). Shown explicitly.
const LOCAL_ACCEPTED_PARTIAL: [(&str, &str); 3] = [("T04", "loopback"), ("T05B", "loopback"), ("T12", "YEREL PROVA")];

/// Partial on a developer machine or CI runner by definition: T13's packet capture needs root and
/// ran on the Pi. Accepted by `verify:acceptance` (weekly CI), not by `verify:release`.
const CI_ACCEPTED_PARTIAL: [(&str, &str); 1] = [("T13", "root/pcap yok")];

const LOCAL_CASES: [&str; 21] = [
    "T01", "T02", "T03", "T04", "T05", "T05B", "T06", "T07", "T08", "T09", "T10", "T11", "T12", "T13", "M01", "M02",
    "M03", "M04", "M05", "M06", "D01",
];

/// Cases that neither passed nor are partial for an accepted, listed reason.
fn unexpected_cases(results: &Value) -> Vec<String> {
    LOCAL_CASES
        .iter()
        .filter_map(|case| match case_status(results, case) {
            Some((s, _)) if s == "GEÇTİ" => None,
            Some((s, partial))
                if s == "KISMİ"
                    && LOCAL_ACCEPTED_PARTIAL
                        .iter()
                        .chain(&CI_ACCEPTED_PARTIAL)
                        .any(|(c, key)| c == case && partial.contains(key)) =>
            {
                None
            }
            Some((s, partial)) => Some(format!("{case} {s} {partial}")),
            None => Some(format!("{case} koşuda yok")),
        })
        .collect()
}

/// `verify:acceptance`: the latest local suite run has no failure, gap or unlisted partial.
pub fn acceptance() -> R<()> {
    let Some((run, results)) = latest_run(|n| n.contains("-local-"), "results.json") else {
        return fail(1, "yerel kabul koşusu yok (cargo xtask acceptance --suite local)");
    };
    let bad = unexpected_cases(&results);
    if results["exitCode"].is_null() || !bad.is_empty() {
        return fail(
            1,
            format!("{run}: beklenmeyen sonuç ya da bitmemiş koşu\n  {}", bad.join("\n  ")),
        );
    }
    println!("{run}: {} durum, beklenmeyen sonuç yok", LOCAL_CASES.len());
    Ok(())
}

struct Layer {
    name: &'static str,
    reasons: Vec<String>,
    notes: Vec<String>,
    not_run: bool,
    /// Passed only with explicitly accepted partial cases (shown as "kısmi").
    partial: bool,
}

impl Layer {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            reasons: vec![],
            notes: vec![],
            not_run: false,
            partial: false,
        }
    }
    fn status(&self) -> &'static str {
        if self.reasons.is_empty() && self.partial {
            "kısmi"
        } else if self.reasons.is_empty() {
            "geçti"
        } else if self.not_run {
            "çalıştırılamadı"
        } else {
            "başarısız"
        }
    }
}

fn latest_run(filter: impl Fn(&str) -> bool, file: &str) -> Option<(String, Value)> {
    latest_run_where(filter, file, |_| true)
}

fn latest_run_where(
    filter: impl Fn(&str) -> bool,
    file: &str,
    accept: impl Fn(&Value) -> bool,
) -> Option<(String, Value)> {
    let dir = root().join("artifacts/runs");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| filter(n))
        .collect();
    names.sort();
    names.into_iter().rev().find_map(|n| {
        read_json(&dir.join(&n).join(file))
            .filter(|v| accept(v))
            .map(|v| (n, v))
    })
}

fn case_status(results: &Value, case: &str) -> Option<(String, String)> {
    results["results"]
        .as_array()?
        .iter()
        .find(|r| r["case"] == case)
        .map(|r| {
            (
                r["status"].as_str().unwrap_or("").to_owned(),
                r["partial"].as_str().unwrap_or("").to_owned(),
            )
        })
}

pub fn run(args: &[String]) -> R<()> {
    let scope = match args {
        [f, s] if f == "--scope" && (s == "local" || s == "full") => s.clone(),
        [] => "full".into(),
        _ => return fail(2, "kullanım: cargo xtask verify:release --scope local|full"),
    };
    let (tree, _) = tree_digest()?;
    let mut local = Layer::new("Yerel prototip");
    let mut target = Layer::new("Hedef platformlar");
    let mut research = Layer::new("Araştırma");
    let mut pilot = Layer::new("Kurum pilotu");

    // --- acceptance (latest full local suite)
    // Latest *finished* full local suite (an interrupted or single-case run has no exit code or
    // fewer cases and is skipped, and reported).
    let acc = latest_run_where(
        |n| n.contains("-local-"),
        "results.json",
        |v| v["command"].as_str().is_some_and(|c| c.contains("--suite local")) && !v["exitCode"].is_null(),
    );
    if let Some((run, _)) = latest_run(|n| n.contains("-local-"), "results.json")
        && acc.as_ref().is_none_or(|(a, _)| *a != run)
    {
        local.notes.push(format!(
            "daha yeni ama bitmemiş/tek durumlu koşu atlandı: artifacts/runs/{run}"
        ));
    }
    match &acc {
        None => local
            .reasons
            .push("yerel kabul koşusu yok (cargo xtask test:e2e)".into()),
        Some((run, v)) => {
            local.notes.push(format!("kabul koşusu artifacts/runs/{run}"));
            if v["treeDigest"]["value"].as_str() != Some(tree.as_str()) {
                local.reasons.push(format!(
                    "kabul kanıtı eski kaynaktan (koşu {}, şimdi {}) — yeniden: cargo xtask test:e2e",
                    &v["treeDigest"]["value"].as_str().unwrap_or("?")
                        [..12.min(v["treeDigest"]["value"].as_str().unwrap_or("?").len())],
                    &tree[..12]
                ));
            }
            for case in LOCAL_CASES {
                match case_status(v, case) {
                    Some((s, _)) if s == "GEÇTİ" => {}
                    Some((s, partial)) if s == "KISMİ" => {
                        if let Some((_, key)) = LOCAL_ACCEPTED_PARTIAL
                            .iter()
                            .find(|(c, k)| *c == case && partial.contains(k))
                        {
                            local.partial = true;
                            local
                                .notes
                                .push(format!("{case} KISMİ yerel kapsamda kabul ({key}): {partial}"));
                            target.reasons.push(format!("{case} hedef bölümü yok: {partial}"));
                        } else {
                            local.reasons.push(format!("{case} KISMİ: {partial}"));
                        }
                    }
                    Some((s, _)) => local.reasons.push(format!("{case} {s}")),
                    None => local.reasons.push(format!("{case} koşuda yok")),
                }
            }
        }
    }

    // --- test commands evidence
    for t in ["test-unit", "test-contracts", "test-integration", "test-controls"] {
        match read_json(&root().join(format!("artifacts/tests/{t}.json"))) {
            None => local
                .reasons
                .push(format!("{t} kanıtı yok (cargo xtask {})", t.replacen('-', ":", 1))),
            Some(v) if v["exitCode"] != 0 => local
                .reasons
                .push(format!("{t} başarısız ({})", v["endedAt"].as_str().unwrap_or(""))),
            Some(v) if v["treeDigest"].as_str() != Some(tree.as_str()) => {
                local.reasons.push(format!("{t} kanıtı eski kaynaktan"))
            }
            Some(_) => local.notes.push(format!("{t} geçti (güncel kaynak)")),
        }
    }

    // --- bench smoke
    match latest_run(|n| n.contains("-bench-smoke-"), "summary.json") {
        Some((run, v)) if v["status"] == "GEÇTİ" => {
            local.notes.push(format!("bench smoke geçti: artifacts/runs/{run}"));
            if v["treeDigest"].as_str() != Some(tree.as_str()) {
                local
                    .notes
                    .push("bench smoke eski kaynaktan (bilgi; zorunlu değil)".into());
            }
        }
        Some((run, v)) => local.reasons.push(format!(
            "bench smoke {} (artifacts/runs/{run})",
            v["status"].as_str().unwrap_or("?")
        )),
        None => local
            .reasons
            .push("bench smoke yok (cargo xtask bench --profile smoke)".into()),
    }

    // --- dist
    let d = dist();
    let manifest = read_json(&d.join("MANIFEST.json"));
    if manifest.is_none() {
        local
            .reasons
            .push("dist/MANIFEST.json yok (cargo xtask package:edge / package:desktop)".into());
    } else {
        let ok = Command::new("shasum")
            .current_dir(&d)
            .args(["-a", "256", "-c", "--quiet", "SHA256SUMS"])
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            local.reasons.push("dist/SHA256SUMS doğrulanamadı".into());
        }
        for dir in ["LICENSES", "SBOM"] {
            if !d.join(dir).is_dir() {
                local.reasons.push(format!("dist/{dir} yok"));
            }
        }
    }
    let arts: Vec<Value> = manifest
        .as_ref()
        .and_then(|m| m["artifacts"].as_array().cloned())
        .unwrap_or_default();
    let find = |needle: &str| {
        arts.iter()
            .find(|a| a["file"].as_str().is_some_and(|f| f.contains(needle)))
            .cloned()
    };
    let v = version();
    let check_pkg = |layer: &mut Layer, label: &str, needle: &str| match find(needle) {
        None => layer.reasons.push(format!("paket yok: {label} ({needle})")),
        Some(a) => {
            let f = a["file"].as_str().unwrap_or("");
            if !d.join(f).exists() {
                layer.reasons.push(format!("{f} MANIFEST'te var ama dosya yok"));
            } else if a["treeDigestAtBuild"].as_str() != Some(tree.as_str()) {
                layer
                    .reasons
                    .push(format!("{f} eski kaynaktan derlendi — yeniden paketleyin"));
            } else {
                layer
                    .notes
                    .push(format!("{f} ({})", a["signing"].as_str().unwrap_or("")));
            }
        }
    };
    check_pkg(&mut local, "Pi edge arm64", &format!("guide-edge_{v}_arm64.tar.gz"));
    check_pkg(&mut local, "macOS masaüstü", &format!("GUIDE_{v}_macos_arm64.zip"));
    for a in &arts {
        if let Some(f) = a["file"].as_str()
            && [".tar.gz", ".zip", ".deb", ".msi", ".apk"]
                .iter()
                .any(|e| f.ends_with(e))
            && d.join(f).exists()
            && let Err(e) = crate::pkg::audit_archive(&d.join(f))
        {
            let layer = if f.ends_with(".apk") { &mut target } else { &mut local };
            layer.reasons.push(e.msg);
        }
    }

    // --- target platforms
    check_pkg(&mut target, "edge amd64", &format!("guide-edge_{v}_amd64.tar.gz"));
    check_pkg(&mut target, "Linux .deb", &format!("guide-desktop_{v}_amd64.deb"));
    check_pkg(&mut target, "Linux tar.gz", &format!("GUIDE_{v}_linux_x86_64.tar.gz"));
    check_pkg(&mut target, "Windows zip", &format!("GUIDE_{v}_windows_x86_64.zip"));
    if !arts
        .iter()
        .any(|a| a["file"].as_str().is_some_and(|f| f.ends_with(".msi")))
    {
        target
            .reasons
            .push("Windows MSI yok (WiX bu makinede ÇALIŞTIRILAMADI)".into());
    }
    for a in &arts {
        let s = a["signing"].as_str().unwrap_or("");
        if s.contains("TEST") || s.contains("imzasız") || s.contains("ad-hoc") {
            target
                .reasons
                .push(format!("{}: {s}", a["file"].as_str().unwrap_or("")));
        }
    }
    let pi = root().join("artifacts/pi/evidence.json");
    match read_json(&pi) {
        Some(e) if e["status"] == "GEÇTİ" => target.notes.push("Pi 5 kanıtı: artifacts/pi/evidence.json".into()),
        _ => {
            target.reasons.push(
                "Pi 5 üzerinde kurulum/çalıştırma kanıtı yok (artifacts/pi/evidence.json) — ÇALIŞTIRILAMADI".into(),
            );
            target.not_run = true;
        }
    }
    if let Some((_, v)) = &acc {
        for case in ["T12", "T14"] {
            match case_status(v, case) {
                Some((s, _)) if s == "GEÇTİ" => {}
                Some((s, p)) => target.reasons.push(format!("{case} {s} {p}")),
                None => target
                    .reasons
                    .push(format!("{case} çalıştırılmadı (gerçek iki düğüm / hedef cihazlar)")),
            }
        }
    }
    // Desktop install/first-open/update/uninstall on each OS (section 9).
    if !root().join("artifacts/desktop/platform-tests.json").exists() {
        target.reasons.push(
            "üç platformda kur/aç/aktar/güncelle/kaldır kanıtı yok (artifacts/desktop/platform-tests.json)".into(),
        );
    }

    // --- research
    match latest_run(|n| n.contains("-bench-pi-full-"), "summary.json") {
        Some((run, v)) if v["status"] == "GEÇTİ" => research.notes.push(format!("pi-full: artifacts/runs/{run}")),
        Some((run, v)) => {
            research.reasons.push(format!(
                "bench pi-full {}: {} (artifacts/runs/{run})",
                v["status"].as_str().unwrap_or("?"),
                v["reason"].as_str().unwrap_or("")
            ));
            research.not_run = true;
        }
        None => {
            research.reasons.push("bench pi-full yok".into());
            research.not_run = true;
        }
    }
    for case in ["T16", "T17", "T18", "T19"] {
        let st = acc.as_ref().and_then(|(_, v)| case_status(v, case));
        if !matches!(&st, Some((s, _)) if s == "GEÇTİ") {
            research.reasons.push(format!(
                "{case} {}",
                st.map(|s| s.0).unwrap_or_else(|| "çalıştırılamadı (ölçüm yok)".into())
            ));
            research.not_run = true;
        }
    }

    // --- pilot
    let t15 = acc.as_ref().and_then(|(_, v)| case_status(v, "T15"));
    if !matches!(&t15, Some((s, _)) if s == "GEÇTİ") {
        pilot
            .reasons
            .push("T15 çalıştırılamadı; kurum yetkisi ve işletim incelemesi kaydı yok".into());
        pilot.not_run = true;
    }
    if Path::new(&root().join("docs/security/findings.md")).exists() {
        pilot.notes.push("açık bulgular: docs/security/findings.md".into());
    }

    let layers = [&local, &target, &research, &pilot];
    println!(
        "GUIDE verify:release --scope {scope} — sürüm {v}, ağaç {}…, {}",
        &tree[..16],
        now_rfc3339()
    );
    for l in layers {
        println!("\n{:<20} {}", l.name, l.status().to_uppercase());
        for r in &l.reasons {
            println!("  ✗ {r}");
        }
        for n in &l.notes {
            println!("  · {n}");
        }
    }
    let report = json!({"scope": scope, "at": now_rfc3339(), "version": v, "treeDigest": tree,
        "layers": layers.iter().map(|l| json!({"layer": l.name, "status": l.status(), "reasons": l.reasons, "notes": l.notes})).collect::<Vec<_>>()});
    write(
        &root().join(format!("artifacts/release/verify-{scope}.json")),
        serde_json::to_string_pretty(&report).unwrap(),
    )?;
    println!("\nkanıt: artifacts/release/verify-{scope}.json");
    let failed: Vec<&str> = if scope == "local" {
        if local.reasons.is_empty() {
            vec![]
        } else {
            vec![local.name]
        }
    } else {
        layers
            .iter()
            .filter(|l| !l.reasons.is_empty())
            .map(|l| l.name)
            .collect()
    };
    if failed.is_empty() {
        println!("SONUÇ: {scope} kapsamı GEÇTİ");
        Ok(())
    } else {
        fail(1, format!("{scope} kapsamı geçmedi: {}", failed.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listed_partials_are_accepted() {
        let run = |change: Option<(&str, &str, &str)>| {
            let results: Vec<Value> = LOCAL_CASES
                .iter()
                .map(|case| {
                    let (status, partial) = match change {
                        Some((c, s, p)) if c == *case => (s, p),
                        _ if *case == "T13" => ("KISMİ", "root/pcap yok: gözlenmedi"),
                        _ if *case == "T04" => ("KISMİ", "aynı makinede loopback"),
                        _ => ("GEÇTİ", ""),
                    };
                    json!({"case": case, "status": status, "partial": partial})
                })
                .collect();
            unexpected_cases(&json!({"results": results}))
        };
        assert!(run(None).is_empty());
        assert_eq!(run(Some(("T10", "KISMİ", "yeni eksik"))).len(), 1);
        assert_eq!(run(Some(("T04", "KISMİ", "başka neden"))).len(), 1);
        assert_eq!(run(Some(("T10", "BAŞARISIZ", ""))).len(), 1);
        assert_eq!(unexpected_cases(&json!({"results": []})).len(), LOCAL_CASES.len());
    }
}
