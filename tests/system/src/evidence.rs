//! Evidence written under `artifacts/runs/<runId>/` (kılavuz bölüm 10).

use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Value, json};

use crate::util::{now_rfc3339, sha256_file, shasum_tool};
use crate::{Ctx, R};

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: String,
    pub expected: String,
    pub actual: String,
    pub pass: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileProof {
    pub label: String,
    pub source_sha256: String,
    pub output_sha256: String,
    pub source_shasum_tool: String,
    pub output_shasum_tool: String,
    pub size: u64,
    pub equal: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub enum Status {
    #[serde(rename = "GEÇTİ")]
    Pass,
    #[serde(rename = "BAŞARISIZ")]
    Fail,
    #[serde(rename = "ÇALIŞTIRILAMADI")]
    NotRun,
    /// Every check passed, but part of the case could not be observed here (reason in `partial`).
    #[serde(rename = "KISMİ")]
    Partial,
}

#[derive(Debug, Clone, Serialize)]
pub struct CaseReport {
    pub case: String,
    pub title: String,
    pub status: Status,
    pub started_at: String,
    pub ended_at: String,
    pub checks: Vec<Check>,
    pub files: Vec<FileProof>,
    pub steps: Vec<String>,
    pub notes: Vec<String>,
    pub error: Option<String>,
    pub environment: Value,
    /// Why the case is only partly covered (set → status KISMİ when all checks pass).
    pub partial: Option<String>,
    #[serde(skip)]
    pub dir: PathBuf,
}

impl CaseReport {
    pub fn new(case: &str, title: &str) -> Self {
        Self {
            case: case.into(),
            title: title.into(),
            status: Status::Fail,
            started_at: now_rfc3339(),
            ended_at: String::new(),
            checks: vec![],
            files: vec![],
            steps: vec![],
            notes: vec![],
            error: None,
            environment: Value::Null,
            partial: None,
            dir: PathBuf::new(),
        }
    }

    pub fn check(&mut self, name: &str, expected: impl ToString, actual: impl ToString, pass: bool) -> bool {
        self.checks.push(Check {
            name: name.into(),
            expected: expected.to_string(),
            actual: actual.to_string(),
            pass,
        });
        pass
    }

    pub fn eq<T: PartialEq + std::fmt::Debug>(&mut self, name: &str, expected: T, actual: T) -> bool {
        let pass = expected == actual;
        self.check(name, format!("{expected:?}"), format!("{actual:?}"), pass)
    }

    /// Source/output SHA-256 computed here and independently with `/usr/bin/shasum -a 256`.
    pub fn file_proof(&mut self, label: &str, src: &Path, out: &Path) -> R<bool> {
        let p = FileProof {
            label: label.into(),
            source_sha256: sha256_file(src)?,
            output_sha256: sha256_file(out)?,
            source_shasum_tool: shasum_tool(src)?,
            output_shasum_tool: shasum_tool(out)?,
            size: std::fs::metadata(out).ctx("boyut")?.len(),
            equal: false,
        };
        let equal = p.source_sha256 == p.output_sha256
            && p.source_sha256 == p.source_shasum_tool
            && p.output_sha256 == p.output_shasum_tool;
        self.files.push(FileProof { equal, ..p });
        self.check(
            &format!("{label}: SHA-256 kaynak = çıktı (Rust ve shasum)"),
            "eşit",
            if equal { "eşit" } else { "FARKLI" },
            equal,
        );
        Ok(equal)
    }

    pub fn finish(&mut self, result: R<()>) {
        self.ended_at = now_rfc3339();
        match result {
            Ok(()) => {
                let all = !self.checks.is_empty() && self.checks.iter().all(|c| c.pass);
                self.status = match (all, &self.partial) {
                    (false, _) => Status::Fail,
                    (true, Some(_)) => Status::Partial,
                    (true, None) => Status::Pass,
                };
            }
            Err(e) => {
                self.error = Some(e);
                self.status = Status::Fail;
            }
        }
    }
}

pub struct Run {
    pub id: String,
    pub dir: PathBuf,
    pub command: String,
    pub started_at: String,
    pub tree: (String, usize),
    pub reports: Vec<CaseReport>,
    pub exit_code: Option<i32>,
}

impl Run {
    pub fn new(label: &str, command: String) -> R<Self> {
        let root = crate::workspace_root();
        let id = format!("{}-{label}-{}", crate::util::stamp(), std::process::id());
        let dir = root.join("artifacts/runs").join(&id);
        std::fs::create_dir_all(&dir).ctx("artifacts")?;
        Ok(Self {
            id,
            dir,
            command,
            started_at: now_rfc3339(),
            tree: crate::util::tree_digest(&root)?,
            reports: vec![],
            exit_code: None,
        })
    }

    pub fn case_dir(&self, case: &str) -> PathBuf {
        let d = self.dir.join(case);
        let _ = std::fs::create_dir_all(&d);
        d
    }

    pub fn add(&mut self, r: CaseReport) -> R<()> {
        let d = self.case_dir(&r.case);
        std::fs::write(d.join("result.json"), serde_json::to_vec_pretty(&r).unwrap()).ctx("result.json")?;
        self.reports.push(r);
        self.write()
    }

    pub fn write(&self) -> R<()> {
        let env = environment();
        let results = json!({
            "runId": self.id,
            "command": self.command,
            "startedAt": self.started_at,
            "endedAt": now_rfc3339(),
            "treeDigest": {"algorithm": "sha256 over sorted path+sha256 of src, crates, tests, database, resources, public, ops, Cargo.*, build.rs", "value": self.tree.0, "files": self.tree.1},
            "environment": env,
            "exitCode": self.exit_code,
            "summary": {
                "pass": self.reports.iter().filter(|r| r.status == Status::Pass).count(),
                "fail": self.reports.iter().filter(|r| r.status == Status::Fail).count(),
                "notRun": self.reports.iter().filter(|r| r.status == Status::NotRun).count(),
                "partial": self.reports.iter().filter(|r| r.status == Status::Partial).count(),
            },
            "results": self.reports.iter().map(|r| json!({
                "case": r.case, "title": r.title, "status": r.status, "error": r.error, "partial": r.partial,
                "checks": r.checks.len(), "failedChecks": r.checks.iter().filter(|c| !c.pass).map(|c| &c.name).collect::<Vec<_>>(),
                "detail": format!("{}/result.json", r.case),
            })).collect::<Vec<_>>(),
        });
        std::fs::write(
            self.dir.join("results.json"),
            serde_json::to_vec_pretty(&results).unwrap(),
        )
        .ctx("results.json")?;
        std::fs::write(self.dir.join("summary.txt"), self.summary()).ctx("summary")
    }

    pub fn summary(&self) -> String {
        let mut s = format!(
            "GUIDE kabul koşusu {}\nkomut: {}\nağaç özeti: {} ({} dosya)\n\n",
            self.id, self.command, self.tree.0, self.tree.1
        );
        for r in &self.reports {
            let st = serde_json::to_value(&r.status).unwrap();
            s += &format!("{:<6} {:<16} {}\n", r.case, st.as_str().unwrap_or(""), r.title);
            for c in r.checks.iter().filter(|c| !c.pass) {
                s += &format!(
                    "        ✗ {} — beklenen: {} | gerçekleşen: {}\n",
                    c.name, c.expected, c.actual
                );
            }
            if let Some(e) = &r.error {
                s += &format!("        hata: {e}\n");
            }
            if let Some(p) = &r.partial {
                s += &format!("        kısmi: {p}\n");
            }
        }
        s
    }
}

pub fn environment() -> Value {
    let cmd = |c: &str, a: &[&str]| {
        std::process::Command::new(c)
            .args(a)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default()
    };
    json!({
        "os": cmd("/usr/bin/sw_vers", &["-productVersion"]),
        "kernel": cmd("/usr/bin/uname", &["-srm"]),
        "rustc": cmd("rustc", &["--version"]),
        "host": "127.0.0.1 (loopback)",
    })
}
