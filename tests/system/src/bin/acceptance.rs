//! `cargo run -p guide-system --bin acceptance -- --suite local | --case T06 [--case T03 ...] [--report]`
//! `compat --old-edge .. --old-client .. --new-client ..` and `load --clients 50 --seconds 120` are
//! separate runs (.github/workflows/uyum.yml), not part of the suite.
//! `--report [<runDir>]` alone prints the latest (or given) run summary and results.json path.

use guide_system::cases::{ALL, run_case};
use guide_system::evidence::{Run, Status};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    if args.first().map(String::as_str) == Some("agent") {
        std::process::exit(rt.block_on(guide_system::agent::main(&args[1..])));
    }
    match args.first().map(String::as_str) {
        Some("compat") => std::process::exit(rt.block_on(guide_system::compat::main(&args[1..]))),
        Some("load") => std::process::exit(rt.block_on(guide_system::load::main(&args[1..]))),
        _ => {}
    }
    let mut cases: Vec<String> = vec![];
    let mut report = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--suite" => match it.next().map(String::as_str) {
                Some("local") => cases.extend(ALL.iter().map(|s| s.to_string())),
                other => die(&format!("bilinmeyen paket {other:?} (yalnız: local)")),
            },
            "--case" => cases.push(
                it.next()
                    .cloned()
                    .unwrap_or_else(|| die("--case değeri yok"))
                    .to_uppercase(),
            ),
            "--report" => report = true,
            _ => die(&format!("bilinmeyen argüman {a}")),
        }
    }
    if cases.is_empty() {
        if report {
            return print_latest();
        }
        die("kullanım: acceptance --suite local | --case T06 [--report]");
    }
    for c in &cases {
        if !ALL.contains(&c.as_str()) {
            die(&format!("bilinmeyen test {c}; bilinenler: {ALL:?}"));
        }
    }
    let label = if cases.len() == 1 {
        cases[0].clone()
    } else {
        "local".into()
    };
    let cmd = format!("acceptance {}", args.join(" "));
    let exe = std::env::current_exe().expect("exe");
    let mut run = Run::new(&label, cmd).unwrap_or_else(|e| die(&e));
    let mut failed = false;
    for c in &cases {
        eprintln!("== {c} başlıyor");
        match rt.block_on(run_case(&mut run, c, &exe)) {
            Ok(st) => {
                eprintln!("== {c}: {st:?}");
                failed |= st == Status::Fail;
            }
            Err(e) => {
                eprintln!("== {c}: kanıt yazılamadı: {e}");
                failed = true;
            }
        }
    }
    run.exit_code = Some(if failed { 1 } else { 0 });
    let _ = run.write();
    print!("{}", run.summary());
    println!("\nresults.json: {}", run.dir.join("results.json").display());
    std::process::exit(if failed { 1 } else { 0 });
}

fn print_latest() {
    let dir = guide_system::workspace_root().join("artifacts/runs");
    let mut runs: Vec<_> = std::fs::read_dir(&dir)
        .map(|r| r.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    runs.sort();
    let Some(last) = runs.last() else { die("koşu yok") };
    print!(
        "{}",
        std::fs::read_to_string(last.join("summary.txt")).unwrap_or_default()
    );
    println!("\nresults.json: {}", last.join("results.json").display());
}

fn die(m: &str) -> ! {
    eprintln!("{m}");
    std::process::exit(2)
}
