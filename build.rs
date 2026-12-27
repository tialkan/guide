use std::path::Path;

fn main() {
    println!("cargo::rerun-if-changed=database/migrations");
    println!("cargo::rerun-if-changed=database/schema");
    println!("cargo::rerun-if-changed=public");
    embed_public_assets();
    list_migrations();
}

/// Names of the migrations compiled in, for the `serve` start check (the framework keeps its own
/// list private).
fn list_migrations() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("database/migrations");
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "rs"))
        .map(|path| path.file_stem().unwrap().to_string_lossy().into_owned())
        .filter(|name| !name.starts_with('.'))
        .collect();
    names.sort();
    let target = Path::new(&std::env::var("OUT_DIR").unwrap()).join("migration_names.rs");
    std::fs::write(target, format!("&{names:?}")).unwrap();
}

/// Embed `public/` into the binary (ADR 0007), so `/assets/*` works whatever the working
/// directory or APP_BASE_PATH of the installed edge is.
fn embed_public_assets() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("public");
    let mut files = Vec::new();
    collect(&root, &root, &mut files);
    files.sort();
    let mut out = String::from("pub static FILES: &[(&str, &[u8])] = &[\n");
    for (relative, absolute) in files {
        out.push_str(&format!("    ({relative:?}, include_bytes!({absolute:?})),\n"));
    }
    out.push_str("];\n");
    let target = Path::new(&std::env::var("OUT_DIR").unwrap()).join("public_assets.rs");
    std::fs::write(target, out).unwrap();
}

fn collect(root: &Path, dir: &Path, files: &mut Vec<(String, String)>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(root, &path, files);
        } else if path.file_name().is_some_and(|n| !n.to_string_lossy().starts_with('.')) {
            println!("cargo::rerun-if-changed={}", path.display());
            let relative = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            files.push((relative, path.display().to_string()));
        }
    }
}
