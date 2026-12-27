//! GUIDE masaüstü (A6): `guide-desktop [--profile <ad>] [--offline-messages]`.
//! `--offline-messages` opens the local encrypted message copy read-only, without an edge.

// Without this Windows opens a console window next to the app.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod assets;
mod theme;
use guide_desktop::{logic, worker};

fn parse_profile(args: impl Iterator<Item = String>) -> Result<(String, bool), String> {
    let mut profile = "default".to_owned();
    let mut offline = false;
    let mut it = args;
    while let Some(a) = it.next() {
        match a.as_str() {
            "--profile" => profile = it.next().ok_or("--profile bir ad ister")?,
            s if s.starts_with("--profile=") => profile = s["--profile=".len()..].to_owned(),
            "--offline-messages" => offline = true,
            "-h" | "--help" => return Err("kullanım: guide-desktop [--profile <ad>] [--offline-messages]".into()),
            other => return Err(format!("bilinmeyen argüman: {other}")),
        }
    }
    guide_client::profile::validate_profile_name(&profile).map_err(|e| e.to_string())?;
    Ok((profile, offline))
}

/// The app cannot start. Windows has no console to read this from, so it gets a message box.
fn fail(why: &str) -> ! {
    eprintln!("{why}");
    #[cfg(windows)]
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("GUIDE başlatılamadı")
        .set_description(why)
        .show();
    std::process::exit(2)
}

fn main() {
    // Read the local offset before any other thread exists (time crate soundness rule).
    let offset = time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC);
    let (profile, offline) = match parse_profile(std::env::args().skip(1)) {
        Ok(p) => p,
        Err(e) => fail(&e),
    };
    let title = format!("GUIDE — {profile}");
    let mut viewport = eframe::egui::ViewportBuilder::default();
    if let Some(icon) = assets::app_icon() {
        viewport = viewport.with_icon(icon);
    }
    let opts = eframe::NativeOptions {
        viewport: viewport
            .with_title(&title)
            .with_inner_size([1040.0, 720.0])
            .with_min_inner_size([760.0, 520.0])
            .with_position([80.0, 80.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };
    let run = eframe::run_native(
        &title.clone(),
        opts,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, profile, title, offset, offline)))),
    );
    if let Err(e) = run {
        fail(&format!("Pencere açılamadı: {e}"));
    }
}

#[cfg(test)]
mod tests {
    use super::parse_profile;
    fn args(v: &[&str]) -> impl Iterator<Item = String> {
        v.iter().map(|s| s.to_string()).collect::<Vec<_>>().into_iter()
    }
    #[test]
    fn profile_arg() {
        assert_eq!(parse_profile(args(&[])).unwrap(), ("default".into(), false));
        assert_eq!(
            parse_profile(args(&["--profile", "alice"])).unwrap(),
            ("alice".into(), false)
        );
        assert_eq!(
            parse_profile(args(&["--profile=bob", "--offline-messages"])).unwrap(),
            ("bob".into(), true)
        );
        assert!(parse_profile(args(&["--profile"])).is_err());
        assert!(parse_profile(args(&["--x"])).is_err());
        assert!(parse_profile(args(&["--profile", "../x"])).is_err());
    }
}
