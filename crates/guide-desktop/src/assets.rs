//! Embedded icons and textures (A6 cila). Icons come from `docs/design/kaynak/ikonlar/*.svg`,
//! rasterised once to 40 px PNG (2x for 20 px) under `assets/icons/`; textures from
//! `public/assets/textures/` and `docs/design/kaynak/dokular/`, converted to PNG (egui has no WebP
//! decoder here). No network, no files read at run time.

use std::collections::HashMap;
use std::sync::OnceLock;

use eframe::egui::{self, Color32, ColorImage, Rect, TextureHandle, TextureOptions, TextureWrapMode, Ui, Vec2, pos2};

macro_rules! icons {
    ($($name:literal),* $(,)?) => {
        /// Every embedded icon: (name, PNG bytes).
        pub const ICONS: &[(&str, &[u8])] = &[$(($name, include_bytes!(concat!("../assets/icons/", $name, ".png")))),*];
    };
}

icons!(
    "send",
    "inbox",
    "outbox",
    "chat",
    "settings",
    "status-preparing",
    "status-negotiating",
    "status-direct",
    "status-uploading",
    "status-queued",
    "status-downloading",
    "status-delivered",
    "status-expired",
    "status-cancelled",
    "status-rejected",
    "status-failed",
    "warning",
    "info",
    "route-p2p",
    "route-tcp",
    "route-store",
    "message-sent",
    "message-delivered-partial",
    "message-delivered-all",
    "message-delivered",
    "message-read",
    "fingerprint",
    "accept",
    "reject",
    "cancel",
    "retry",
    "refresh",
    "attach",
    "logout",
    "reply",
    "members",
    "chat-group",
    "key",
    "enrollment-code",
    "ca-chain",
    "certificate",
    "drop-zone",
    "health-ready",
    // Light variants for dark surfaces (primary buttons).
    "send-light",
    "accept-light",
    "refresh-light",
    "key-light",
    "enrollment-code-light",
    "retry-light",
    "chat-group-light",
);

pub const SERIT: &[u8] = include_bytes!("../assets/textures/serit.png");
pub const GIRIS: &[u8] = include_bytes!("../assets/textures/giris.png");
pub const YAN_PANEL: &[u8] = include_bytes!("../assets/textures/yan-panel.png");
pub const BOS_DURUM: &[u8] = include_bytes!("../assets/textures/bos-durum.png");
pub const APP_ICON: &[u8] = include_bytes!("../assets/app-icon.png");

/// Decode an embedded PNG to RGBA8: (width, height, pixels).
pub fn decode(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buf).ok()?;
    buf.truncate(info.buffer_size());
    let rgba = match info.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::Rgb => buf
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[1], p[2], 255])
            .collect(),
        png::ColorType::GrayscaleAlpha => buf
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[0], p[0], p[1]])
            .collect(),
        png::ColorType::Grayscale => buf.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        png::ColorType::Indexed => return None,
    };
    Some((info.width, info.height, rgba))
}

/// The window icon, from the GUIDE logo.
pub fn app_icon() -> Option<egui::IconData> {
    decode(APP_ICON).map(|(width, height, rgba)| egui::IconData { rgba, width, height })
}

pub struct Assets {
    icons: HashMap<&'static str, TextureHandle>,
    pub serit: TextureHandle,
    pub giris: TextureHandle,
    pub yan_panel: TextureHandle,
    pub bos_durum: TextureHandle,
}

static ASSETS: OnceLock<Assets> = OnceLock::new();

fn texture(ctx: &egui::Context, name: &str, bytes: &[u8], wrap: TextureWrapMode) -> TextureHandle {
    let image = decode(bytes)
        .map(|(w, h, rgba)| ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba))
        .unwrap_or_else(|| ColorImage::new([1, 1], vec![Color32::TRANSPARENT]));
    let options = TextureOptions {
        wrap_mode: wrap,
        ..TextureOptions::LINEAR
    };
    ctx.load_texture(name, image, options)
}

/// Upload every embedded image once (at start-up).
pub fn install(ctx: &egui::Context) {
    ASSETS.get_or_init(|| Assets {
        icons: ICONS
            .iter()
            .map(|(n, b)| (*n, texture(ctx, n, b, TextureWrapMode::ClampToEdge)))
            .collect(),
        serit: texture(ctx, "serit", SERIT, TextureWrapMode::Repeat),
        giris: texture(ctx, "giris", GIRIS, TextureWrapMode::ClampToEdge),
        yan_panel: texture(ctx, "yan-panel", YAN_PANEL, TextureWrapMode::Repeat),
        bos_durum: texture(ctx, "bos-durum", BOS_DURUM, TextureWrapMode::ClampToEdge),
    });
}

pub fn get() -> Option<&'static Assets> {
    ASSETS.get()
}

/// An icon as an egui image of `size` points (None before `install`, e.g. in unit tests).
pub fn icon(name: &str, size: f32) -> Option<egui::Image<'static>> {
    let tex = get()?.icons.get(name)?;
    Some(egui::Image::new(egui::load::SizedTexture::new(
        tex.id(),
        Vec2::splat(size),
    )))
}

/// Show an icon (decorative: the text next to it carries the meaning).
pub fn show_icon(ui: &mut Ui, name: &str, size: f32) {
    if let Some(img) = icon(name, size) {
        decoration(ui, img, Vec2::splat(size));
    }
}

/// Paint an image without a widget of its own: screen readers do not meet it.
pub fn decoration(ui: &mut Ui, img: egui::Image<'static>, size: Vec2) {
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    img.paint_at(ui, rect);
}

/// Tile `tex` over `rect` (repeat wrap), scaled so one tile is `tile` points.
pub fn paint_tiled(ui: &Ui, tex: &TextureHandle, rect: Rect, tile: Vec2, tint: Color32) {
    let uv = Rect::from_min_max(pos2(0.0, 0.0), pos2(rect.width() / tile.x, rect.height() / tile.y));
    ui.painter().image(tex.id(), rect, uv, tint);
}

/// Cover `rect` with `tex` keeping its aspect ratio (cropped, bottom-anchored).
pub fn paint_cover(ui: &Ui, tex: &TextureHandle, rect: Rect) {
    let [w, h] = tex.resolution();
    let (tw, th) = (w as f32, h as f32);
    let scale = (rect.width() / tw).max(rect.height() / th);
    let (sw, sh) = (rect.width() / (tw * scale), rect.height() / (th * scale));
    let uv = Rect::from_min_max(pos2((1.0 - sw) / 2.0, 1.0 - sh), pos2((1.0 + sw) / 2.0, 1.0));
    ui.painter().image(tex.id(), rect, uv, Color32::WHITE);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_embedded_image_decodes() {
        for (name, bytes) in ICONS {
            let (w, h, rgba) = decode(bytes).unwrap_or_else(|| panic!("{name}"));
            assert_eq!((w, h), (40, 40), "{name}");
            assert_eq!(rgba.len(), 40 * 40 * 4);
        }
        for bytes in [SERIT, GIRIS, YAN_PANEL, BOS_DURUM, APP_ICON] {
            let (w, h, rgba) = decode(bytes).expect("texture");
            assert_eq!(rgba.len(), (w * h * 4) as usize);
        }
        assert!(app_icon().is_some());
    }

    #[test]
    fn icons_named_by_the_ui_exist() {
        let names: Vec<&str> = ICONS.iter().map(|(n, _)| *n).collect();
        for state in crate::logic::ALL_STATES {
            assert!(names.contains(&crate::logic::state_icon(state)), "{state:?}");
        }
        for icon in crate::logic::ACTION_ICONS.iter().map(|(_, i)| *i) {
            assert!(names.contains(&icon), "{icon}");
        }
        for route in [
            guide_contracts::Route::P2p,
            guide_contracts::Route::Tcp,
            guide_contracts::Route::Store,
        ] {
            assert!(names.contains(&crate::logic::route_icon(route).unwrap()));
        }
        for (d, t) in [(0, 2), (1, 2), (2, 2)] {
            assert!(names.contains(&crate::logic::delivery_icon(d, t)));
        }
        assert!(names.contains(&"message-read"));
    }
}
