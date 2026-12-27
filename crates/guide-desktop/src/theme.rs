//! Corporate style from `public/assets/guide.css`: flat, thin lines, no shadows/gradients.
//! Fonts are embedded (no network fonts).

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Pos2, Shadow, Stroke, TextStyle, Vec2,
};
use eframe::epaint::{CubicBezierShape, PathShape, PathStroke};
use std::sync::Arc;

use crate::logic::Tone;

pub const NIGHT: Color32 = Color32::from_rgb(0x0a, 0x0d, 0x12);
pub const INK: Color32 = Color32::from_rgb(0x0b, 0x1f, 0x37);
pub const STEEL: Color32 = Color32::from_rgb(0x35, 0x5e, 0x93);
pub const TEXT: Color32 = Color32::from_rgb(0x33, 0x33, 0x33);
pub const MUTED: Color32 = Color32::from_rgb(0x66, 0x66, 0x66);
pub const LINE: Color32 = Color32::from_rgb(0xe5, 0xe5, 0xe5);
pub const LINE_STRONG: Color32 = Color32::from_rgb(0xad, 0xad, 0xad);
/// Border of a text field (4.5:1 on white).
pub const FIELD_LINE: Color32 = Color32::from_rgb(0x76, 0x76, 0x76);
pub const CANVAS: Color32 = Color32::from_rgb(0xf5, 0xf5, 0xf5);
pub const SURFACE: Color32 = Color32::WHITE;

pub fn tone(t: Tone) -> (Color32, Color32) {
    match t {
        Tone::Ok => (Color32::from_rgb(0x1e, 0x5e, 0x3a), Color32::from_rgb(0xe8, 0xf2, 0xec)),
        Tone::Warn => (Color32::from_rgb(0x7a, 0x4b, 0x00), Color32::from_rgb(0xfb, 0xf2, 0xdf)),
        Tone::Err => (Color32::from_rgb(0x8b, 0x1d, 0x1d), Color32::from_rgb(0xf8, 0xe9, 0xe9)),
        Tone::Info => (Color32::from_rgb(0x15, 0x26, 0x3b), Color32::from_rgb(0xe8, 0xee, 0xf6)),
        Tone::Muted => (MUTED, CANVAS),
    }
}

pub fn display() -> FontFamily {
    FontFamily::Name("oswald".into())
}
pub fn serif() -> FontFamily {
    FontFamily::Name("crimson".into())
}
pub fn bold() -> FontFamily {
    FontFamily::Name("lato-bold".into())
}

pub fn install(ctx: &egui::Context) {
    let mut f = FontDefinitions::default();
    let add = |f: &mut FontDefinitions, k: &str, b: &'static [u8]| {
        f.font_data.insert(k.into(), Arc::new(FontData::from_static(b)));
    };
    add(
        &mut f,
        "lato",
        include_bytes!("../../../public/assets/fonts/lato-400.ttf"),
    );
    add(
        &mut f,
        "lato-bold",
        include_bytes!("../../../public/assets/fonts/lato-700.ttf"),
    );
    add(
        &mut f,
        "oswald",
        include_bytes!("../../../public/assets/fonts/oswald-variable.ttf"),
    );
    add(
        &mut f,
        "crimson",
        include_bytes!("../../../public/assets/fonts/crimson-pro-variable.ttf"),
    );
    f.families
        .get_mut(&FontFamily::Proportional)
        .unwrap()
        .insert(0, "lato".into());
    for (fam, key) in [("oswald", "oswald"), ("crimson", "crimson"), ("lato-bold", "lato-bold")] {
        // Fall back to the default fonts for glyphs the face lacks.
        let mut v = vec![key.to_owned()];
        v.extend(f.families[&FontFamily::Proportional].iter().cloned());
        f.families.insert(FontFamily::Name(fam.into()), v);
    }
    ctx.set_fonts(f);

    ctx.global_style_mut(|s| {
        s.text_styles = [
            (TextStyle::Heading, FontId::new(22.0, display())),
            (TextStyle::Body, FontId::new(14.5, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(14.0, FontFamily::Proportional)),
            (TextStyle::Small, FontId::new(12.0, FontFamily::Proportional)),
            (TextStyle::Monospace, FontId::new(13.0, FontFamily::Monospace)),
        ]
        .into();
        s.spacing.item_spacing = Vec2::new(8.0, 8.0);
        s.spacing.button_padding = Vec2::new(14.0, 6.0);
        s.spacing.interact_size.y = 30.0;
        let v = &mut s.visuals;
        *v = egui::Visuals::light();
        v.override_text_color = Some(TEXT);
        v.panel_fill = CANVAS;
        v.window_fill = SURFACE;
        v.extreme_bg_color = SURFACE;
        v.faint_bg_color = CANVAS;
        v.hyperlink_color = STEEL;
        v.window_shadow = Shadow::NONE;
        v.popup_shadow = Shadow::NONE;
        v.window_stroke = Stroke::new(1.0, LINE_STRONG);
        v.window_corner_radius = CornerRadius::same(2);
        v.menu_corner_radius = CornerRadius::same(2);
        v.selection.bg_fill = Color32::from_rgb(0xe8, 0xee, 0xf6);
        v.selection.stroke = Stroke::new(1.0, STEEL);
        for w in [
            &mut v.widgets.noninteractive,
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.corner_radius = CornerRadius::same(2);
            w.expansion = 0.0;
        }
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
        v.widgets.inactive.bg_fill = SURFACE;
        v.widgets.inactive.weak_bg_fill = SURFACE;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, LINE_STRONG);
        v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
        v.widgets.hovered.bg_fill = CANVAS;
        v.widgets.hovered.weak_bg_fill = CANVAS;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, STEEL);
        v.widgets.hovered.fg_stroke = Stroke::new(1.0, INK);
        v.widgets.active.bg_fill = Color32::from_rgb(0xe8, 0xee, 0xf6);
        v.widgets.active.weak_bg_fill = Color32::from_rgb(0xe8, 0xee, 0xf6);
        v.widgets.active.bg_stroke = Stroke::new(1.0, INK);
        v.widgets.active.fg_stroke = Stroke::new(1.0, INK);
    });
}

/// `public/assets/logo.svg` (24×24 viewBox) drawn with paths: shield + "S"-shaped route with two dots.
pub fn paint_logo(p: &egui::Painter, origin: Pos2, size: f32, color: Color32) {
    let k = size / 24.0;
    let at = |x: f32, y: f32| Pos2::new(origin.x + x * k, origin.y + y * k);
    let st = Stroke::new(1.5 * k, color);
    let cubic = |a: [f32; 8]| {
        CubicBezierShape::from_points_stroke(
            [at(a[0], a[1]), at(a[2], a[3]), at(a[4], a[5]), at(a[6], a[7])],
            false,
            Color32::TRANSPARENT,
            st,
        )
        .flatten(Some(0.05))
    };
    let mut shield = vec![];
    shield.extend(cubic([12.0, 2.8, 9.6, 4.4, 6.8, 5.4, 4.0, 6.1]));
    shield.extend([at(4.0, 6.1), at(4.0, 10.2)]);
    shield.extend(cubic([4.0, 10.2, 4.0, 15.1, 6.6, 18.3, 12.0, 21.2]));
    shield.extend(cubic([12.0, 21.2, 17.4, 18.3, 20.0, 15.1, 20.0, 10.2]));
    shield.extend([at(20.0, 10.2), at(20.0, 6.1)]);
    shield.extend(cubic([20.0, 6.1, 17.2, 5.4, 14.4, 4.4, 12.0, 2.8]));
    p.add(PathShape::closed_line(shield, PathStroke::from(st)));

    let arc = |cx: f32, cy: f32, from: f32, to: f32| -> Vec<Pos2> {
        (0..=16)
            .map(|i| {
                let a = (from + (to - from) * i as f32 / 16.0).to_radians();
                at(cx + 1.5 * a.cos(), cy + 1.5 * a.sin())
            })
            .collect()
    };
    let mut route = vec![at(8.125, 9.0)];
    route.extend(arc(13.125, 10.5, -90.0, 90.0));
    route.extend(arc(11.25, 13.5, 270.0, 90.0));
    route.push(at(15.875, 15.0));
    p.add(PathShape::line(route, PathStroke::from(st)));
    p.circle_filled(at(8.125, 9.0), 1.125 * k, color);
    p.circle_filled(at(15.875, 15.0), 1.125 * k, color);
}
