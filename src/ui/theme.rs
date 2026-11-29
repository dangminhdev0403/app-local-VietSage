//! VietSage visual system: palette, Segoe UI weight families, reusable controls, and brand logo.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use eframe::egui::{
    self, Align, Align2, Color32, ColorImage, CursorIcon, FontData, FontDefinitions, FontFamily,
    FontId, IconData, Layout, Margin, Pos2, Rect, Response, RichText, Rounding, Sense, Stroke,
    TextureHandle, TextureOptions, Vec2, Visuals,
};
use image::imageops::FilterType;

pub const LOGO_PNG_BYTES: &[u8] = include_bytes!("../../assets/vietsage-logo.png");

// Neutral surfaces & borders
pub const BG: Color32 = Color32::from_rgb(0xF3, 0xF6, 0xF4);
pub const SURFACE: Color32 = Color32::from_rgb(0xFF, 0xFF, 0xFF);
pub const SURFACE_SUBTLE: Color32 = Color32::from_rgb(0xEE, 0xF2, 0xF0);
pub const SURFACE_HOVER: Color32 = Color32::from_rgb(0xE6, 0xEE, 0xEB);
pub const BORDER: Color32 = Color32::from_rgb(0xDC, 0xE5, 0xE1);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(0xBF, 0xCE, 0xC8);
pub const DIVIDER: Color32 = Color32::from_rgb(0xE8, 0xEE, 0xEB);

// Typography ink
pub const INK: Color32 = Color32::from_rgb(0x13, 0x26, 0x20);
pub const MUTED: Color32 = Color32::from_rgb(0x52, 0x67, 0x61);
pub const SUBTLE: Color32 = Color32::from_rgb(0x7A, 0x8E, 0x88);

// VietSage brand forest green & warm gold
pub const GREEN: Color32 = Color32::from_rgb(0x13, 0x5D, 0x43);
pub const GREEN_HOVER: Color32 = Color32::from_rgb(0x0E, 0x4C, 0x36);
pub const GREEN_ACTIVE: Color32 = Color32::from_rgb(0x0A, 0x3C, 0x2A);
pub const GREEN_SOFT: Color32 = Color32::from_rgb(0xE6, 0xF4, 0xEE);
pub const GREEN_BORDER: Color32 = Color32::from_rgb(0xAC, 0xD8, 0xC6);
pub const GREEN_INK: Color32 = Color32::from_rgb(0x0E, 0x4A, 0x35);

// Semantic states
pub const LIVE_DOT: Color32 = Color32::from_rgb(0x10, 0xB9, 0x81);
pub const AMBER_DOT: Color32 = Color32::from_rgb(0xC9, 0x84, 0x16);
pub const AMBER_SOFT: Color32 = Color32::from_rgb(0xFE, 0xF6, 0xE7);
pub const AMBER_BORDER: Color32 = Color32::from_rgb(0xEE, 0xCE, 0x93);
pub const AMBER_INK: Color32 = Color32::from_rgb(0x8D, 0x4C, 0x06);

pub const DANGER: Color32 = Color32::from_rgb(0xC9, 0x35, 0x3D);
pub const DANGER_HOVER: Color32 = Color32::from_rgb(0xAE, 0x2A, 0x31);
pub const DANGER_ACTIVE: Color32 = Color32::from_rgb(0x93, 0x21, 0x28);
pub const DANGER_SOFT: Color32 = Color32::from_rgb(0xFD, 0xF0, 0xF1);
pub const DANGER_BORDER: Color32 = Color32::from_rgb(0xEF, 0xBC, 0xC0);
pub const DANGER_INK: Color32 = Color32::from_rgb(0xA5, 0x23, 0x2A);

// Video stage & detection overlays
pub const STAGE: Color32 = Color32::from_rgb(0x0E, 0x17, 0x1A);
pub const STAGE_BORDER: Color32 = Color32::from_rgb(0x21, 0x33, 0x38);
pub const ZONE_COLOR: Color32 = Color32::from_rgb(0x34, 0xD3, 0x99);
pub const BOX_OUTSIDE: Color32 = Color32::from_rgb(0xCB, 0xD5, 0xE1);

const FONT_SEMIBOLD: &str = "vietsage_semibold";
const FONT_BOLD: &str = "vietsage_bold";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusTone {
    Success,
    Warning,
    Danger,
    Neutral,
}

impl StatusTone {
    #[must_use]
    pub const fn colors(self) -> (Color32, Color32, Color32, Color32) {
        match self {
            Self::Success => (LIVE_DOT, GREEN_SOFT, GREEN_BORDER, GREEN_INK),
            Self::Warning => (AMBER_DOT, AMBER_SOFT, AMBER_BORDER, AMBER_INK),
            Self::Danger => (DANGER, DANGER_SOFT, DANGER_BORDER, DANGER_INK),
            Self::Neutral => (SUBTLE, SURFACE_SUBTLE, BORDER, MUTED),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Secondary,
    Danger,
    DangerSoft,
}

#[must_use]
pub fn font_regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

#[must_use]
pub fn font_semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(Arc::from(FONT_SEMIBOLD)))
}

#[must_use]
pub fn font_bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(Arc::from(FONT_BOLD)))
}

#[must_use]
pub fn rt_regular(text: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(text).font(font_regular(size)).color(color)
}

#[must_use]
pub fn rt_semibold(text: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(text).font(font_semibold(size)).color(color)
}

#[must_use]
pub fn rt_bold(text: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(text).font(font_bold(size)).color(color)
}

fn load_first_font(candidates: &[&str]) -> Option<Vec<u8>> {
    for path_str in candidates {
        let p = Path::new(path_str);
        if p.is_file()
            && let Ok(bytes) = fs::read(p)
        {
            return Some(bytes);
        }
    }
    None
}

pub fn configure_fonts_and_style(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let regular_bytes = load_first_font(&[
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\tahoma.ttf",
    ]);
    let semibold_bytes = load_first_font(&[
        r"C:\Windows\Fonts\seguisb.ttf",
        r"C:\Windows\Fonts\segoeuib.ttf",
        r"C:\Windows\Fonts\arialbd.ttf",
    ]);
    let bold_bytes = load_first_font(&[
        r"C:\Windows\Fonts\segoeuib.ttf",
        r"C:\Windows\Fonts\seguisb.ttf",
        r"C:\Windows\Fonts\arialbd.ttf",
    ]);

    let mut base_key = None;
    if let Some(bytes) = regular_bytes {
        fonts
            .font_data
            .insert("vietsage_ui".to_owned(), FontData::from_owned(bytes).into());
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "vietsage_ui".to_owned());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push("vietsage_ui".to_owned());
        base_key = Some("vietsage_ui".to_owned());
    }

    let fallback_chain: Vec<String> = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();

    let mut sb_chain = fallback_chain.clone();
    if let Some(bytes) = semibold_bytes {
        fonts.font_data.insert(
            "vietsage_sb_data".to_owned(),
            FontData::from_owned(bytes).into(),
        );
        sb_chain.insert(0, "vietsage_sb_data".to_owned());
    } else if let Some(ref base) = base_key {
        sb_chain.insert(0, base.clone());
    }
    fonts
        .families
        .insert(FontFamily::Name(Arc::from(FONT_SEMIBOLD)), sb_chain);

    let mut bold_chain = fallback_chain;
    if let Some(bytes) = bold_bytes {
        fonts.font_data.insert(
            "vietsage_bold_data".to_owned(),
            FontData::from_owned(bytes).into(),
        );
        bold_chain.insert(0, "vietsage_bold_data".to_owned());
    } else if let Some(ref base) = base_key {
        bold_chain.insert(0, base.clone());
    }
    fonts
        .families
        .insert(FontFamily::Name(Arc::from(FONT_BOLD)), bold_chain);

    ctx.set_fonts(fonts);

    let mut visuals = Visuals::light();
    visuals.panel_fill = BG;
    visuals.window_fill = SURFACE;
    visuals.extreme_bg_color = SURFACE;
    visuals.faint_bg_color = SURFACE_SUBTLE;
    visuals.override_text_color = Some(INK);

    visuals.window_rounding = Rounding::same(12.0);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.window_shadow = egui::epaint::Shadow {
        offset: Vec2::new(0.0, 10.0),
        blur: 28.0,
        spread: 0.0,
        color: Color32::from_black_alpha(38),
    };
    visuals.popup_shadow = egui::epaint::Shadow {
        offset: Vec2::new(0.0, 6.0),
        blur: 16.0,
        spread: 0.0,
        color: Color32::from_black_alpha(28),
    };

    visuals.widgets.noninteractive.bg_fill = SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, DIVIDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, INK);
    visuals.widgets.noninteractive.rounding = Rounding::same(7.0);

    visuals.widgets.inactive.bg_fill = SURFACE;
    visuals.widgets.inactive.weak_bg_fill = SURFACE;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, INK);
    visuals.widgets.inactive.rounding = Rounding::same(7.0);

    visuals.widgets.hovered.bg_fill = SURFACE_HOVER;
    visuals.widgets.hovered.weak_bg_fill = SURFACE_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, GREEN);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, INK);
    visuals.widgets.hovered.rounding = Rounding::same(7.0);

    visuals.widgets.active.bg_fill = GREEN_SOFT;
    visuals.widgets.active.weak_bg_fill = GREEN_SOFT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, GREEN);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, GREEN_INK);
    visuals.widgets.active.rounding = Rounding::same(7.0);

    visuals.selection.bg_fill = GREEN_SOFT;
    visuals.selection.stroke = Stroke::new(1.0_f32, GREEN);
    ctx.set_visuals(visuals);

    ctx.style_mut(|style| {
        style.spacing.item_spacing = Vec2::new(8.0, 8.0);
        style.spacing.button_padding = Vec2::new(12.0, 6.0);
        style.spacing.interact_size = Vec2::new(36.0, 32.0);
        style.spacing.scroll.bar_width = 7.0;
        style.spacing.scroll.handle_min_length = 28.0;
        style.interaction.tooltip_delay = 0.35;
    });
}

#[must_use]
pub fn load_brand_logo_texture(ctx: &egui::Context) -> Option<TextureHandle> {
    let img = image::load_from_memory(LOGO_PNG_BYTES).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    let color_img = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    Some(ctx.load_texture("vietsage_brand_logo", color_img, TextureOptions::LINEAR))
}

pub fn card_frame(padding: f32) -> egui::Frame {
    egui::Frame::none()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::same(padding))
}

pub fn modal_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(Rounding::same(12.0))
        .inner_margin(Margin::same(20.0))
        .shadow(egui::epaint::Shadow {
            offset: Vec2::new(0.0, 12.0),
            blur: 32.0,
            spread: 0.0,
            color: Color32::from_black_alpha(46),
        })
}

pub fn paint_modal_backdrop(ctx: &egui::Context, id: &'static str) {
    let screen = ctx.screen_rect();
    egui::Area::new(egui::Id::new(id))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter()
                .rect_filled(rect, Rounding::ZERO, Color32::from_black_alpha(92));
        });
}

pub fn paint_status_dot(
    painter: &egui::Painter,
    center: Pos2,
    tone: StatusTone,
    with_halo: bool,
) {
    let (dot, _, _, _) = tone.colors();
    if with_halo {
        let halo = Color32::from_rgba_unmultiplied(dot.r(), dot.g(), dot.b(), 46);
        painter.circle_filled(center, 6.5, halo);
    }
    painter.circle_filled(center, 3.5, dot);
}

pub fn status_pill(ui: &mut egui::Ui, tone: StatusTone, label: &str) {
    let (dot, bg, border, text_color) = tone.colors();
    let font = font_semibold(12.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font, text_color);
    let pad_x = 10.0;
    let dot_r = 3.5;
    let dot_gap = 6.0;
    let total_w = pad_x * 2.0 + dot_r * 2.0 + dot_gap + galley.size().x;
    let total_h = (galley.size().y + 8.0).max(24.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total_w, total_h), Sense::hover());

    let painter = ui.painter();
    painter.rect(
        rect,
        Rounding::same(total_h * 0.5),
        bg,
        Stroke::new(1.0_f32, border),
    );
    painter.circle_filled(
        Pos2::new(rect.left() + pad_x + dot_r, rect.center().y),
        dot_r,
        dot,
    );
    painter.galley(
        Pos2::new(
            rect.left() + pad_x + dot_r * 2.0 + dot_gap,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        text_color,
    );
}

pub fn count_badge(ui: &mut egui::Ui, count: usize) {
    egui::Frame::none()
        .fill(SURFACE_SUBTLE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(Rounding::same(99.0))
        .inner_margin(Margin::symmetric(7.0, 2.0))
        .show(ui, |ui| {
            ui.label(rt_semibold(count.to_string(), 11.5, MUTED));
        });
}

pub fn hairline_divider(ui: &mut egui::Ui) {
    let avail_w = ui.available_width().max(1.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(avail_w, 1.0), Sense::hover());
    ui.painter().line_segment(
        [
            Pos2::new(rect.left(), rect.center().y),
            Pos2::new(rect.right(), rect.center().y),
        ],
        Stroke::new(1.0_f32, DIVIDER),
    );
}

pub fn action_button(
    ui: &mut egui::Ui,
    label: &str,
    variant: ButtonVariant,
    enabled: bool,
    width: Option<f32>,
    height: f32,
) -> Response {
    let font = font_semibold(13.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), Color32::WHITE);
    let desired_w = width.unwrap_or_else(|| (galley.size().x + 28.0).max(76.0));
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, mut response) = ui.allocate_exact_size(Vec2::new(desired_w, height), sense);
    if enabled {
        response = response.on_hover_cursor(CursorIcon::PointingHand);
    }

    let (fill, stroke_color, text_color) = if !enabled {
        (SURFACE_SUBTLE, BORDER, SUBTLE)
    } else {
        let hovered = response.hovered();
        let pressed = response.is_pointer_button_down_on();
        match variant {
            ButtonVariant::Primary => {
                let bg = if pressed {
                    GREEN_ACTIVE
                } else if hovered {
                    GREEN_HOVER
                } else {
                    GREEN
                };
                (bg, bg, Color32::WHITE)
            }
            ButtonVariant::Secondary => {
                let bg = if pressed {
                    GREEN_SOFT
                } else if hovered {
                    SURFACE_HOVER
                } else {
                    SURFACE
                };
                let border = if hovered || pressed {
                    GREEN
                } else {
                    BORDER_STRONG
                };
                (bg, border, INK)
            }
            ButtonVariant::Danger => {
                let bg = if pressed {
                    DANGER_ACTIVE
                } else if hovered {
                    DANGER_HOVER
                } else {
                    DANGER
                };
                (bg, bg, Color32::WHITE)
            }
            ButtonVariant::DangerSoft => {
                let bg = if pressed {
                    Color32::from_rgb(0xF9, 0xDC, 0xDE)
                } else if hovered {
                    Color32::from_rgb(0xFB, 0xE6, 0xE8)
                } else {
                    DANGER_SOFT
                };
                let border = if hovered || pressed {
                    DANGER
                } else {
                    DANGER_BORDER
                };
                (bg, border, DANGER_INK)
            }
        }
    };

    let painter = ui.painter();
    painter.rect(
        rect,
        Rounding::same(7.0),
        fill,
        Stroke::new(1.0_f32, stroke_color),
    );
    painter.text(rect.center(), Align2::CENTER_CENTER, label, font, text_color);

    response
}

pub fn segmented_item(
    ui: &mut egui::Ui,
    label: &str,
    selected: bool,
    enabled: bool,
    width: f32,
    height: f32,
    indicator: Option<StatusTone>,
) -> Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, mut response) = ui.allocate_exact_size(Vec2::new(width, height), sense);
    if enabled {
        response = response.on_hover_cursor(CursorIcon::PointingHand);
    }

    let (fill, stroke, text_color) = if selected {
        (SURFACE, Stroke::new(1.0_f32, BORDER), GREEN_INK)
    } else if !enabled {
        (Color32::TRANSPARENT, Stroke::NONE, SUBTLE)
    } else if response.hovered() {
        (SURFACE_HOVER, Stroke::NONE, INK)
    } else {
        (Color32::TRANSPARENT, Stroke::NONE, MUTED)
    };

    let painter = ui.painter();
    if fill != Color32::TRANSPARENT {
        painter.rect(rect, Rounding::same(6.0), fill, stroke);
    }

    let font = if selected {
        font_semibold(13.0)
    } else {
        font_regular(13.0)
    };
    let galley = painter.layout_no_wrap(label.to_owned(), font, text_color);

    if let Some(tone) = indicator {
        let dot_gap = 7.0;
        let dot_r = 3.5;
        let total_w = galley.size().x + dot_gap + dot_r * 2.0;
        let start_x = rect.center().x - total_w * 0.5;
        let dot_center = Pos2::new(start_x + dot_r, rect.center().y);
        paint_status_dot(painter, dot_center, tone, tone == StatusTone::Success);
        let text_pos = Pos2::new(
            start_x + dot_r * 2.0 + dot_gap,
            rect.center().y - galley.size().y * 0.5,
        );
        painter.galley(text_pos, galley, text_color);
    } else {
        let text_pos = Pos2::new(
            rect.center().x - galley.size().x * 0.5,
            rect.center().y - galley.size().y * 0.5,
        );
        painter.galley(text_pos, galley, text_color);
    }

    response
}

pub fn toggle_switch(ui: &mut egui::Ui, on: bool, enabled: bool) -> Response {
    let desired_size = Vec2::new(40.0, 22.0);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, mut response) = ui.allocate_exact_size(desired_size, sense);
    if enabled {
        response = response.on_hover_cursor(CursorIcon::PointingHand);
    }

    let how_on = ui.ctx().animate_bool(response.id, on);
    let radius = rect.height() * 0.5;
    let track_fill = if !enabled {
        SURFACE_SUBTLE
    } else if on {
        if response.hovered() {
            GREEN_HOVER
        } else {
            GREEN
        }
    } else if response.hovered() {
        BORDER_STRONG
    } else {
        Color32::from_rgb(0xC9, 0xD6, 0xD3)
    };
    let track_stroke = if on && enabled {
        Stroke::NONE
    } else {
        Stroke::new(1.0_f32, BORDER_STRONG)
    };

    let painter = ui.painter();
    painter.rect(rect, Rounding::same(radius), track_fill, track_stroke);

    let circle_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
    let center = Pos2::new(circle_x, rect.center().y);
    painter.circle_filled(
        Pos2::new(center.x, center.y + 0.8),
        radius - 3.0,
        Color32::from_black_alpha(26),
    );
    painter.circle_filled(center, radius - 3.0, Color32::WHITE);

    response
}

pub fn notice_banner(ui: &mut egui::Ui, tone: StatusTone, text: &str, dismissible: bool) -> bool {
    let (dot, bg, border, text_color) = tone.colors();
    let mut dismissed = false;
    let outer_w = ui.available_width().max(160.0);

    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::symmetric(12.0, 10.0))
        .show(ui, |ui| {
            let inner_w = (outer_w - 24.0).max(120.0);
            ui.set_width(inner_w);
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                ui.painter().circle_filled(dot_rect.center(), 3.5, dot);

                let close_reserve = if dismissible { 28.0 } else { 0.0 };
                let text_w = (inner_w - 16.0 - close_reserve).max(80.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(text_w, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.add(egui::Label::new(rt_regular(text, 12.5, text_color)).wrap());
                    },
                );

                if dismissible {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let resp = ui
                            .add(
                                egui::Button::new(rt_semibold("×", 15.0, text_color)).frame(false),
                            )
                            .on_hover_cursor(CursorIcon::PointingHand);
                        if resp.clicked() {
                            dismissed = true;
                        }
                    });
                }
            });
        });
    dismissed
}

pub fn paint_brand_logo(ui: &mut egui::Ui, texture: Option<&TextureHandle>, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if let Some(tex) = texture {
        ui.painter().image(
            tex.id(),
            rect,
            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
            Color32::WHITE,
        );
    } else {
        ui.painter()
            .rect_filled(rect, Rounding::same(size * 0.22), GREEN);
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            "V",
            font_bold(size * 0.58),
            Color32::WHITE,
        );
    }
}

fn decode_logo_rgba(target_size: u32) -> (Vec<u8>, u32, u32) {
    if let Ok(img) = image::load_from_memory(LOGO_PNG_BYTES) {
        let resized = img
            .resize_exact(target_size, target_size, FilterType::Lanczos3)
            .to_rgba8();
        return (resized.into_raw(), target_size, target_size);
    }
    let mut rgba = vec![0u8; (target_size * target_size * 4) as usize];
    for px in rgba.chunks_exact_mut(4) {
        px.copy_from_slice(&[19, 93, 67, 255]);
    }
    (rgba, target_size, target_size)
}

#[must_use]
pub fn app_icon_rgba() -> (Vec<u8>, u32, u32) {
    decode_logo_rgba(32)
}

#[must_use]
pub fn app_icon_data() -> IconData {
    let (rgba, width, height) = decode_logo_rgba(64);
    IconData {
        rgba,
        width,
        height,
    }
}
