//! VietSage visual system: palette, Segoe UI weight families, reusable controls, and brand logo.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use eframe::egui::{
    self, Align, Align2, Color32, ColorImage, CursorIcon, FontData, FontDefinitions, FontFamily,
    FontId, IconData, Layout, Margin, Pos2, Rect, Response, RichText, Rounding, Sense, Stroke,
    TextStyle, TextureHandle, TextureOptions, Vec2, Visuals,
};
use image::imageops::FilterType;

pub const LOGO_PNG_BYTES: &[u8] = include_bytes!("../../assets/vietsage-logo.png");

// Botanical Ivory & Soft Gold surfaces & borders
pub const IVORY: Color32 = Color32::from_rgb(0xFA, 0xF8, 0xEF);
pub const WARM_WHITE: Color32 = Color32::from_rgb(0xFF, 0xFD, 0xF7);
pub const CHAMPAGNE_GOLD: Color32 = Color32::from_rgb(0xC9, 0xA1, 0x5B);
pub const SOFT_GOLD: Color32 = Color32::from_rgb(0xE8, 0xD5, 0xA8);
pub const DEEP_FOREST: Color32 = Color32::from_rgb(0x16, 0x4B, 0x37);
pub const BOTANICAL_GREEN: Color32 = Color32::from_rgb(0x28, 0x67, 0x47);

pub const BG: Color32 = IVORY;
pub const SURFACE: Color32 = WARM_WHITE;
pub const SURFACE_SUBTLE: Color32 = Color32::from_rgb(0xF6, 0xF1, 0xE2);
pub const SURFACE_HOVER: Color32 = Color32::from_rgb(0xF0, 0xE9, 0xD5);
pub const BORDER: Color32 = SOFT_GOLD;
pub const BORDER_STRONG: Color32 = Color32::from_rgb(0xD3, 0xB9, 0x7E);
pub const DIVIDER: Color32 = Color32::from_rgb(0xEF, 0xE4, 0xC8);

// Typography ink
pub const INK: Color32 = Color32::from_rgb(0x26, 0x38, 0x2E);
pub const MUTED: Color32 = Color32::from_rgb(0x5B, 0x6B, 0x5E);
pub const SUBTLE: Color32 = Color32::from_rgb(0x64, 0x74, 0x66);
pub const PLACEHOLDER: Color32 = Color32::from_rgb(0x8E, 0x99, 0x8D);

// VietSage brand Deep Forest, Botanical Green & Champagne Gold
pub const GREEN: Color32 = DEEP_FOREST;
pub const GREEN_HOVER: Color32 = BOTANICAL_GREEN;
pub const GREEN_ACTIVE: Color32 = Color32::from_rgb(0x10, 0x3A, 0x2A);
pub const GREEN_SOFT: Color32 = Color32::from_rgb(0xE8, 0xF4, 0xEA);
pub const GREEN_BORDER: Color32 = Color32::from_rgb(0xB6, 0xDC, 0xBA);
pub const GREEN_INK: Color32 = DEEP_FOREST;

pub const GOLD_TOP: Color32 = Color32::from_rgb(0xD5, 0xB0, 0x6B);
pub const GOLD_BOTTOM: Color32 = Color32::from_rgb(0xB5, 0x8B, 0x42);
pub const GOLD_HOVER_TOP: Color32 = Color32::from_rgb(0xC8, 0xA0, 0x57);
pub const GOLD_HOVER_BOTTOM: Color32 = Color32::from_rgb(0xA6, 0x7C, 0x36);
pub const GOLD_ACTIVE_TOP: Color32 = Color32::from_rgb(0xB3, 0x8A, 0x43);
pub const GOLD_ACTIVE_BOTTOM: Color32 = Color32::from_rgb(0x93, 0x6C, 0x2B);
pub const GOLD_BORDER: Color32 = Color32::from_rgb(0xB4, 0x89, 0x40);
pub const GOLD_SOFT_TOP: Color32 = Color32::from_rgb(0xF6, 0xEA, 0xCE);
pub const GOLD_SOFT_BOTTOM: Color32 = Color32::from_rgb(0xE2, 0xC6, 0x8B);
pub const GOLD_SOFT_HOVER_TOP: Color32 = Color32::from_rgb(0xEE, 0xDE, 0xBA);
pub const GOLD_SOFT_HOVER_BOTTOM: Color32 = Color32::from_rgb(0xD8, 0xB8, 0x76);

// Semantic states
pub const LIVE_DOT: Color32 = Color32::from_rgb(0x52, 0xA8, 0x5A);
pub const AMBER_DOT: Color32 = Color32::from_rgb(0xF4, 0xB7, 0x40);
pub const AMBER_SOFT: Color32 = Color32::from_rgb(0xFC, 0xF4, 0xDE);
pub const AMBER_BORDER: Color32 = SOFT_GOLD;
pub const AMBER_INK: Color32 = Color32::from_rgb(0x82, 0x56, 0x12);

pub const DANGER: Color32 = Color32::from_rgb(0xC9, 0x49, 0x49);
pub const DANGER_DOT: Color32 = Color32::from_rgb(0xE5, 0x73, 0x73);
pub const DANGER_HOVER: Color32 = Color32::from_rgb(0xB4, 0x3D, 0x3D);
pub const DANGER_ACTIVE: Color32 = Color32::from_rgb(0x9C, 0x31, 0x31);
pub const DANGER_SOFT: Color32 = Color32::from_rgb(0xFD, 0xF0, 0xF0);
pub const DANGER_BORDER: Color32 = Color32::from_rgb(0xEE, 0xB4, 0xB4);
pub const DANGER_INK: Color32 = Color32::from_rgb(0x9D, 0x2F, 0x2F);

// Video stage & detection overlays
pub const STAGE: Color32 = Color32::from_rgb(0x0E, 0x1B, 0x16);
pub const STAGE_BORDER: Color32 = Color32::from_rgb(0x23, 0x40, 0x34);
pub const STAGE_IDLE_TOP: Color32 = Color32::from_rgb(0xFC, 0xFA, 0xF2);
pub const STAGE_IDLE_BOTTOM: Color32 = Color32::from_rgb(0xEF, 0xF2, 0xE6);
pub const ZONE_COLOR: Color32 = Color32::from_rgb(0x52, 0xA8, 0x5A);
pub const BOX_OUTSIDE: Color32 = SOFT_GOLD;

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
            Self::Danger => (DANGER_DOT, DANGER_SOFT, DANGER_BORDER, DANGER_INK),
            Self::Neutral => (SUBTLE, SURFACE_SUBTLE, BORDER, MUTED),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Gold,
    GoldSoft,
    Secondary,
    Danger,
    DangerSoft,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonIcon {
    ChevronRight,
    Refresh,
    Logout,
    IdCard,
    Camera,
    Clock,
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
    visuals.override_text_color = None;

    visuals.window_rounding = Rounding::same(14.0);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.window_shadow = egui::epaint::Shadow {
        offset: Vec2::new(0.0, 10.0),
        blur: 28.0,
        spread: 0.0,
        color: Color32::from_rgba_unmultiplied(0x26, 0x38, 0x2E, 32),
    };
    visuals.popup_shadow = egui::epaint::Shadow {
        offset: Vec2::new(0.0, 6.0),
        blur: 18.0,
        spread: 0.0,
        color: Color32::from_rgba_unmultiplied(0x26, 0x38, 0x2E, 26),
    };

    visuals.widgets.noninteractive.bg_fill = SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, DIVIDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, INK);
    visuals.widgets.noninteractive.rounding = Rounding::same(9.0);

    visuals.widgets.inactive.bg_fill = SURFACE;
    visuals.widgets.inactive.weak_bg_fill = SURFACE;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_STRONG);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, INK);
    visuals.widgets.inactive.rounding = Rounding::same(9.0);

    visuals.widgets.hovered.bg_fill = SURFACE_HOVER;
    visuals.widgets.hovered.weak_bg_fill = SURFACE_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, CHAMPAGNE_GOLD);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, INK);
    visuals.widgets.hovered.rounding = Rounding::same(9.0);

    visuals.widgets.active.bg_fill = GREEN_SOFT;
    visuals.widgets.active.weak_bg_fill = GREEN_SOFT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, GREEN);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, GREEN_INK);
    visuals.widgets.active.rounding = Rounding::same(9.0);

    visuals.selection.bg_fill = GREEN_SOFT;
    visuals.selection.stroke = Stroke::new(1.0_f32, GREEN);
    ctx.set_visuals(visuals);

    ctx.style_mut(|style| {
        style.text_styles.insert(TextStyle::Small, font_regular(13.0));
        style.text_styles.insert(TextStyle::Body, font_regular(15.0));
        style
            .text_styles
            .insert(TextStyle::Button, font_semibold(15.0));
        style
            .text_styles
            .insert(TextStyle::Heading, font_semibold(19.0));
        style.text_styles.insert(
            TextStyle::Monospace,
            FontId::new(14.5, FontFamily::Monospace),
        );
        style.spacing.item_spacing = Vec2::new(8.0, 8.0);
        style.spacing.button_padding = Vec2::new(12.0, 6.0);
        style.spacing.interact_size = Vec2::new(36.0, 34.0);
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
        .rounding(Rounding::same(16.0))
        .inner_margin(Margin::same(padding))
        .shadow(egui::epaint::Shadow {
            offset: Vec2::new(0.0, 6.0),
            blur: 22.0,
            spread: 0.0,
            color: Color32::from_rgba_unmultiplied(0x26, 0x38, 0x2E, 18),
        })
}

pub fn modal_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(Rounding::same(16.0))
        .inner_margin(Margin::same(22.0))
        .shadow(egui::epaint::Shadow {
            offset: Vec2::new(0.0, 12.0),
            blur: 32.0,
            spread: 0.0,
            color: Color32::from_rgba_unmultiplied(0x26, 0x38, 0x2E, 42),
        })
}

pub fn paint_modal_backdrop(ctx: &egui::Context, id: &'static str) -> Response {
    let screen = ctx.screen_rect();
    egui::Area::new(egui::Id::new(id))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter()
                .rect_filled(rect, Rounding::ZERO, Color32::from_black_alpha(92));
            resp
        })
        .inner
}

pub fn confirm_modal(
    ctx: &egui::Context,
    id: &'static str,
    title: &str,
    body: &str,
    confirm_label: &str,
    confirm_variant: ButtonVariant,
    confirm_width: f32,
) -> Option<bool> {
    let backdrop = paint_modal_backdrop(ctx, id);
    let mut confirmed = false;
    let mut cancelled = backdrop.clicked();
    egui::Window::new(format!("{id}_modal"))
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .auto_sized()
        .frame(modal_frame())
        .order(egui::Order::Foreground)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            let content_w = 368.0;
            ui.set_width(content_w);
            ui.set_max_width(content_w);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(rt_semibold(title, 18.5, INK));
                ui.add_space(8.0);
                ui.add(egui::Label::new(rt_regular(body, 15.5, MUTED)).wrap());
                ui.add_space(18.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(content_w, 36.0),
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        if action_button(
                            ui,
                            confirm_label,
                            confirm_variant,
                            true,
                            Some(confirm_width),
                            36.0,
                        )
                        .clicked()
                        {
                            confirmed = true;
                        }
                        ui.add_space(6.0);
                        if action_button(ui, "Hủy", ButtonVariant::Secondary, true, Some(86.0), 36.0)
                            .clicked()
                        {
                            cancelled = true;
                        }
                    },
                );
            });
        });

    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        cancelled = true;
    }
    if confirmed {
        Some(true)
    } else if cancelled {
        Some(false)
    } else {
        None
    }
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
    status_pill_with_icon(ui, tone, label, None);
}

pub fn status_pill_with_icon(
    ui: &mut egui::Ui,
    tone: StatusTone,
    label: &str,
    icon: Option<ButtonIcon>,
) {
    let (dot, bg, border, text_color) = tone.colors();
    let font = font_semibold(14.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font, text_color);
    let pad_x = 12.0;
    let lead_w = if icon.is_some() { 13.0 } else { 7.0 };
    let gap = 6.5;
    let total_w = pad_x * 2.0 + lead_w + gap + galley.size().x;
    let total_h = (galley.size().y + 10.0).max(28.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total_w, total_h), Sense::hover());

    let painter = ui.painter();
    painter.rect(
        rect,
        Rounding::same(total_h * 0.5),
        bg,
        Stroke::new(1.0_f32, border),
    );
    let lead_center = Pos2::new(rect.left() + pad_x + lead_w * 0.5, rect.center().y);
    if let Some(ic) = icon {
        paint_button_icon(painter, lead_center, ic, text_color);
    } else {
        painter.circle_filled(lead_center, 3.5, dot);
    }
    painter.galley(
        Pos2::new(
            rect.left() + pad_x + lead_w + gap,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        text_color,
    );
}

pub fn header_mode_pill(ui: &mut egui::Ui, icon: ButtonIcon, label: &str) {
    let font = font_semibold(14.5);
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font, INK);
    let pad_x = 13.0;
    let icon_w = 14.0;
    let gap = 7.0;
    let total_w = pad_x * 2.0 + icon_w + gap + galley.size().x;
    let total_h = (galley.size().y + 12.0).max(34.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total_w, total_h), Sense::hover());

    let painter = ui.painter();
    painter.rect(
        rect,
        Rounding::same(total_h * 0.5),
        SURFACE,
        Stroke::new(1.0_f32, BORDER),
    );
    paint_button_icon(
        painter,
        Pos2::new(rect.left() + pad_x + icon_w * 0.5, rect.center().y),
        icon,
        GREEN,
    );
    painter.galley(
        Pos2::new(
            rect.left() + pad_x + icon_w + gap,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        INK,
    );
}

pub fn section_accent_bar(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(4.0, 18.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, Rounding::same(2.0), GREEN);
}

pub fn count_badge(ui: &mut egui::Ui, count: usize) {
    egui::Frame::none()
        .fill(SURFACE_SUBTLE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(Rounding::same(99.0))
        .inner_margin(Margin::symmetric(7.0, 2.0))
        .show(ui, |ui| {
            ui.label(rt_semibold(count.to_string(), 13.5, MUTED));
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
    action_button_with_icon(ui, label, variant, enabled, width, height, None)
}

pub fn action_button_with_icon(
    ui: &mut egui::Ui,
    label: &str,
    variant: ButtonVariant,
    enabled: bool,
    width: Option<f32>,
    height: f32,
    icon: Option<ButtonIcon>,
) -> Response {
    let font = font_semibold(15.0);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), Color32::WHITE);
    let icon_space = if icon.is_some() { 18.0 } else { 0.0 };
    let min_w = galley.size().x + 28.0 + icon_space;
    let desired_w = width.map_or_else(|| min_w.max(84.0), |w| w.max(min_w));
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, mut response) = ui.allocate_exact_size(Vec2::new(desired_w, height), sense);
    if enabled {
        response = response.on_hover_cursor(CursorIcon::PointingHand);
    }

    let rounding = height * 0.5;
    let hovered = enabled && response.hovered();
    let pressed = enabled && response.is_pointer_button_down_on();

    let (top_fill, bot_fill, stroke_color, text_color, draw_shadow) = if !enabled {
        (SURFACE_SUBTLE, SURFACE_SUBTLE, BORDER, SUBTLE, false)
    } else {
        match variant {
            ButtonVariant::Primary => {
                let bg = if pressed {
                    GREEN_ACTIVE
                } else if hovered {
                    GREEN_HOVER
                } else {
                    GREEN
                };
                (bg, bg, bg, SURFACE, false)
            }
            ButtonVariant::Gold => {
                let (top, bot) = if pressed {
                    (GOLD_ACTIVE_TOP, GOLD_ACTIVE_BOTTOM)
                } else if hovered {
                    (GOLD_HOVER_TOP, GOLD_HOVER_BOTTOM)
                } else {
                    (GOLD_TOP, GOLD_BOTTOM)
                };
                (top, bot, GOLD_BORDER, SURFACE, !pressed)
            }
            ButtonVariant::GoldSoft => {
                let (top, bot) = if pressed {
                    (GOLD_SOFT_HOVER_BOTTOM, GOLD_SOFT_HOVER_TOP)
                } else if hovered {
                    (GOLD_SOFT_HOVER_TOP, GOLD_SOFT_HOVER_BOTTOM)
                } else {
                    (GOLD_SOFT_TOP, GOLD_SOFT_BOTTOM)
                };
                (top, bot, BORDER_STRONG, INK, false)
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
                    CHAMPAGNE_GOLD
                } else {
                    BORDER
                };
                (bg, bg, border, INK, false)
            }
            ButtonVariant::Danger => {
                let bg = if pressed {
                    DANGER_ACTIVE
                } else if hovered {
                    DANGER_HOVER
                } else {
                    DANGER
                };
                (bg, bg, bg, SURFACE, false)
            }
            ButtonVariant::DangerSoft => {
                let bg = if pressed {
                    Color32::from_rgb(0xF8, 0xDA, 0xDA)
                } else if hovered {
                    Color32::from_rgb(0xFA, 0xE5, 0xE5)
                } else {
                    DANGER_SOFT
                };
                let border = if hovered || pressed {
                    DANGER
                } else {
                    DANGER_BORDER
                };
                (bg, bg, border, DANGER_INK, false)
            }
        }
    };

    let painter = ui.painter();
    if draw_shadow {
        painter.rect_filled(
            rect.translate(Vec2::new(0.0, 2.5)),
            Rounding::same(rounding),
            Color32::from_rgba_unmultiplied(0x9C, 0x74, 0x2F, 42),
        );
    }

    if top_fill == bot_fill {
        painter.rect(
            rect,
            Rounding::same(rounding),
            top_fill,
            Stroke::new(1.0_f32, stroke_color),
        );
    } else {
        paint_vertical_gradient_pill(
            painter,
            rect,
            rounding,
            top_fill,
            bot_fill,
            Stroke::new(1.0_f32, stroke_color),
        );
    }

    let text_galley = painter.layout_no_wrap(label.to_owned(), font, text_color);
    match icon {
        Some(ButtonIcon::ChevronRight) => {
            let gap = 7.0;
            let icon_w = 8.0;
            let total_w = text_galley.size().x + gap + icon_w;
            let start_x = rect.center().x - total_w * 0.5;
            painter.galley(
                Pos2::new(start_x, rect.center().y - text_galley.size().y * 0.5),
                text_galley.clone(),
                text_color,
            );
            paint_button_icon(
                painter,
                Pos2::new(start_x + text_galley.size().x + gap + icon_w * 0.5, rect.center().y),
                ButtonIcon::ChevronRight,
                text_color,
            );
        }
        Some(ic) => {
            let icon_w = 13.0;
            let gap = 7.0;
            let total_w = icon_w + gap + text_galley.size().x;
            let start_x = rect.center().x - total_w * 0.5;
            paint_button_icon(
                painter,
                Pos2::new(start_x + icon_w * 0.5, rect.center().y),
                ic,
                text_color,
            );
            painter.galley(
                Pos2::new(
                    start_x + icon_w + gap,
                    rect.center().y - text_galley.size().y * 0.5,
                ),
                text_galley,
                text_color,
            );
        }
        None => {
            painter.galley(
                Pos2::new(
                    rect.center().x - text_galley.size().x * 0.5,
                    rect.center().y - text_galley.size().y * 0.5,
                ),
                text_galley,
                text_color,
            );
        }
    }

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
        painter.rect(rect, Rounding::same(height * 0.5), fill, stroke);
    }

    let font = if selected {
        font_semibold(15.0)
    } else {
        font_regular(15.0)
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
    let desired_size = Vec2::new(44.0, 24.0);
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
        Color32::from_rgb(0xDF, 0xD8, 0xC6)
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
        Color32::from_rgba_unmultiplied(0x16, 0x4B, 0x37, 36),
    );
    painter.circle_filled(center, radius - 3.0, SURFACE);

    response
}

pub fn notice_banner(ui: &mut egui::Ui, tone: StatusTone, text: &str, dismissible: bool) -> bool {
    let (dot, bg, border, text_color) = tone.colors();
    let mut dismissed = false;
    let outer_w = ui.available_width().max(180.0);

    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::symmetric(12.0, 9.0))
        .show(ui, |ui| {
            let inner_w = (outer_w - 24.0).max(140.0);
            ui.set_width(inner_w);
            ui.horizontal(|ui| {
                let gap = 8.0;
                ui.spacing_mut().item_spacing.x = gap;
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                ui.painter().circle_filled(dot_rect.center(), 3.5, dot);

                let close_w = if dismissible { 22.0 } else { 0.0 };
                let used_gaps = if dismissible { gap * 2.0 } else { gap };
                let text_w = (inner_w - 8.0 - close_w - used_gaps).max(90.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(text_w, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_width(text_w);
                        ui.add(egui::Label::new(rt_regular(text, 14.5, text_color)).wrap());
                    },
                );

                if dismissible {
                    let resp = ui
                        .add_sized(
                            [close_w, 20.0],
                            egui::Button::new(rt_semibold("×", 17.0, text_color)).frame(false),
                        )
                        .on_hover_cursor(CursorIcon::PointingHand);
                    if resp.clicked() {
                        dismissed = true;
                    }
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
        px.copy_from_slice(&[0x16, 0x4B, 0x37, 255]);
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

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let u = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 {
        (f32::from(x) + (f32::from(y) - f32::from(x)) * u)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    Color32::from_rgba_unmultiplied(
        mix(a.r(), b.r()),
        mix(a.g(), b.g()),
        mix(a.b(), b.b()),
        mix(a.a(), b.a()),
    )
}

pub fn paint_vertical_gradient_pill(
    painter: &egui::Painter,
    rect: Rect,
    rounding: f32,
    top: Color32,
    bottom: Color32,
    stroke: Stroke,
) {
    let r = rounding
        .min(rect.width() * 0.5)
        .min(rect.height() * 0.5)
        .max(0.0);
    let mut ring: Vec<Pos2> = Vec::with_capacity(32);
    let steps = 7usize;
    let corners = [
        (
            Pos2::new(rect.right() - r, rect.top() + r),
            -std::f32::consts::FRAC_PI_2,
            0.0_f32,
        ),
        (
            Pos2::new(rect.right() - r, rect.bottom() - r),
            0.0_f32,
            std::f32::consts::FRAC_PI_2,
        ),
        (
            Pos2::new(rect.left() + r, rect.bottom() - r),
            std::f32::consts::FRAC_PI_2,
            std::f32::consts::PI,
        ),
        (
            Pos2::new(rect.left() + r, rect.top() + r),
            std::f32::consts::PI,
            std::f32::consts::PI * 1.5,
        ),
    ];
    for (center, a0, a1) in corners {
        for i in 0..=steps {
            let a = egui::lerp(a0..=a1, i as f32 / steps as f32);
            ring.push(Pos2::new(center.x + r * a.cos(), center.y + r * a.sin()));
        }
    }

    let mut mesh = egui::epaint::Mesh::default();
    let h = rect.height().max(1.0);
    mesh.colored_vertex(rect.center(), lerp_color(top, bottom, 0.5));
    for &pt in &ring {
        let t = ((pt.y - rect.top()) / h).clamp(0.0, 1.0);
        mesh.colored_vertex(pt, lerp_color(top, bottom, t));
    }
    let count = ring.len() as u32;
    for i in 0..count {
        let next = (i + 1) % count;
        mesh.add_triangle(0, 1 + i, 1 + next);
    }
    painter.add(egui::Shape::mesh(mesh));
    painter.rect_stroke(rect, Rounding::same(r), stroke);
}

pub fn paint_button_icon(
    painter: &egui::Painter,
    center: Pos2,
    icon: ButtonIcon,
    color: Color32,
) {
    match icon {
        ButtonIcon::ChevronRight => {
            let stroke = Stroke::new(1.7_f32, color);
            let pts = [
                Pos2::new(center.x - 1.5, center.y - 4.0),
                Pos2::new(center.x + 2.5, center.y),
                Pos2::new(center.x - 1.5, center.y + 4.0),
            ];
            painter.line_segment([pts[0], pts[1]], stroke);
            painter.line_segment([pts[1], pts[2]], stroke);
        }
        ButtonIcon::Refresh => {
            let stroke = Stroke::new(1.4_f32, color);
            let r = 5.0_f32;
            let mut arc_pts = Vec::with_capacity(14);
            for i in 0..=12 {
                let a = egui::lerp(-0.45_f32..=4.4_f32, i as f32 / 12.0);
                arc_pts.push(Pos2::new(center.x + r * a.cos(), center.y + r * a.sin()));
            }
            painter.add(egui::Shape::line(arc_pts, stroke));
            let tip = Pos2::new(center.x + r * (-0.45_f32).cos(), center.y + r * (-0.45_f32).sin());
            painter.line_segment(
                [tip, Pos2::new(tip.x - 3.6, tip.y - 0.5)],
                stroke,
            );
            painter.line_segment(
                [tip, Pos2::new(tip.x + 0.3, tip.y - 3.6)],
                stroke,
            );
        }
        ButtonIcon::Logout => {
            let stroke = Stroke::new(1.35_f32, color);
            let door = [
                Pos2::new(center.x - 0.5, center.y - 5.0),
                Pos2::new(center.x - 4.5, center.y - 5.0),
                Pos2::new(center.x - 4.5, center.y + 5.0),
                Pos2::new(center.x - 0.5, center.y + 5.0),
            ];
            painter.add(egui::Shape::line(door.to_vec(), stroke));
            let arrow_tip = Pos2::new(center.x + 5.0, center.y);
            painter.line_segment([Pos2::new(center.x - 1.5, center.y), arrow_tip], stroke);
            painter.line_segment([Pos2::new(center.x + 2.2, center.y - 2.8), arrow_tip], stroke);
            painter.line_segment([Pos2::new(center.x + 2.2, center.y + 2.8), arrow_tip], stroke);
        }
        ButtonIcon::IdCard => {
            let stroke = Stroke::new(1.25_f32, color);
            let card = Rect::from_center_size(center, Vec2::new(13.0, 9.5));
            painter.rect_stroke(card, Rounding::same(2.0), stroke);
            painter.circle_filled(Pos2::new(card.left() + 3.8, card.center().y - 0.6), 1.4, color);
            painter.line_segment(
                [
                    Pos2::new(card.left() + 7.0, card.center().y - 1.5),
                    Pos2::new(card.right() - 2.2, card.center().y - 1.5),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(card.left() + 7.0, card.center().y + 1.5),
                    Pos2::new(card.right() - 3.2, card.center().y + 1.5),
                ],
                stroke,
            );
        }
        ButtonIcon::Camera => {
            let stroke = Stroke::new(1.25_f32, color);
            let body = Rect::from_center_size(Pos2::new(center.x, center.y + 0.6), Vec2::new(12.5, 8.5));
            painter.rect_stroke(body, Rounding::same(2.0), stroke);
            painter.circle_stroke(body.center(), 2.2, stroke);
            painter.line_segment(
                [
                    Pos2::new(center.x - 2.2, body.top() - 1.6),
                    Pos2::new(center.x + 2.2, body.top() - 1.6),
                ],
                stroke,
            );
        }
        ButtonIcon::Clock => {
            let stroke = Stroke::new(1.25_f32, color);
            painter.circle_stroke(center, 5.0, stroke);
            painter.line_segment(
                [center, Pos2::new(center.x, center.y - 2.8)],
                stroke,
            );
            painter.line_segment(
                [center, Pos2::new(center.x + 2.3, center.y + 1.1)],
                stroke,
            );
        }
    }
}

pub fn paint_viewfinder_corners(
    painter: &egui::Painter,
    rect: Rect,
    arm: f32,
    stroke: Stroke,
) {
    for (corner, sx, sy) in [
        (rect.left_top(), 1.0_f32, 1.0_f32),
        (rect.right_top(), -1.0_f32, 1.0_f32),
        (rect.left_bottom(), 1.0_f32, -1.0_f32),
        (rect.right_bottom(), -1.0_f32, -1.0_f32),
    ] {
        painter.line_segment([corner, Pos2::new(corner.x + sx * arm, corner.y)], stroke);
        painter.line_segment([corner, Pos2::new(corner.x, corner.y + sy * arm)], stroke);
    }
}

pub fn paint_cccd_empty_illustration(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(88.0, 62.0), Sense::hover());
    let painter = ui.painter();
    let center = rect.center();

    // Viewfinder corner brackets in Champagne Gold
    let frame_rect = Rect::from_center_size(center, Vec2::new(72.0, 50.0));
    paint_viewfinder_corners(
        painter,
        frame_rect,
        9.0_f32,
        Stroke::new(2.2_f32, CHAMPAGNE_GOLD),
    );

    // Card surface inside viewfinder
    let card_rect = Rect::from_center_size(
        Pos2::new(center.x - 2.0, center.y - 1.0),
        Vec2::new(50.0, 32.0),
    );
    painter.rect(
        card_rect,
        Rounding::same(5.0),
        SURFACE,
        Stroke::new(1.2_f32, BORDER_STRONG),
    );

    // Avatar silhouette on left of ID card
    let avatar_x = card_rect.left() + 13.5;
    let avatar_y = card_rect.center().y - 4.0;
    painter.circle_filled(Pos2::new(avatar_x, avatar_y), 4.2, CHAMPAGNE_GOLD);
    painter.rect_filled(
        Rect::from_center_size(
            Pos2::new(avatar_x, avatar_y + 8.5),
            Vec2::new(13.0, 7.5),
        ),
        Rounding {
            nw: 6.0,
            ne: 6.0,
            sw: 2.0,
            se: 2.0,
        },
        CHAMPAGNE_GOLD,
    );

    // Three data lines on right of ID card
    let line_x0 = card_rect.left() + 24.5;
    let line_x1 = card_rect.right() - 6.5;
    let line_stroke = Stroke::new(2.4_f32, Color32::from_rgb(0xDB, 0xBE, 0x84));
    for (idx, dy) in [-6.5_f32, 0.0_f32, 6.5_f32].iter().enumerate() {
        let end_x = if idx == 2 { line_x1 - 5.0 } else { line_x1 };
        painter.line_segment(
            [
                Pos2::new(line_x0, card_rect.center().y + dy),
                Pos2::new(end_x, card_rect.center().y + dy),
            ],
            line_stroke,
        );
    }

    // Champagne Gold checkmark badge at bottom-right of card
    let badge_c = Pos2::new(card_rect.right() - 1.0, card_rect.bottom() - 1.0);
    painter.circle_filled(badge_c, 10.5, SURFACE);
    painter.circle_filled(badge_c, 9.0, CHAMPAGNE_GOLD);
    let check_stroke = Stroke::new(2.0_f32, SURFACE);
    let p0 = Pos2::new(badge_c.x - 4.0, badge_c.y + 0.2);
    let p1 = Pos2::new(badge_c.x - 1.0, badge_c.y + 3.2);
    let p2 = Pos2::new(badge_c.x + 4.3, badge_c.y - 2.6);
    painter.line_segment([p0, p1], check_stroke);
    painter.line_segment([p1, p2], check_stroke);
}

pub fn create_botanical_bg_texture(ctx: &egui::Context) -> TextureHandle {
    let w = 640usize;
    let h = 380usize;
    let mut pixels = vec![0u8; w * h * 4];

    // Predefined soft background leaf silhouettes (cx, cy, angle_rad, half_len, half_wid, strength)
    let soft_leaves: [(f32, f32, f32, f32, f32, f32); 9] = [
        (0.11, 0.44, -0.75, 0.11, 0.032, 0.16),
        (0.06, 0.56, -1.10, 0.10, 0.028, 0.14),
        (0.16, 0.52, -0.45, 0.09, 0.026, 0.12),
        (0.84, 0.14, 2.35, 0.12, 0.033, 0.15),
        (0.91, 0.22, 2.65, 0.11, 0.030, 0.16),
        (0.76, 0.22, 2.15, 0.095, 0.025, 0.11),
        (0.89, 0.58, 2.45, 0.11, 0.029, 0.12),
        (0.14, 0.84, 0.65, 0.105, 0.030, 0.14),
        (0.20, 0.90, 0.42, 0.09, 0.025, 0.12),
    ];

    for y in 0..h {
        let ny = y as f32 / (h - 1) as f32;
        for x in 0..w {
            let nx = x as f32 / (w - 1) as f32;

            // Luminous center radial gradient: Warm White (#FFFDF7) -> Ivory (#FAF8EF)
            let dx = (nx - 0.48) * 1.15;
            let dy = ny - 0.44;
            let dist = (dx * dx + dy * dy).sqrt().clamp(0.0, 1.0);
            let mut r = 255.0 - 5.0 * dist;
            let mut g = 253.0 - 5.0 * dist;
            let mut b = 247.0 - 9.0 * dist;

            // Subtle Champagne Gold corner ambient warmth
            let bl_glow = (1.0 - (nx * 1.4).min(1.0)) * ((ny - 0.45).max(0.0) / 0.55);
            let br_glow = ((nx - 0.45).max(0.0) / 0.55) * ((ny - 0.50).max(0.0) / 0.50);
            let tl_glow = (1.0 - (nx * 1.8).min(1.0)) * (1.0 - (ny * 2.2).min(1.0));
            let warm = (bl_glow * 0.55 + br_glow * 0.85 + tl_glow * 0.65).clamp(0.0, 1.0);
            r -= warm * 10.0;
            g -= warm * 20.0;
            b -= warm * 46.0;

            // Soft defocused sage leaf shadows
            let mut leaf_mask = 0.0_f32;
            for &(cx, cy, ang, hl, hw, strength) in &soft_leaves {
                let vx = nx - cx;
                let vy = (ny - cy) * (h as f32 / w as f32);
                let ca = ang.cos();
                let sa = ang.sin();
                let lx = vx * ca + vy * sa;
                let ly = -vx * sa + vy * ca;
                let u = lx / hl;
                if u.abs() < 1.0 {
                    let profile = (1.0 - u * u).max(0.0);
                    let w_here = hw * profile.powf(0.65) + 0.004;
                    let v = ly / w_here;
                    let d = (u * u * 0.85 + v * v).clamp(0.0, 1.5);
                    if d < 1.0 {
                        let s = (1.0 - d) * (1.0 - d) * strength;
                        leaf_mask = leaf_mask.max(s);
                    }
                }
            }

            if leaf_mask > 0.0 {
                // Blend toward muted Botanical Green mist (#8AA48F)
                r = r * (1.0 - leaf_mask) + 150.0 * leaf_mask;
                g = g * (1.0 - leaf_mask) + 174.0 * leaf_mask;
                b = b * (1.0 - leaf_mask) + 150.0 * leaf_mask;
            }

            let idx = (y * w + x) * 4;
            pixels[idx] = r.round().clamp(0.0, 255.0) as u8;
            pixels[idx + 1] = g.round().clamp(0.0, 255.0) as u8;
            pixels[idx + 2] = b.round().clamp(0.0, 255.0) as u8;
            pixels[idx + 3] = 255;
        }
    }

    let img = ColorImage::from_rgba_unmultiplied([w, h], &pixels);
    ctx.load_texture("vietsage_botanical_bg", img, TextureOptions::LINEAR)
}

fn cubic_bezier(p: [Pos2; 4], t: f32) -> Pos2 {
    let u = 1.0 - t;
    let uu = u * u;
    let tt = t * t;
    let a = uu * u;
    let b = 3.0 * uu * t;
    let c = 3.0 * u * tt;
    let d = tt * t;
    Pos2::new(
        a * p[0].x + b * p[1].x + c * p[2].x + d * p[3].x,
        a * p[0].y + b * p[1].y + c * p[2].y + d * p[3].y,
    )
}

#[allow(clippy::too_many_arguments)]
fn paint_bezier_ribbon(
    painter: &egui::Painter,
    upper: [Pos2; 4],
    lower: [Pos2; 4],
    c_upper_start: Color32,
    c_upper_end: Color32,
    c_lower_start: Color32,
    c_lower_end: Color32,
    rim_stroke: Option<Stroke>,
) {
    let steps = 40usize;
    let mut mesh = egui::epaint::Mesh::default();
    let mut rim_pts = Vec::with_capacity(steps + 1);

    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let up = cubic_bezier(upper, t);
        let lo = cubic_bezier(lower, t);
        rim_pts.push(up);
        mesh.colored_vertex(up, lerp_color(c_upper_start, c_upper_end, t));
        mesh.colored_vertex(lo, lerp_color(c_lower_start, c_lower_end, t));
    }
    for i in 0..(steps as u32) {
        let i0 = i * 2;
        mesh.add_triangle(i0, i0 + 1, i0 + 2);
        mesh.add_triangle(i0 + 1, i0 + 3, i0 + 2);
    }
    painter.add(egui::Shape::mesh(mesh));
    if let Some(stroke) = rim_stroke {
        painter.add(egui::Shape::line(rim_pts, stroke));
    }
}

fn paint_botanical_leaf(
    painter: &egui::Painter,
    base: Pos2,
    tip: Pos2,
    half_width: f32,
    light_col: Color32,
    dark_col: Color32,
    vein_col: Color32,
) {
    let axis = tip - base;
    let len = axis.length();
    if len < 2.0 {
        return;
    }
    let u = axis / len;
    let v = Vec2::new(-u.y, u.x);
    let steps = 14usize;

    let mut mesh = egui::epaint::Mesh::default();
    let mut mid_pts = Vec::with_capacity(steps + 1);

    for i in 0..=steps {
        let s = i as f32 / steps as f32;
        let curve = len * 0.055 * (s * std::f32::consts::PI).sin();
        let mid = base + u * (len * s) + v * curve;
        let w = half_width * (s * std::f32::consts::PI).sin().powf(0.75) * (1.0 - 0.14 * s);
        let left = mid - v * w;
        let right = mid + v * w;
        mid_pts.push(mid);

        let mid_c = lerp_color(light_col, dark_col, 0.35 + 0.25 * s);
        mesh.colored_vertex(mid, mid_c);
        mesh.colored_vertex(left, lerp_color(light_col, dark_col, 0.25 * s));
        mesh.colored_vertex(right, lerp_color(dark_col, DEEP_FOREST, 0.25 * s));
    }

    for i in 0..(steps as u32) {
        let a = i * 3;
        let b = (i + 1) * 3;
        mesh.add_triangle(a, a + 1, b);
        mesh.add_triangle(a + 1, b + 1, b);
        mesh.add_triangle(a, b, a + 2);
        mesh.add_triangle(a + 2, b, b + 2);
    }
    painter.add(egui::Shape::mesh(mesh));
    painter.add(egui::Shape::line(mid_pts, Stroke::new(1.0_f32, vein_col)));
}

pub fn paint_botanical_background(
    ctx: &egui::Context,
    bg_texture: Option<&TextureHandle>,
) {
    let screen = ctx.screen_rect();
    let painter = ctx.layer_painter(egui::LayerId::background());
    if let Some(tex) = bg_texture {
        painter.image(
            tex.id(),
            screen,
            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
            Color32::WHITE,
        );
    } else {
        painter.rect_filled(screen, Rounding::ZERO, IVORY);
    }

    let w = screen.width().max(320.0);
    let h = screen.height().max(240.0);
    let o = screen.min;
    let p = |rx: f32, ry: f32| Pos2::new(o.x + w * rx, o.y + h * ry);

    // Top-left sweeping Soft Gold & Deep Forest ribbon behind header corner
    paint_bezier_ribbon(
        &painter,
        [p(-0.02, 0.21), p(0.08, 0.14), p(0.18, 0.07), p(0.30, -0.02)],
        [p(-0.02, 0.26), p(0.10, 0.18), p(0.22, 0.09), p(0.35, -0.02)],
        Color32::from_rgba_unmultiplied(0xE8, 0xD5, 0xA8, 175),
        Color32::from_rgba_unmultiplied(0xF6, 0xEA, 0xCE, 120),
        Color32::from_rgba_unmultiplied(0xC9, 0xA1, 0x5B, 145),
        Color32::from_rgba_unmultiplied(0xE8, 0xD5, 0xA8, 80),
        Some(Stroke::new(
            1.1_f32,
            Color32::from_rgba_unmultiplied(0xC9, 0xA1, 0x5B, 185),
        )),
    );
    paint_bezier_ribbon(
        &painter,
        [p(-0.02, -0.02), p(0.06, 0.02), p(0.12, 0.04), p(0.22, -0.02)],
        [p(-0.02, 0.16), p(0.07, 0.11), p(0.14, 0.05), p(0.26, -0.02)],
        Color32::from_rgba_unmultiplied(0x16, 0x4B, 0x37, 210),
        Color32::from_rgba_unmultiplied(0x28, 0x67, 0x47, 170),
        Color32::from_rgba_unmultiplied(0x28, 0x67, 0x47, 185),
        Color32::from_rgba_unmultiplied(0x16, 0x4B, 0x37, 150),
        Some(Stroke::new(
            1.1_f32,
            Color32::from_rgba_unmultiplied(0xE8, 0xD5, 0xA8, 180),
        )),
    );

    // Bottom-left gentle ivory-gold wave & leaf accents
    paint_bezier_ribbon(
        &painter,
        [p(-0.02, 0.84), p(0.10, 0.87), p(0.22, 0.94), p(0.36, 1.02)],
        [p(-0.02, 1.02), p(0.12, 1.02), p(0.25, 1.02), p(0.40, 1.02)],
        Color32::from_rgba_unmultiplied(0xEE, 0xDF, 0xBB, 150),
        Color32::from_rgba_unmultiplied(0xFA, 0xF4, 0xE2, 110),
        Color32::from_rgba_unmultiplied(0xE0, 0xC8, 0x90, 150),
        Color32::from_rgba_unmultiplied(0xF6, 0xEC, 0xD2, 95),
        Some(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(0xC9, 0xA1, 0x5B, 145),
        )),
    );

    // Bottom-right sweeping gold & Deep Forest botanical waves
    paint_bezier_ribbon(
        &painter,
        [p(0.42, 1.02), p(0.62, 0.88), p(0.80, 0.78), p(1.02, 0.67)],
        [p(0.50, 1.02), p(0.68, 0.93), p(0.84, 0.85), p(1.02, 0.77)],
        Color32::from_rgba_unmultiplied(0xF4, 0xE6, 0xC3, 175),
        Color32::from_rgba_unmultiplied(0xDF, 0xBF, 0x7E, 195),
        Color32::from_rgba_unmultiplied(0xE8, 0xD5, 0xA8, 165),
        Color32::from_rgba_unmultiplied(0xC9, 0xA1, 0x5B, 185),
        Some(Stroke::new(
            1.2_f32,
            Color32::from_rgba_unmultiplied(0xC9, 0xA1, 0x5B, 195),
        )),
    );
    paint_bezier_ribbon(
        &painter,
        [p(0.52, 1.02), p(0.70, 0.92), p(0.85, 0.83), p(1.02, 0.74)],
        [p(0.66, 1.02), p(0.80, 0.98), p(0.92, 0.95), p(1.02, 0.92)],
        Color32::from_rgba_unmultiplied(0x28, 0x67, 0x47, 225),
        Color32::from_rgba_unmultiplied(0x16, 0x4B, 0x37, 235),
        Color32::from_rgba_unmultiplied(0x16, 0x4B, 0x37, 240),
        Color32::from_rgba_unmultiplied(0x10, 0x3A, 0x2A, 245),
        Some(Stroke::new(
            1.25_f32,
            Color32::from_rgba_unmultiplied(0xE8, 0xD5, 0xA8, 200),
        )),
    );
    paint_bezier_ribbon(
        &painter,
        [p(0.72, 1.02), p(0.84, 0.97), p(0.93, 0.92), p(1.02, 0.88)],
        [p(0.84, 1.02), p(0.92, 1.02), p(0.98, 1.02), p(1.02, 1.02)],
        Color32::from_rgba_unmultiplied(0xE8, 0xD5, 0xA8, 190),
        Color32::from_rgba_unmultiplied(0xC9, 0xA1, 0x5B, 210),
        Color32::from_rgba_unmultiplied(0xF6, 0xEB, 0xCF, 210),
        Color32::from_rgba_unmultiplied(0xE8, 0xD5, 0xA8, 220),
        Some(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(0xFF, 0xFD, 0xF7, 175),
        )),
    );

    // Corner botanical leaves (crisp & graceful, anchored strictly at outer corners)
    let leaf_light = Color32::from_rgba_unmultiplied(0x52, 0xA8, 0x5A, 215);
    let leaf_mid = Color32::from_rgba_unmultiplied(0x28, 0x67, 0x47, 225);
    let leaf_deep = Color32::from_rgba_unmultiplied(0x16, 0x4B, 0x37, 230);
    let leaf_vein = Color32::from_rgba_unmultiplied(0xE8, 0xD5, 0xA8, 165);

    // Top-left leaves
    paint_botanical_leaf(&painter, p(0.01, -0.01), p(0.06, 0.13), 12.0, leaf_light, leaf_mid, leaf_vein);
    paint_botanical_leaf(&painter, p(0.03, -0.01), p(0.11, 0.08), 10.0, leaf_mid, leaf_deep, leaf_vein);

    // Top-right soft foliage tucked behind header
    let soft_leaf_l = Color32::from_rgba_unmultiplied(0x52, 0xA8, 0x5A, 110);
    let soft_leaf_d = Color32::from_rgba_unmultiplied(0x28, 0x67, 0x47, 125);
    let soft_vein = Color32::from_rgba_unmultiplied(0xE8, 0xD5, 0xA8, 90);
    paint_botanical_leaf(&painter, p(0.84, 0.00), p(0.78, 0.11), 9.5, soft_leaf_l, soft_leaf_d, soft_vein);
    paint_botanical_leaf(&painter, p(0.88, 0.01), p(0.82, 0.13), 11.0, soft_leaf_l, soft_leaf_d, soft_vein);
    paint_botanical_leaf(&painter, p(0.95, 0.02), p(0.90, 0.12), 10.0, soft_leaf_l, soft_leaf_d, soft_vein);

    // Bottom-left delicate corner leaves
    paint_botanical_leaf(&painter, p(0.01, 0.99), p(0.06, 0.87), 10.5, soft_leaf_l, soft_leaf_d, soft_vein);
    paint_botanical_leaf(&painter, p(0.03, 1.00), p(0.11, 0.91), 9.0, soft_leaf_l, soft_leaf_d, soft_vein);

    // Bottom-right lush corner leaves
    paint_botanical_leaf(&painter, p(0.97, 0.99), p(0.89, 0.81), 14.0, leaf_light, leaf_mid, leaf_vein);
    paint_botanical_leaf(&painter, p(0.99, 0.95), p(0.85, 0.87), 11.5, leaf_mid, leaf_deep, leaf_vein);
    paint_botanical_leaf(&painter, p(0.98, 0.91), p(0.92, 0.77), 10.0, leaf_light, leaf_deep, leaf_vein);
}
