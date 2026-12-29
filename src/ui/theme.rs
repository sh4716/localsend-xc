//! LocalSend 青绿（Teal）浅色/暗黑双主题配色、组件样式与系统简体中文字体自动探测。

use crate::app::config::ThemeMode;
use iced::border::Radius;
use iced::widget::{button, container, pick_list, progress_bar, text_input};
use iced::{Background, Border, Color, Font, Shadow, Theme};
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub sidebar_bg: Color,
    pub main_bg: Color,
    pub card_bg: Color,
    pub card_hover: Color,
    pub card_border: Color,
    pub primary: Color,
    pub primary_hover: Color,
    pub primary_soft_bg: Color,
    pub primary_soft_fg: Color,
    pub text: Color,
    pub muted: Color,
    pub input_bg: Color,
    pub input_border: Color,
    pub danger: Color,
    pub danger_bg: Color,
    pub success: Color,
    pub success_bg: Color,
    pub warning_bg: Color,
    pub warning_fg: Color,
    pub icon_hex: &'static str,
    pub primary_hex: &'static str,
    pub muted_hex: &'static str,
    pub is_dark: bool,
}

const fn hex(rgb: u32) -> Color {
    Color::from_rgb(
        ((rgb >> 16) & 0xFF) as f32 / 255.0,
        ((rgb >> 8) & 0xFF) as f32 / 255.0,
        (rgb & 0xFF) as f32 / 255.0,
    )
}

pub fn palette(mode: ThemeMode) -> Palette {
    match mode {
        ThemeMode::Light => Palette {
            sidebar_bg: hex(0xE8F4F2),
            main_bg: hex(0xF6FAFA),
            card_bg: hex(0xFFFFFF),
            card_hover: hex(0xF0F9F8),
            card_border: hex(0xD4E6E3),
            primary: hex(0x00897B),
            primary_hover: hex(0x00695C),
            primary_soft_bg: hex(0xD8F0EC),
            primary_soft_fg: hex(0x005B4F),
            text: hex(0x102A27),
            muted: hex(0x5A7370),
            input_bg: hex(0xFFFFFF),
            input_border: hex(0xC2DBD7),
            danger: hex(0xD32F2F),
            danger_bg: hex(0xFDECEC),
            success: hex(0x2E7D32),
            success_bg: hex(0xE8F5E9),
            warning_bg: hex(0xFFF8E1),
            warning_fg: hex(0x8D6E00),
            icon_hex: "#102A27",
            primary_hex: "#00897B",
            muted_hex: "#5A7370",
            is_dark: false,
        },
        ThemeMode::Dark => Palette {
            sidebar_bg: hex(0x121A1A),
            main_bg: hex(0x172121),
            card_bg: hex(0x1F2C2C),
            card_hover: hex(0x263636),
            card_border: hex(0x2E4040),
            primary: hex(0x26A69A),
            primary_hover: hex(0x4DB6AC),
            primary_soft_bg: hex(0x1B3B38),
            primary_soft_fg: hex(0x80CBC4),
            text: hex(0xE6F2F0),
            muted: hex(0x8FA9A6),
            input_bg: hex(0x182323),
            input_border: hex(0x324747),
            danger: hex(0xEF5350),
            danger_bg: hex(0x3B1E1E),
            success: hex(0x66BB6A),
            success_bg: hex(0x1B3320),
            warning_bg: hex(0x332B14),
            warning_fg: hex(0xFFD54F),
            icon_hex: "#E6F2F0",
            primary_hex: "#26A69A",
            muted_hex: "#8FA9A6",
            is_dark: true,
        },
    }
}

pub fn iced_theme(mode: ThemeMode) -> Theme {
    match mode {
        ThemeMode::Light => Theme::Light,
        ThemeMode::Dark => Theme::Dark,
    }
}

/// 探测系统已有简体中文字体，返回 `(Font, Option<Vec<u8>>)`。
/// 优先选用系统已安装的简体中文字体，不打包任何商用字体，避免中文方块乱码。
pub fn detect_preferred_sc_font() -> (Font, Option<Vec<u8>>) {
    static PREFERRED: OnceLock<(Font, Option<Vec<u8>>)> = OnceLock::new();
    PREFERRED
        .get_or_init(|| {
            let mut db = fontdb::Database::new();
            db.load_system_fonts();

            #[cfg(target_os = "windows")]
            let candidates: &[&str] = &[
                "Microsoft YaHei UI",
                "Microsoft YaHei",
                "Noto Sans CJK SC",
                "Source Han Sans SC",
                "SimHei",
                "PingFang SC",
            ];
            #[cfg(not(target_os = "windows"))]
            let candidates: &[&str] = &[
                "Noto Sans CJK SC",
                "Noto Sans SC",
                "Source Han Sans SC",
                "Source Han Sans CN",
                "WenQuanYi Micro Hei",
                "WenQuanYi Zen Hei",
                "Droid Sans Fallback",
                "AR PL UMing CN",
                "Microsoft YaHei",
            ];

            for cand in candidates {
                if let Some(face) = db.faces().find(|face| {
                    face.families
                        .iter()
                        .any(|(fam, _)| fam.eq_ignore_ascii_case(cand))
                }) {
                    let bytes = match &face.source {
                        fontdb::Source::File(p) => std::fs::read(p).ok(),
                        fontdb::Source::Binary(b) => Some(b.as_ref().as_ref().to_vec()),
                        fontdb::Source::SharedFile(p, _) => std::fs::read(p).ok(),
                    };
                    tracing::info!("匹配到系统简体中文字体: {cand}");
                    return (Font::with_name(cand), bytes);
                }
            }
            tracing::warn!("未匹配到常见简体中文字体，回退至默认字体");
            (Font::DEFAULT, None)
        })
        .clone()
}

pub fn sidebar_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.sidebar_bg)),
        text_color: Some(p.text),
        border: Border {
            color: p.card_border,
            width: 0.0,
            radius: Radius::from(0.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn main_bg_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.main_bg)),
        text_color: Some(p.text),
        border: Border::default(),
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn card_style(p: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(p.card_bg)),
        text_color: Some(p.text),
        border: Border {
            color: p.card_border,
            width: 1.0,
            radius: Radius::from(12.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn pill_style(bg: Color, fg: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(bg)),
        text_color: Some(fg),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: Radius::from(999.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn banner_style(bg: Color, fg: Color, border_color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(bg)),
        text_color: Some(fg),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: Radius::from(8.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn modal_backdrop_style() -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(Color::from_rgba(0.0, 0.0, 0.0, 0.48))),
        ..Default::default()
    }
}

pub fn nav_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            Some(Background::Color(p.primary_soft_bg))
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            Some(Background::Color(p.card_hover))
        } else {
            None
        };
        button::Style {
            background: bg,
            text_color: if active { p.primary_soft_fg } else { p.text },
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: Radius::from(10.0),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn primary_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered | button::Status::Pressed => p.primary_hover,
            button::Status::Disabled => p.card_border,
            _ => p.primary,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: Color::WHITE,
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn soft_btn_style(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let (bg, fg) = if active {
            (p.primary, Color::WHITE)
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            (p.primary_soft_bg, p.primary_soft_fg)
        } else {
            (p.card_bg, p.text)
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border {
                color: if active { p.primary } else { p.card_border },
                width: 1.0,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn danger_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered | button::Status::Pressed => p.danger,
            _ => p.danger_bg,
        };
        let fg = match status {
            button::Status::Hovered | button::Status::Pressed => Color::WHITE,
            _ => p.danger,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: Border {
                color: p.danger,
                width: 1.0,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn device_card_btn_style(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered | button::Status::Pressed => p.card_hover,
            _ => p.card_bg,
        };
        let border_color = match status {
            button::Status::Hovered | button::Status::Pressed => p.primary,
            _ => p.card_border,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.text,
            border: Border {
                color: border_color,
                width: 1.0,
                radius: Radius::from(12.0),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn input_style(p: Palette) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, status| {
        let border_color = match status {
            text_input::Status::Focused { .. } | text_input::Status::Hovered => p.primary,
            _ => p.input_border,
        };
        text_input::Style {
            background: Background::Color(p.input_bg),
            border: Border {
                color: border_color,
                width: 1.0,
                radius: Radius::from(8.0),
            },
            icon: p.muted,
            placeholder: p.muted,
            value: p.text,
            selection: p.primary_soft_bg,
        }
    }
}

pub fn progress_style(p: Palette) -> impl Fn(&Theme) -> progress_bar::Style {
    move |_| progress_bar::Style {
        background: Background::Color(p.primary_soft_bg),
        bar: Background::Color(p.primary),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: Radius::from(6.0),
        },
    }
}

pub fn pick_list_style(p: Palette) -> impl Fn(&Theme, pick_list::Status) -> pick_list::Style {
    move |_, status| {
        let border_color = match status {
            pick_list::Status::Hovered | pick_list::Status::Opened { .. } => p.primary,
            _ => p.input_border,
        };
        pick_list::Style {
            text_color: p.text,
            placeholder_color: p.muted,
            handle_color: p.primary,
            background: Background::Color(p.input_bg),
            border: Border {
                color: border_color,
                width: 1.0,
                radius: Radius::from(8.0),
            },
        }
    }
}
