//! 纯 SVG 矢量图标（零 PNG/JPEG 解码依赖，原创青绿几何风格，不使用官方商标 Logo）。

use iced::widget::svg;
use iced::Length;
use qrcode::{Color as QrColor, QrCode};

/// 纯 Rust 矢量 SVG 二维码生成（零 PNG/JPEG 依赖，任意 DPI 清晰锐利）。
pub fn qr_svg<'a>(payload: &str, size: f32) -> svg::Svg<'a> {
    let svg_str = match QrCode::new(payload.as_bytes()) {
        Ok(code) => {
            let width = code.width();
            let quiet = 2usize;
            let total = width + quiet * 2;
            let mut path = String::with_capacity(width * width * 8);
            for y in 0..width {
                for x in 0..width {
                    if code[(x, y)] == QrColor::Dark {
                        let px = x + quiet;
                        let py = y + quiet;
                        path.push_str(&format!("M{px},{py}h1v1h-1z"));
                    }
                }
            }
            format!(
                r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" shape-rendering="crispEdges">
  <rect width="{total}" height="{total}" fill="#FFFFFF"/>
  <path d="{path}" fill="#102A27"/>
</svg>"##
            )
        }
        Err(_) => r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" fill="#EEE"/></svg>"##.to_string(),
    };
    svg::Svg::new(svg::Handle::from_memory(svg_str.into_bytes()))
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
}

/// 原创青绿局域网波纹快传徽标（用于接收页居中展示与侧栏顶部）。
pub fn brand_emblem<'a>(primary: &str, soft: &str, size: f32) -> svg::Svg<'a> {
    let data = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
  <circle cx="64" cy="64" r="58" fill="{soft}" opacity="0.55"/>
  <circle cx="64" cy="64" r="44" fill="none" stroke="{primary}" stroke-width="3.5" stroke-dasharray="10 7" opacity="0.7"/>
  <circle cx="64" cy="64" r="30" fill="{primary}"/>
  <path d="M52 68 L64 52 L76 68" fill="none" stroke="#FFFFFF" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
  <line x1="64" y1="54" x2="64" y2="79" stroke="#FFFFFF" stroke-width="5" stroke-linecap="round"/>
</svg>"##
    );
    svg::Svg::new(svg::Handle::from_memory(data.into_bytes()))
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
}

pub fn icon<'a>(name: &str, color: &str, size: f32) -> svg::Svg<'a> {
    let body = match name {
        "receive" => format!(
            r##"<path d="M12 3v12m0 0l-4.5-4.5M12 15l4.5-4.5" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
<path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round"/>"##
        ),
        "send" => format!(
            r##"<path d="M21 3L10 14" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round"/>
<polygon points="21,3 14,21 10,14 3,10" fill="none" stroke="{color}" stroke-width="2" stroke-linejoin="round"/>"##
        ),
        "settings" => format!(
            r##"<circle cx="12" cy="12" r="3.2" fill="none" stroke="{color}" stroke-width="1.9"/>
<path d="M12 2.8v2.4M12 18.8v2.4M4.3 7.4l2.1 1.2M17.6 15.4l2.1 1.2M2.8 12h2.4M18.8 12h2.4M4.3 16.6l2.1-1.2M17.6 8.6l2.1-1.2" stroke="{color}" stroke-width="2" stroke-linecap="round"/>
<circle cx="12" cy="12" r="7" fill="none" stroke="{color}" stroke-width="1.7"/>"##
        ),
        "file" => format!(
            r##"<path d="M6 3h8l5 5v13H6z" fill="none" stroke="{color}" stroke-width="1.9" stroke-linejoin="round"/>
<polyline points="14,3 14,8 19,8" fill="none" stroke="{color}" stroke-width="1.9" stroke-linejoin="round"/>"##
        ),
        "folder" => format!(
            r##"<path d="M3 6a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" fill="none" stroke="{color}" stroke-width="1.9" stroke-linejoin="round"/>"##
        ),
        "text" => format!(
            r##"<path d="M4 6h16M4 12h12M4 18h8" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round"/>"##
        ),
        "clipboard" => format!(
            r##"<rect x="5" y="4" width="14" height="17" rx="2" fill="none" stroke="{color}" stroke-width="1.9"/>
<path d="M9 4V2.8h6V4" fill="none" stroke="{color}" stroke-width="1.9" stroke-linecap="round"/>"##
        ),
        "refresh" => format!(
            r##"<path d="M20 11a8 8 0 1 0 2 5.3" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round"/>
<polyline points="20,5 20,11 14,11" fill="none" stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>"##
        ),
        "radar" => format!(
            r##"<circle cx="12" cy="12" r="9" fill="none" stroke="{color}" stroke-width="1.8"/>
<circle cx="12" cy="12" r="4.5" fill="none" stroke="{color}" stroke-width="1.6"/>
<line x1="12" y1="12" x2="18.5" y2="5.5" stroke="{color}" stroke-width="2" stroke-linecap="round"/>"##
        ),
        "ip" => format!(
            r##"<circle cx="12" cy="12" r="9" fill="none" stroke="{color}" stroke-width="1.8"/>
<line x1="3" y1="12" x2="21" y2="12" stroke="{color}" stroke-width="1.6"/>
<ellipse cx="12" cy="12" rx="4" ry="9" fill="none" stroke="{color}" stroke-width="1.6"/>"##
        ),
        "lock" => format!(
            r##"<rect x="5" y="11" width="14" height="10" rx="2" fill="none" stroke="{color}" stroke-width="1.9"/>
<path d="M8 11V7.5a4 4 0 0 1 8 0V11" fill="none" stroke="{color}" stroke-width="1.9"/>"##
        ),
        "mobile" => format!(
            r##"<rect x="7" y="2.5" width="10" height="19" rx="2" fill="none" stroke="{color}" stroke-width="1.9"/>
<circle cx="12" cy="18" r="1" fill="{color}"/>"##
        ),
        "desktop" => format!(
            r##"<rect x="3" y="4" width="18" height="12" rx="2" fill="none" stroke="{color}" stroke-width="1.9"/>
<line x1="8" y1="20" x2="16" y2="20" stroke="{color}" stroke-width="2" stroke-linecap="round"/>
<line x1="12" y1="16" x2="12" y2="20" stroke="{color}" stroke-width="2"/>"##
        ),
        "star" => format!(
            r##"<polygon points="12,3 14.9,8.8 21,9.7 16.5,14 17.6,20.2 12,17.2 6.4,20.2 7.5,14 3,9.7 9.1,8.8" fill="none" stroke="{color}" stroke-width="1.8" stroke-linejoin="round"/>"##
        ),
        "star_filled" => format!(
            r##"<polygon points="12,3 14.9,8.8 21,9.7 16.5,14 17.6,20.2 12,17.2 6.4,20.2 7.5,14 3,9.7 9.1,8.8" fill="{color}" stroke="{color}" stroke-width="1.5" stroke-linejoin="round"/>"##
        ),
        "info" => format!(
            r##"<circle cx="12" cy="12" r="9" fill="none" stroke="{color}" stroke-width="1.9"/>
<line x1="12" y1="10.5" x2="12" y2="16.5" stroke="{color}" stroke-width="2" stroke-linecap="round"/>
<circle cx="12" cy="7.5" r="1.1" fill="{color}"/>"##
        ),
        "sun" => format!(
            r##"<circle cx="12" cy="12" r="4.5" fill="none" stroke="{color}" stroke-width="1.9"/>
<path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M18.7 5.3l-1.4 1.4M6.7 17.3l-1.4 1.4" stroke="{color}" stroke-width="1.9" stroke-linecap="round"/>"##
        ),
        "moon" => format!(
            r##"<path d="M20 14.5A8.5 8.5 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z" fill="none" stroke="{color}" stroke-width="1.9" stroke-linejoin="round"/>"##
        ),
        "history" => format!(
            r##"<circle cx="12" cy="12" r="8.5" fill="none" stroke="{color}" stroke-width="1.9"/>
<polyline points="12,7.5 12,12 15.5,14" fill="none" stroke="{color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>"##
        ),
        "qr" => format!(
            r##"<rect x="3.5" y="3.5" width="6.5" height="6.5" rx="1" fill="none" stroke="{color}" stroke-width="1.8"/>
<rect x="14" y="3.5" width="6.5" height="6.5" rx="1" fill="none" stroke="{color}" stroke-width="1.8"/>
<rect x="3.5" y="14" width="6.5" height="6.5" rx="1" fill="none" stroke="{color}" stroke-width="1.8"/>
<rect x="14" y="14" width="2.5" height="2.5" fill="{color}"/>
<rect x="18" y="18" width="2.5" height="2.5" fill="{color}"/>
<rect x="18" y="14" width="2.5" height="2.5" fill="{color}"/>"##
        ),
        "close" => format!(
            r##"<line x1="6" y1="6" x2="18" y2="18" stroke="{color}" stroke-width="2.1" stroke-linecap="round"/>
<line x1="18" y1="6" x2="6" y2="18" stroke="{color}" stroke-width="2.1" stroke-linecap="round"/>"##
        ),
        _ => format!(r##"<circle cx="12" cy="12" r="5" fill="{color}"/>"##),
    };
    let data = format!(r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">{body}</svg>"##);
    svg::Svg::new(svg::Handle::from_memory(data.into_bytes()))
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
}
