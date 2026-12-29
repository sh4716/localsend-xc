//! 接收页（1:1 对齐官方 ReceiveTab）：居中徽标 + 大号别名 + `#短码` + 底部自动保存三段开关。

use crate::app::config::QuickSaveMode;
use crate::ui::icons::{brand_emblem, icon};
use crate::ui::theme::{banner_style, pill_style, soft_btn_style, Palette};
use crate::ui::{LocalSendApp, Message};
use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Element, Length};

pub fn view<'a>(app: &'a LocalSendApp, p: Palette) -> Element<'a, Message> {
    let primary_ip = app.primary_ipv4();
    let short_code = primary_ip
        .map(|ip| format!("#{}", ip.octets()[3]))
        .unwrap_or_else(|| "#---".to_string());

    // 顶部栏：服务运行状态 + 本机信息按钮
    let status_pill = if let Some(err) = &app.server_error {
        container(text(format!("服务异常：{err}")).size(12))
            .padding([5, 12])
            .style(banner_style(p.danger_bg, p.danger, p.danger))
    } else {
        let proto_label = if app.config.https { "HTTPS" } else { "HTTP" };
        container(
            text(format!(
                "已就绪 · {} :{}",
                proto_label, app.active_port
            ))
            .size(12),
        )
        .padding([5, 12])
        .style(pill_style(p.primary_soft_bg, p.primary_soft_fg))
    };

    let history_btn = button(
        row![
            icon("history", p.icon_hex, 16.0),
            text("接收历史").size(13),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding([6, 12])
    .style(soft_btn_style(p, false))
    .on_press(Message::OpenHistoryModal);

    let info_btn = button(
        row![
            icon("info", p.icon_hex, 16.0),
            text("本机信息 / 防火墙").size(13),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding([6, 12])
    .style(soft_btn_style(p, false))
    .on_press(Message::OpenLocalInfoModal);

    let top_bar = row![status_pill, space::horizontal(), history_btn, info_btn]
        .spacing(8)
        .align_y(Alignment::Center)
        .width(Length::Fill);

    // 居中主体：徽标 + 别名 + #短码
    let soft_hex = if p.is_dark { "#1B3B38" } else { "#D8F0EC" };
    let alias_row = row![
        text(&app.config.alias).size(30),
        button(icon("refresh", p.muted_hex, 16.0))
            .padding([6, 8])
            .style(soft_btn_style(p, false))
            .on_press(Message::RandomizeAlias),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let code_btn = button(
        row![
            text(short_code).size(15),
            text(
                primary_ip
                    .map(|ip| format!("  ·  {ip}"))
                    .unwrap_or_else(|| "  ·  未检测到局域网 IP".to_string())
            )
            .size(13)
            .color(p.muted),
        ]
        .align_y(Alignment::Center),
    )
    .padding([6, 16])
    .style(soft_btn_style(p, false))
    .on_press(Message::OpenLocalInfoModal);

    let mut center_col = column![
        brand_emblem(p.primary_hex, soft_hex, 120.0),
        alias_row,
        code_btn,
        text(format!("保存目录：{}", app.config.save_dir.display()))
            .size(12)
            .color(p.muted),
    ]
    .spacing(14)
    .align_x(Alignment::Center);

    if let Some(warn) = &app.multicast_warning {
        center_col = center_col.push(
            container(text(warn).size(12))
                .padding([6, 12])
                .style(banner_style(p.warning_bg, p.warning_fg, p.warning_fg)),
        );
    }

    // 底部：自动保存（快速保存）三段式切换开关 + 通过链接接收入口
    let qs = app.config.quick_save;
    let quick_save_bar = column![
        text("自动保存").size(13).color(p.muted),
        row![
            button(text("关").size(13))
                .padding([8, 22])
                .style(soft_btn_style(p, qs == QuickSaveMode::Off))
                .on_press(Message::SetQuickSave(QuickSaveMode::Off)),
            button(text("收藏夹").size(13))
                .padding([8, 22])
                .style(soft_btn_style(p, qs == QuickSaveMode::Favorites))
                .on_press(Message::SetQuickSave(QuickSaveMode::Favorites)),
            button(text("开").size(13))
                .padding([8, 22])
                .style(soft_btn_style(p, qs == QuickSaveMode::On))
                .on_press(Message::SetQuickSave(QuickSaveMode::On)),
            button(
                row![
                    icon("qr", p.primary_hex, 15.0),
                    text("通过链接接收").size(13),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding([8, 16])
            .style(soft_btn_style(p, false))
            .on_press(Message::OpenWebReceiveModal),
        ]
        .spacing(8),
    ]
    .spacing(8)
    .align_x(Alignment::Center);

    column![
        top_bar,
        space::vertical(),
        center_col,
        space::vertical(),
        quick_save_bar,
    ]
    .padding(24)
    .width(Length::Fill)
    .height(Length::Fill)
    .align_x(Alignment::Center)
    .into()
}
