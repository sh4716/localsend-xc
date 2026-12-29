//! 设置页（1:1 对齐官方 SettingsTab）：通用、接收、网络（含绑定网卡与热重启）、关于。

use crate::app::config::{QuickSaveMode, ThemeMode, APP_VERSION};
use crate::ui::theme::{
    banner_style, card_style, input_style, pick_list_style, primary_btn_style, soft_btn_style,
    Palette,
};
use crate::ui::{LocalSendApp, Message};
use iced::widget::{button, column, container, pick_list, row, scrollable, space, text, text_input};
use iced::{Alignment, Element, Length};

pub fn view<'a>(app: &'a LocalSendApp, p: Palette) -> Element<'a, Message> {
    // 1. 通用
    let tray_label = if app.tray_available {
        "关闭窗口时最小化到系统托盘"
    } else {
        "关闭窗口时最小化到任务栏（当前桌面无系统托盘）"
    };
    let general_card = container(
        column![
            text("通用").size(16),
            row![
                text("主题").size(14).width(Length::Fill),
                button(text("浅色").size(13))
                    .padding([6, 16])
                    .style(soft_btn_style(p, app.config.theme == ThemeMode::Light))
                    .on_press(Message::SetTheme(ThemeMode::Light)),
                button(text("深色").size(13))
                    .padding([6, 16])
                    .style(soft_btn_style(p, app.config.theme == ThemeMode::Dark))
                    .on_press(Message::SetTheme(ThemeMode::Dark)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                text(tray_label).size(14).width(Length::Fill),
                button(text(if app.config.close_to_tray { "最小化保持后台" } else { "直接退出程序" }).size(13))
                    .padding([6, 14])
                    .style(soft_btn_style(p, app.config.close_to_tray))
                    .on_press(Message::ToggleCloseToTray),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(12),
    )
    .padding(16)
    .width(Length::Fill)
    .style(card_style(p));

    // 2. 接收
    let qs = app.config.quick_save;
    let receive_card = container(
        column![
            text("接收").size(16),
            row![
                column![
                    text("保存目录").size(14),
                    text(app.config.save_dir.display().to_string())
                        .size(12)
                        .color(p.muted),
                ]
                .spacing(2)
                .width(Length::Fill),
                button(text("更改目录").size(13))
                    .padding([6, 14])
                    .style(soft_btn_style(p, false))
                    .on_press(Message::PickSaveDir),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            row![
                text("自动保存").size(14).width(Length::Fill),
                button(text("关").size(12))
                    .padding([6, 14])
                    .style(soft_btn_style(p, qs == QuickSaveMode::Off))
                    .on_press(Message::SetQuickSave(QuickSaveMode::Off)),
                button(text("收藏夹").size(12))
                    .padding([6, 14])
                    .style(soft_btn_style(p, qs == QuickSaveMode::Favorites))
                    .on_press(Message::SetQuickSave(QuickSaveMode::Favorites)),
                button(text("开").size(12))
                    .padding([6, 14])
                    .style(soft_btn_style(p, qs == QuickSaveMode::On))
                    .on_press(Message::SetQuickSave(QuickSaveMode::On)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                text("接收 PIN 码（留空不启用）").size(14).width(Length::Fill),
                text_input("例如：1234", &app.draft_pin)
                    .on_input(Message::DraftPinChanged)
                    .padding([6, 10])
                    .width(Length::Fixed(180.0))
                    .style(input_style(p)),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        ]
        .spacing(14),
    )
    .padding(16)
    .width(Length::Fill)
    .style(card_style(p));

    // 3. 网络
    let mut iface_options: Vec<String> = vec!["自动（全部可用网卡）".to_string()];
    for iface in &app.network_interfaces {
        iface_options.push(iface.name.clone());
    }
    let selected_iface = app
        .draft_bound_interface
        .clone()
        .unwrap_or_else(|| "自动（全部可用网卡）".to_string());

    let mut net_col = column![
        text("网络").size(16),
        row![
            text("设备名称").size(14).width(Length::Fill),
            text_input("设备名称", &app.draft_alias)
                .on_input(Message::DraftAliasChanged)
                .padding([6, 10])
                .width(Length::Fixed(220.0))
                .style(input_style(p)),
            button(text("随机").size(12))
                .padding([6, 12])
                .style(soft_btn_style(p, false))
                .on_press(Message::RandomizeAlias),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        row![
            text("监听端口（默认 53317）").size(14).width(Length::Fill),
            text_input("53317", &app.draft_port)
                .on_input(Message::DraftPortChanged)
                .padding([6, 10])
                .width(Length::Fixed(140.0))
                .style(input_style(p)),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        row![
            text("多播地址（默认 224.0.0.167）").size(14).width(Length::Fill),
            text_input("224.0.0.167", &app.draft_multicast)
                .on_input(Message::DraftMulticastChanged)
                .padding([6, 10])
                .width(Length::Fixed(180.0))
                .style(input_style(p)),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        row![
            text("加密（HTTPS，与官方版默认互通）").size(14).width(Length::Fill),
            button(text(if app.draft_https { "已开启 (HTTPS)" } else { "已关闭 (HTTP)" }).size(12))
                .padding([6, 14])
                .style(soft_btn_style(p, app.draft_https))
                .on_press(Message::DraftToggleHttps),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        row![
            text("绑定网卡（解决双网卡/虚拟网卡发错网段）")
                .size(14)
                .width(Length::Fill),
            pick_list(iface_options, Some(selected_iface), |choice| {
                if choice == "自动（全部可用网卡）" {
                    Message::DraftBoundInterfaceChanged(None)
                } else {
                    Message::DraftBoundInterfaceChanged(Some(choice))
                }
            })
            .padding([6, 10])
            .width(Length::Fixed(240.0))
            .style(pick_list_style(p)),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        row![
            text("修改网络或 PIN 设置后点击右侧按钮即时生效（无需重启程序）")
                .size(12)
                .color(p.muted),
            space::horizontal(),
            button(text("应用并重启服务").size(13))
                .padding([8, 18])
                .style(primary_btn_style(p))
                .on_press(Message::ApplyNetworkSettings),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(14);

    if let Some(err) = &app.server_error {
        net_col = net_col.push(
            container(text(err).size(12))
                .padding([8, 12])
                .width(Length::Fill)
                .style(banner_style(p.danger_bg, p.danger, p.danger)),
        );
    }

    let network_card = container(net_col)
        .padding(16)
        .width(Length::Fill)
        .style(card_style(p));

    // 4. 关于
    let about_card = container(
        column![
            text("关于").size(16),
            text(format!("LocalSend 信创离线版  v{APP_VERSION}")).size(14),
            text("非官方社区第三方 Rust 零依赖重构版，基于 LocalSend Apache-2.0。")
                .size(13)
                .color(p.primary),
            text("纯 Rust 原生构建（Iced 0.14 tiny-skia 纯 CPU 软渲染 + rustls/ring），兼容银河麒麟 V10（glibc 2.31）、统信 UOS 20（glibc 2.28）与 Windows，并与官方 LocalSend v1.18/v1.19 手机/桌面版协议互通。")
                .size(12)
                .color(p.muted),
        ]
        .spacing(6),
    )
    .padding(16)
    .width(Length::Fill)
    .style(card_style(p));

    scrollable(
        column![
            text("设置").size(22),
            general_card,
            receive_card,
            network_card,
            about_card,
        ]
        .spacing(16)
        .padding(24)
        .width(Length::Fill),
    )
    .height(Length::Fill)
    .into()
}
