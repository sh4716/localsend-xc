//! 发送页（1:1 对齐官方 SendTab）：顶部选择区（文件/文件夹/文本/剪贴板 + 拖拽追加）+ 附近设备列表。

use crate::app::files::{format_bytes, SelectedItemKind};
use crate::protocol::model::{DeviceType, ProtocolType};
use crate::ui::icons::icon;
use crate::ui::theme::{
    card_style, danger_btn_style, device_card_btn_style, pill_style, soft_btn_style, Palette,
};
use crate::ui::{LocalSendApp, Message};
use iced::widget::{button, column, container, row, scrollable, space, text};
use iced::{Alignment, Element, Length};

pub fn view<'a>(app: &'a LocalSendApp, p: Palette) -> Element<'a, Message> {
    let total_size: u64 = app.selected_items.iter().map(|i| i.size).sum();

    // 顶部「选择」卡片
    let picker_row = row![
        picker_btn(p, "file", "文件", Message::PickFiles),
        picker_btn(p, "folder", "文件夹", Message::PickFolder),
        picker_btn(p, "text", "文本", Message::OpenTextModal),
        picker_btn(p, "clipboard", "剪贴板", Message::PasteClipboard),
    ]
    .spacing(10);

    let mut selection_col = column![
        row![
            text("选择").size(18),
            space::horizontal(),
            text(format!(
                "文件：{}  ·  大小：{}",
                app.selected_items.len(),
                format_bytes(total_size)
            ))
            .size(13)
            .color(p.muted),
        ]
        .align_y(Alignment::Center),
        picker_row,
    ]
    .spacing(12);

    if app.selected_items.is_empty() {
        selection_col = selection_col.push(
            container(
                text("可直接拖拽文件或文件夹到窗口任意位置（多次拖拽自动追加）")
                    .size(13)
                    .color(p.muted),
            )
            .padding([12, 14])
            .width(Length::Fill),
        );
    } else {
        let mut list_col = column![].spacing(6);
        for (idx, item) in app.selected_items.iter().enumerate() {
            let icon_name = match item.kind {
                SelectedItemKind::File { .. } => "file",
                SelectedItemKind::Text { .. } => "text",
            };
            let item_row = row![
                icon(icon_name, p.primary_hex, 16.0),
                text(&item.display_name).size(13).width(Length::Fill),
                text(format_bytes(item.size)).size(12).color(p.muted),
                button(icon("close", p.muted_hex, 14.0))
                    .padding([4, 6])
                    .style(soft_btn_style(p, false))
                    .on_press(Message::RemoveSelectedItem(idx)),
            ]
            .spacing(8)
            .align_y(Alignment::Center);
            list_col = list_col.push(item_row);
        }

        let clear_row = row![
            space::horizontal(),
            button(text("全部删除").size(12))
                .padding([5, 12])
                .style(danger_btn_style(p))
                .on_press(Message::ClearSelectedItems),
        ];

        selection_col = selection_col
            .push(scrollable(list_col).height(Length::Fixed(130.0)))
            .push(clear_row);
    }

    let selection_card = container(selection_col)
        .padding(16)
        .width(Length::Fill)
        .style(card_style(p));

    // 「附近的设备」标题与工具栏
    let scan_label = if app.scanning_subnet {
        "扫描中..."
    } else {
        "扫描网段"
    };
    let devices_header = row![
        text("附近的设备").size(18),
        space::horizontal(),
        button(
            row![icon("refresh", p.icon_hex, 15.0), text("刷新").size(13)]
                .spacing(5)
                .align_y(Alignment::Center),
        )
        .padding([6, 12])
        .style(soft_btn_style(p, false))
        .on_press(Message::RefreshDiscovery),
        button(
            row![icon("radar", p.icon_hex, 15.0), text(scan_label).size(13)]
                .spacing(5)
                .align_y(Alignment::Center),
        )
        .padding([6, 12])
        .style(soft_btn_style(p, app.scanning_subnet))
        .on_press(Message::ScanSubnet),
        button(
            row![icon("ip", p.icon_hex, 15.0), text("手动发送").size(13)]
                .spacing(5)
                .align_y(Alignment::Center),
        )
        .padding([6, 12])
        .style(soft_btn_style(p, false))
        .on_press(Message::OpenManualIpModal),
        button(
            row![icon("qr", p.primary_hex, 15.0), text("通过链接分享").size(13)]
                .spacing(5)
                .align_y(Alignment::Center),
        )
        .padding([6, 12])
        .style(soft_btn_style(p, false))
        .on_press(Message::OpenWebShareModal),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    // 附近设备列表
    let devices_body: Element<'a, Message> = if app.nearby_devices.is_empty() {
        container(
            column![
                text("暂未发现附近设备").size(15),
                text("请确保目标设备连接到同一个局域网，或点击上方「扫描网段」/「手动发送」直连。")
                    .size(13)
                    .color(p.muted),
            ]
            .spacing(6)
            .align_x(Alignment::Center),
        )
        .padding(32)
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .style(card_style(p))
        .into()
    } else {
        let mut dev_col = column![].spacing(10);
        for dev in &app.nearby_devices {
            let dev_icon = match dev.device_type {
                Some(DeviceType::Mobile) => "mobile",
                _ => "desktop",
            };
            let short_tag = dev
                .host
                .rsplit('.')
                .next()
                .map(|last| format!("#{last}"))
                .unwrap_or_default();
            let model_text = dev.device_model.as_deref().unwrap_or("未知设备");
            let is_fav = app.config.is_favorite(&dev.fingerprint);
            let fp = dev.fingerprint.clone();

            let mut badges = row![
                container(text(short_tag).size(11))
                    .padding([2, 8])
                    .style(pill_style(p.primary_soft_bg, p.primary_soft_fg)),
                text(format!("{model_text} · {}:{}", dev.host, dev.port))
                    .size(12)
                    .color(p.muted),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            if dev.protocol == ProtocolType::Https {
                badges = badges.push(
                    container(
                        row![
                            icon("lock", p.primary_hex, 11.0),
                            text("HTTPS").size(11),
                        ]
                        .spacing(3)
                        .align_y(Alignment::Center),
                    )
                    .padding([2, 7])
                    .style(pill_style(p.primary_soft_bg, p.primary_soft_fg)),
                );
            }

            let card_content = row![
                icon(dev_icon, p.primary_hex, 28.0),
                column![text(&dev.alias).size(16), badges]
                    .spacing(4)
                    .width(Length::Fill),
                button(icon(
                    if is_fav { "star_filled" } else { "star" },
                    if is_fav { p.primary_hex } else { p.muted_hex },
                    18.0,
                ))
                .padding([6, 8])
                .style(soft_btn_style(p, false))
                .on_press(Message::ToggleFavorite(fp.clone())),
            ]
            .spacing(14)
            .align_y(Alignment::Center);

            let card_btn = button(card_content)
                .padding([12, 16])
                .width(Length::Fill)
                .style(device_card_btn_style(p))
                .on_press(Message::SendToDevice(fp));

            dev_col = dev_col.push(card_btn);
        }
        scrollable(dev_col).height(Length::Fill).into()
    };

    column![selection_card, devices_header, devices_body]
        .spacing(16)
        .padding(24)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn picker_btn<'a>(p: Palette, icon_name: &str, label: &'a str, msg: Message) -> Element<'a, Message> {
    button(
        row![icon(icon_name, p.primary_hex, 16.0), text(label).size(13)]
            .spacing(6)
            .align_y(Alignment::Center),
    )
    .padding([9, 16])
    .style(soft_btn_style(p, false))
    .on_press(msg)
    .into()
}
