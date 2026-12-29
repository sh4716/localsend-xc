//! 弹窗与覆盖层视图：收件确认弹窗、纯文本消息弹窗、流式传输进度页、文本编辑、手动 IP 与本机网卡信息。

use crate::app::files::{format_bytes, format_speed};
use crate::app::service::{ActiveTransfer, TransferDirection, TransferFileStatus};
use crate::ui::icons::qr_svg;
use crate::ui::theme::{
    banner_style, card_style, danger_btn_style, input_style, modal_backdrop_style, pill_style,
    primary_btn_style, progress_style, soft_btn_style, Palette,
};
use crate::ui::{ActiveModal, LocalSendApp, Message, PendingIncomingRequest};
use iced::widget::{button, column, container, progress_bar, row, scrollable, space, text, text_input};
use iced::{Alignment, Element, Length};
use std::sync::atomic::Ordering;

pub fn view_overlay<'a>(app: &'a LocalSendApp, p: Palette) -> Option<Element<'a, Message>> {
    // 优先级 1：收件确认弹窗
    if let Some(pending) = &app.pending_incoming {
        return Some(backdrop(p, incoming_request_modal(pending, p)));
    }
    // 优先级 2：活动传输进度页
    if let Some(transfer) = &app.active_transfer {
        return Some(backdrop(p, transfer_progress_modal(transfer, p)));
    }
    // 优先级 3：普通功能弹窗
    let modal = app.active_modal.as_ref()?;
    let content = match modal {
        ActiveModal::TextCompose => text_compose_modal(app, p),
        ActiveModal::ManualIp => manual_ip_modal(app, p),
        ActiveModal::LocalInfo => local_info_modal(app, p),
        ActiveModal::History => history_modal(app, p),
        ActiveModal::WebQr { is_upload, url, item_count } => {
            web_qr_modal(*is_upload, url, *item_count, app.config.https, p)
        }
        ActiveModal::ConfirmExit => confirm_exit_modal(p),
        ActiveModal::ReceivedText { sender, text: body } => received_text_modal(sender, body, p),
        ActiveModal::FallbackPathInput { purpose, draft } => {
            fallback_path_modal(*purpose, draft, p)
        }
    };
    Some(backdrop(p, content))
}

fn backdrop<'a>(p: Palette, card: Element<'a, Message>) -> Element<'a, Message> {
    let _ = p;
    container(card)
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .center_y(Length::Fill)
        .style(modal_backdrop_style())
        .into()
}

fn incoming_request_modal<'a>(
    req: &'a PendingIncomingRequest,
    p: Palette,
) -> Element<'a, Message> {
    let total_size: u64 = req.files.iter().map(|f| f.size).sum();
    let trust_badge = if req.sender_fingerprint.is_some() {
        container(text("证书已校验").size(11))
            .padding([2, 8])
            .style(pill_style(p.success_bg, p.success))
    } else {
        container(text("匿名发送方").size(11))
            .padding([2, 8])
            .style(pill_style(p.warning_bg, p.warning_fg))
    };

    let mut files_col = column![].spacing(6);
    for f in &req.files {
        files_col = files_col.push(
            row![
                text(&f.file_name).size(13).width(Length::Fill),
                text(format_bytes(f.size)).size(12).color(p.muted),
            ]
            .spacing(8),
        );
    }

    container(
        column![
            row![
                text(&req.sender_alias).size(20),
                trust_badge,
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            text(format!(
                "来自 {} · 想要发送 {} 个文件（共 {}）",
                req.ip,
                req.files.len(),
                format_bytes(total_size)
            ))
            .size(13)
            .color(p.muted),
            scrollable(files_col).height(Length::Fixed(180.0)),
            row![
                space::horizontal(),
                button(text("拒绝 (Esc)").size(13))
                    .padding([8, 18])
                    .style(danger_btn_style(p))
                    .on_press(Message::DeclineIncoming),
                button(text("接受 (Enter)").size(13))
                    .padding([8, 18])
                    .style(primary_btn_style(p))
                    .on_press(Message::AcceptIncoming),
            ]
            .spacing(10),
        ]
        .spacing(14),
    )
    .padding(22)
    .width(Length::Fixed(480.0))
    .style(card_style(p))
    .into()
}

fn transfer_progress_modal<'a>(transfer: &'a ActiveTransfer, p: Palette) -> Element<'a, Message> {
    let title = match transfer.direction {
        TransferDirection::Sending => format!("正在发送给 {}", transfer.peer_alias),
        TransferDirection::Receiving => format!("正在接收来自 {}", transfer.peer_alias),
    };

    let transferred = transfer.transferred_bytes();
    let ratio = if transfer.total_bytes == 0 {
        if transfer.finished { 1.0 } else { 0.0 }
    } else {
        (transferred as f32 / transfer.total_bytes as f32).clamp(0.0, 1.0)
    };

    let status_line = if transfer.cancelled {
        "传输已取消".to_string()
    } else if let Some(err) = &transfer.error {
        format!("传输异常：{err}")
    } else if transfer.finished {
        format!(
            "已完成（{} / {} 个文件，共 {}）",
            transfer.completed_count(),
            transfer.files.len(),
            format_bytes(transfer.total_bytes)
        )
    } else {
        format!(
            "文件：{} / {}  ·  大小：{} / {}  ·  速度：{}",
            transfer.completed_count(),
            transfer.files.len(),
            format_bytes(transferred),
            format_bytes(transfer.total_bytes),
            format_speed(transfer.speed_bps)
        )
    };

    let mut list_col = column![].spacing(10);
    for f in &transfer.files {
        let done_bytes = f.transferred.load(Ordering::Relaxed).min(f.total_bytes);
        let f_ratio = if f.total_bytes == 0 {
            if matches!(f.status, TransferFileStatus::Finished) {
                1.0
            } else {
                0.0
            }
        } else {
            (done_bytes as f32 / f.total_bytes as f32).clamp(0.0, 1.0)
        };
        let state_txt = match &f.status {
            TransferFileStatus::Pending => "等待中".to_string(),
            TransferFileStatus::InProgress => format!("{}%", (f_ratio * 100.0) as u32),
            TransferFileStatus::Finished => "已完成".to_string(),
            TransferFileStatus::Failed(e) => format!("失败: {e}"),
        };
        list_col = list_col.push(
            column![
                row![
                    text(&f.name).size(13).width(Length::Fill),
                    text(state_txt).size(12).color(p.muted),
                ]
                .spacing(8),
                progress_bar(0.0..=1.0, f_ratio)
                    .girth(Length::Fixed(6.0))
                    .style(progress_style(p)),
            ]
            .spacing(4),
        );
    }

    let action_btn = if transfer.finished || transfer.cancelled || transfer.error.is_some() {
        button(text("完成").size(13))
            .padding([8, 22])
            .style(primary_btn_style(p))
            .on_press(Message::CloseTransferModal)
    } else {
        button(text("取消传输").size(13))
            .padding([8, 22])
            .style(danger_btn_style(p))
            .on_press(Message::CancelActiveTransfer)
    };

    container(
        column![
            text(title).size(19),
            text(status_line).size(13).color(p.muted),
            progress_bar(0.0..=1.0, ratio)
                .girth(Length::Fixed(10.0))
                .style(progress_style(p)),
            scrollable(list_col).height(Length::Fixed(210.0)),
            row![space::horizontal(), action_btn],
        ]
        .spacing(14),
    )
    .padding(22)
    .width(Length::Fixed(520.0))
    .style(card_style(p))
    .into()
}

fn text_compose_modal<'a>(app: &'a LocalSendApp, p: Palette) -> Element<'a, Message> {
    container(
        column![
            text("输入要发送的文本消息").size(17),
            text_input("输入文本内容...", &app.text_compose_input)
                .on_input(Message::TextComposeChanged)
                .on_submit(Message::ConfirmTextCompose)
                .padding([10, 12])
                .style(input_style(p)),
            row![
                space::horizontal(),
                button(text("取消").size(13))
                    .padding([7, 16])
                    .style(soft_btn_style(p, false))
                    .on_press(Message::CloseModal),
                button(text("添加").size(13))
                    .padding([7, 16])
                    .style(primary_btn_style(p))
                    .on_press(Message::ConfirmTextCompose),
            ]
            .spacing(8),
        ]
        .spacing(14),
    )
    .padding(20)
    .width(Length::Fixed(440.0))
    .style(card_style(p))
    .into()
}

fn manual_ip_modal<'a>(app: &'a LocalSendApp, p: Palette) -> Element<'a, Message> {
    container(
        column![
            text("手动输入目标设备 IP").size(17),
            text("适用于跨网段或路由器禁组播场景，将直接向目标设备的 LocalSend 端口发起连接。")
                .size(12)
                .color(p.muted),
            row![
                text_input("目标 IP（如 192.168.1.25）", &app.manual_ip_input)
                    .on_input(Message::ManualIpChanged)
                    .on_submit(Message::ConfirmManualProbe)
                    .padding([8, 12])
                    .width(Length::Fill)
                    .style(input_style(p)),
                text_input("53317", &app.manual_port_input)
                    .on_input(Message::ManualPortChanged)
                    .on_submit(Message::ConfirmManualProbe)
                    .padding([8, 10])
                    .width(Length::Fixed(90.0))
                    .style(input_style(p)),
            ]
            .spacing(8),
            row![
                space::horizontal(),
                button(text("取消").size(13))
                    .padding([7, 16])
                    .style(soft_btn_style(p, false))
                    .on_press(Message::CloseModal),
                button(text("连接并添加到列表").size(13))
                    .padding([7, 16])
                    .style(primary_btn_style(p))
                    .on_press(Message::ConfirmManualProbe),
            ]
            .spacing(8),
        ]
        .spacing(14),
    )
    .padding(20)
    .width(Length::Fixed(460.0))
    .style(card_style(p))
    .into()
}

fn local_info_modal<'a>(app: &'a LocalSendApp, p: Palette) -> Element<'a, Message> {
    let mut nic_col = column![].spacing(6);
    if app.network_interfaces.is_empty() {
        nic_col = nic_col.push(text("未检测到非回环网络接口").size(13).color(p.muted));
    } else {
        for iface in &app.network_interfaces {
            let ips: Vec<String> = iface.ipv4.iter().map(|ip| ip.to_string()).collect();
            if ips.is_empty() {
                continue;
            }
            nic_col = nic_col.push(
                row![
                    text(&iface.name).size(13).width(Length::Fill),
                    text(ips.join(", ")).size(13).color(p.primary),
                ]
                .spacing(10),
            );
        }
    }

    let port = app.active_port;
    let win_cmd = format!(
        "netsh advfirewall firewall add rule name=\"LocalSend-XC TCP\" dir=in action=allow protocol=TCP localport={port} & netsh advfirewall firewall add rule name=\"LocalSend-XC UDP\" dir=in action=allow protocol=UDP localport={port}"
    );
    let ufw_cmd = format!("sudo ufw allow {port}/tcp && sudo ufw allow {port}/udp");
    let fw_cmd = format!(
        "sudo firewall-cmd --permanent --add-port={port}/tcp --add-port={port}/udp && sudo firewall-cmd --reload"
    );

    container(
        column![
            text("本机信息与防火墙诊断").size(18),
            text(format!(
                "设备：{}  ·  端口：{}  ·  协议：{}",
                app.config.alias,
                port,
                if app.config.https { "HTTPS (TLS)" } else { "HTTP" }
            ))
            .size(13),
            text(format!(
                "证书指纹：{}...",
                &app.cert.fingerprint[..app.cert.fingerprint.len().min(28)]
            ))
            .size(12)
            .color(p.muted),
            text("活跃局域网网卡：").size(13),
            scrollable(nic_col).height(Length::Fixed(100.0)),
            text("防火墙一键放行参考命令（若手机搜不到本机请执行）：")
                .size(13)
                .color(p.primary),
            firewall_cmd_row("Windows (管理员 CMD/PS)", win_cmd, p),
            firewall_cmd_row("银河麒麟 / UOS (ufw)", ufw_cmd, p),
            firewall_cmd_row("银河麒麟 / 欧拉 (firewalld)", fw_cmd, p),
            row![
                space::horizontal(),
                button(text("关闭").size(13))
                    .padding([7, 18])
                    .style(primary_btn_style(p))
                    .on_press(Message::CloseModal),
            ],
        ]
        .spacing(10),
    )
    .padding(20)
    .width(Length::Fixed(560.0))
    .style(card_style(p))
    .into()
}

fn firewall_cmd_row<'a>(label: &'a str, cmd: String, p: Palette) -> Element<'a, Message> {
    let preview: String = if cmd.len() > 54 {
        format!("{}...", &cmd[..54])
    } else {
        cmd.clone()
    };
    row![
        column![
            text(label).size(11).color(p.muted),
            text(preview).size(12),
        ]
        .width(Length::Fill),
        button(text("复制").size(12))
            .padding([5, 12])
            .style(soft_btn_style(p, false))
            .on_press(Message::CopyTextToast(cmd)),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .into()
}

fn history_modal<'a>(app: &'a LocalSendApp, p: Palette) -> Element<'a, Message> {
    let body: Element<'a, Message> = if app.history.entries.is_empty() {
        container(text("暂无接收历史记录").size(14).color(p.muted))
            .padding(32)
            .width(Length::Fill)
            .center_x(Length::Fill)
            .into()
    } else {
        let mut col = column![].spacing(8);
        for entry in &app.history.entries {
            let mut r = row![
                column![
                    text(&entry.file_name).size(13),
                    text(format!(
                        "来自 {} · {} · {}",
                        entry.sender_alias,
                        format_bytes(entry.size),
                        entry.timestamp
                    ))
                    .size(11)
                    .color(p.muted),
                ]
                .spacing(2)
                .width(Length::Fill),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            if let Some(path) = &entry.saved_path {
                r = r.push(
                    button(text("打开目录").size(12))
                        .padding([5, 10])
                        .style(soft_btn_style(p, false))
                        .on_press(Message::OpenHistoryPath(path.clone())),
                );
            }
            col = col.push(container(r).padding([8, 12]).style(card_style(p)));
        }
        scrollable(col).height(Length::Fixed(300.0)).into()
    };

    container(
        column![
            row![
                text(format!("接收历史（共 {} 条）", app.history.entries.len())).size(18),
                space::horizontal(),
                button(text("清空历史").size(12))
                    .padding([5, 12])
                    .style(danger_btn_style(p))
                    .on_press(Message::ClearHistory),
            ]
            .align_y(Alignment::Center),
            body,
            row![
                space::horizontal(),
                button(text("关闭").size(13))
                    .padding([7, 18])
                    .style(primary_btn_style(p))
                    .on_press(Message::CloseModal),
            ],
        ]
        .spacing(12),
    )
    .padding(20)
    .width(Length::Fixed(540.0))
    .style(card_style(p))
    .into()
}

fn web_qr_modal<'a>(
    is_upload: bool,
    url: &'a str,
    item_count: usize,
    is_https: bool,
    p: Palette,
) -> Element<'a, Message> {
    let title = if is_upload {
        "通过链接接收（纯离线网页上传）"
    } else {
        "通过链接分享（纯离线网页下载）"
    };
    let subtitle = if is_upload {
        "对方手机或电脑浏览器扫码/打开下方地址即可直接上传文件至本机：".to_string()
    } else {
        format!("正在通过局域网网页分享 {item_count} 个项目，对方浏览器扫码即可直连下载：")
    };

    let mut col = column![
        text(title).size(18),
        text(subtitle).size(13).color(p.muted),
        container(qr_svg(url, 200.0))
            .padding(10)
            .style(card_style(p)),
        row![
            text(url).size(14).color(p.primary),
            button(text("复制链接").size(12))
                .padding([5, 12])
                .style(soft_btn_style(p, false))
                .on_press(Message::CopyTextToast(url.to_string())),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    ]
    .spacing(12)
    .align_x(Alignment::Center);

    if is_https {
        col = col.push(
            container(
                text("提示：HTTPS 模式下浏览器提示自签名证书风险属正常（点「高级 → 继续访问」即可），或可在设置页切换 HTTP 模式直连。")
                    .size(12),
            )
            .padding([8, 12])
            .width(Length::Fill)
            .style(banner_style(p.warning_bg, p.warning_fg, p.warning_fg)),
        );
    }

    col = col.push(row![
        space::horizontal(),
        button(text("停止并关闭").size(13))
            .padding([7, 18])
            .style(primary_btn_style(p))
            .on_press(Message::CloseWebQrModal),
    ]);

    container(col)
        .padding(22)
        .width(Length::Fixed(480.0))
        .style(card_style(p))
        .into()
}

fn confirm_exit_modal<'a>(p: Palette) -> Element<'a, Message> {
    container(
        column![
            text("确认退出程序？").size(18),
            text("当前有传输任务正在进行中，退出将中断传输并自动清理未完成的临时文件。")
                .size(13)
                .color(p.muted),
            row![
                space::horizontal(),
                button(text("取消").size(13))
                    .padding([7, 16])
                    .style(soft_btn_style(p, false))
                    .on_press(Message::CloseModal),
                button(text("强制退出").size(13))
                    .padding([7, 16])
                    .style(danger_btn_style(p))
                    .on_press(Message::ForceExitApp),
            ]
            .spacing(10),
        ]
        .spacing(14),
    )
    .padding(22)
    .width(Length::Fixed(440.0))
    .style(card_style(p))
    .into()
}

fn received_text_modal<'a>(sender: &'a str, body: &'a str, p: Palette) -> Element<'a, Message> {
    container(
        column![
            text(format!("{sender} 发送了一条消息")).size(17),
            container(scrollable(text(body).size(14)).height(Length::Fixed(160.0)))
                .padding(12)
                .width(Length::Fill)
                .style(card_style(p)),
            row![
                space::horizontal(),
                button(text("复制到剪贴板").size(13))
                    .padding([7, 16])
                    .style(primary_btn_style(p))
                    .on_press(Message::CopyTextAndClose(body.to_string())),
                button(text("关闭").size(13))
                    .padding([7, 16])
                    .style(soft_btn_style(p, false))
                    .on_press(Message::CloseModal),
            ]
            .spacing(8),
        ]
        .spacing(14),
    )
    .padding(20)
    .width(Length::Fixed(460.0))
    .style(card_style(p))
    .into()
}

fn fallback_path_modal<'a>(
    purpose: crate::ui::PathFallbackPurpose,
    draft: &'a str,
    p: Palette,
) -> Element<'a, Message> {
    let title = match purpose {
        crate::ui::PathFallbackPurpose::AddFilesOrFolder => "输入文件或文件夹路径（兜底选择器）",
        crate::ui::PathFallbackPurpose::SetSaveDir => "输入保存目录路径（兜底选择器）",
    };
    container(
        column![
            text(title).size(17),
            text("当前系统未检测到 xdg-portal / zenity / kdialog，请直接输入本地绝对路径：")
                .size(12)
                .color(p.muted),
            text_input("/home/user/Downloads", draft)
                .on_input(Message::FallbackPathChanged)
                .on_submit(Message::ConfirmFallbackPath)
                .padding([8, 12])
                .style(input_style(p)),
            row![
                space::horizontal(),
                button(text("取消").size(13))
                    .padding([7, 16])
                    .style(soft_btn_style(p, false))
                    .on_press(Message::CloseModal),
                button(text("确认").size(13))
                    .padding([7, 16])
                    .style(primary_btn_style(p))
                    .on_press(Message::ConfirmFallbackPath),
            ]
            .spacing(8),
        ]
        .spacing(12),
    )
    .padding(20)
    .width(Length::Fixed(460.0))
    .style(card_style(p))
    .into()
}
