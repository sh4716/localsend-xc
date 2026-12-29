//! 跨平台系统托盘：
//! - Windows：原生 `tray-icon`（程序化生成 32x32 青绿 RGBA 图标，零 PNG 解码依赖）
//! - Linux：纯 Rust `ksni` StatusNotifierItem（零 GTK / 零 libappindicator / 零 libdbus-1.so）；
//!   若当前桌面未提供 SNI 托盘服务，自动返回 `available() == false` 并优雅降级为任务栏最小化，绝不报错。

use tokio::sync::mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayCommand {
    ShowWindow,
    Quit,
}

/// 生成 32x32 青绿圆形+白色上传箭头 RGBA 图标（纯数学光栅化，零图像解码器依赖）。
fn render_teal_icon_rgba(size: u32) -> Vec<u8> {
    let mut buf = vec![0u8; (size * size * 4) as usize];
    let half = size as f32 / 2.0;
    let r_outer = half - 1.5;

    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 + 0.5 - half;
            let dy = y as f32 + 0.5 - half;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = ((y * size + x) * 4) as usize;
            if dist <= r_outer {
                // 白色简洁上箭头图形
                let in_stem = dx.abs() <= 2.2 && dy >= -4.0 && dy <= 7.5;
                let in_head = dy >= -8.0 && dy <= 1.0 && dx.abs() <= (dy + 8.5) * 0.95 && dy <= -1.0;
                if in_stem || in_head {
                    buf[idx] = 255;
                    buf[idx + 1] = 255;
                    buf[idx + 2] = 255;
                    buf[idx + 3] = 255;
                } else {
                    // Teal #00897B
                    buf[idx] = 0x00;
                    buf[idx + 1] = 0x89;
                    buf[idx + 2] = 0x7B;
                    buf[idx + 3] = 255;
                }
            }
        }
    }
    buf
}

#[cfg(target_os = "linux")]
fn rgba_to_argb_network(rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rgba.len());
    for px in rgba.chunks_exact(4) {
        out.push(px[3]); // A
        out.push(px[0]); // R
        out.push(px[1]); // G
        out.push(px[2]); // B
    }
    out
}

pub struct TrayController {
    available: bool,
    #[cfg(target_os = "windows")]
    _tray: Option<tray_icon::TrayIcon>,
    #[cfg(target_os = "linux")]
    _handle: Option<ksni::blocking::Handle<LinuxSniTray>>,
}

impl TrayController {
    pub fn is_available(&self) -> bool {
        self.available
    }
}

pub fn init_tray(tx: mpsc::UnboundedSender<TrayCommand>) -> TrayController {
    #[cfg(target_os = "windows")]
    {
        init_windows_tray(tx)
    }
    #[cfg(target_os = "linux")]
    {
        init_linux_tray(tx)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = tx;
        TrayController { available: false }
    }
}

#[cfg(target_os = "windows")]
fn init_windows_tray(tx: mpsc::UnboundedSender<TrayCommand>) -> TrayController {
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{Icon, MouseButton, TrayIconBuilder, TrayIconEvent};

    let rgba = render_teal_icon_rgba(32);
    let Ok(icon) = Icon::from_rgba(rgba, 32, 32) else {
        return TrayController {
            available: false,
            _tray: None,
        };
    };

    let menu = Menu::new();
    let item_show = MenuItem::new("显示主窗口", true, None);
    let item_quit = MenuItem::new("退出程序", true, None);
    let show_id = item_show.id().clone();
    let quit_id = item_quit.id().clone();
    let _ = menu.append(&item_show);
    let _ = menu.append(&item_quit);

    let tray = match TrayIconBuilder::new()
        .with_tooltip("LocalSend 信创离线版")
        .with_icon(icon)
        .with_menu(Box::new(menu))
        .build()
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("初始化 Windows 系统托盘失败，将降级为直接退出：{e}");
            return TrayController {
                available: false,
                _tray: None,
            };
        }
    };

    let tx_menu = tx.clone();
    std::thread::spawn(move || {
        while let Ok(ev) = MenuEvent::receiver().recv() {
            if ev.id == show_id {
                let _ = tx_menu.send(TrayCommand::ShowWindow);
            } else if ev.id == quit_id {
                let _ = tx_menu.send(TrayCommand::Quit);
            }
        }
    });

    std::thread::spawn(move || {
        while let Ok(ev) = TrayIconEvent::receiver().recv() {
            if matches!(
                ev,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            ) {
                let _ = tx.send(TrayCommand::ShowWindow);
            }
        }
    });

    TrayController {
        available: true,
        _tray: Some(tray),
    }
}

#[cfg(target_os = "linux")]
struct LinuxSniTray {
    tx: mpsc::UnboundedSender<TrayCommand>,
    argb_icon: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl ksni::Tray for LinuxSniTray {
    fn id(&self) -> String {
        "localsend-xc".to_string()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::ApplicationStatus
    }

    fn title(&self) -> String {
        "LocalSend 信创离线版".to_string()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![ksni::Icon {
            width: 32,
            height: 32,
            data: self.argb_icon.clone(),
        }]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "LocalSend 信创离线版".to_string(),
            description: "局域网快传服务运行中".to_string(),
            icon_name: String::new(),
            icon_pixmap: Vec::new(),
        }
    }

    fn activate(&mut self, _x: i32, _y: i32, _xdg_token: Option<String>) {
        let _ = self.tx.send(TrayCommand::ShowWindow);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::StandardItem;
        vec![
            StandardItem {
                label: "显示主窗口".into(),
                activate: Box::new(|this: &mut Self, _| {
                    let _ = this.tx.send(TrayCommand::ShowWindow);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "退出程序".into(),
                activate: Box::new(|this: &mut Self, _| {
                    let _ = this.tx.send(TrayCommand::Quit);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

#[cfg(target_os = "linux")]
fn init_linux_tray(tx: mpsc::UnboundedSender<TrayCommand>) -> TrayController {
    use ksni::blocking::TrayMethods;

    let rgba = render_teal_icon_rgba(32);
    let argb_icon = rgba_to_argb_network(&rgba);
    let tray = LinuxSniTray { tx, argb_icon };
    match tray.spawn() {
        Ok(handle) => {
            tracing::info!("Linux 纯 Rust SNI 系统托盘已启用");
            TrayController {
                available: true,
                _handle: Some(handle),
            }
        }
        Err(e) => {
            tracing::info!("当前 Linux 桌面未提供 SNI 托盘服务，自动降级为任务栏最小化: {e}");
            TrayController {
                available: false,
                _handle: None,
            }
        }
    }
}
