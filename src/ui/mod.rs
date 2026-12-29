//! LocalSend 信创离线版 Iced 0.14 主界面编排器（三页签、浅/暗青绿主题、热重启与 100ms 节流进度刷新）。

pub mod icons;
pub mod modals;
pub mod receive_tab;
pub mod send_tab;
pub mod settings_tab;
pub mod theme;

use crate::app::config::{
    cert_file_path, ensure_dir_exists, generate_random_alias, AppConfig, QuickSaveMode, ThemeMode,
    APP_VERSION, APP_WINDOW_TITLE,
};
use crate::app::files::{expand_paths_async, SelectedItem, SelectedItemKind};
use crate::app::history::{open_folder_for_path, ReceiveHistory, ReceiveHistoryEntry};
use crate::app::service::{
    spawn_send_session, spawn_subnet_scan, start_backend, ActiveTransfer, BackendEvent,
    OutgoingUpdate, RunningBackend, TransferDirection, TransferFileStatus, TransferFileTracker,
};
use crate::platform::clipboard::{read_clipboard_text, write_clipboard_text};
use crate::platform::file_dialog::{pick_files_async, pick_folder_async, DialogOutcome};
use crate::platform::tray::{init_tray, TrayCommand, TrayController};
use crate::protocol::crypto::{load_or_generate_cert, SelfSignedCert};
use crate::protocol::discovery::DiscoveredDevice;
use crate::protocol::interface::{list_network_interfaces, NetworkInterfaceInfo};
use crate::protocol::model::{FileDto, ProtocolType};
use crate::protocol::server::{
    PrepareUploadDecision, SessionEndReason, UploadSaveTarget, WebShareEntry, WebShareMode,
    WebShareSource,
};
use iced::clipboard as iced_clipboard;
use iced::futures::SinkExt;
use iced::keyboard;
use iced::widget::{button, column, container, row, space, stack, text};
use iced::{Alignment, Element, Event, Length, Size, Subscription, Task, window};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveTab {
    Receive,
    Send,
    Settings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathFallbackPurpose {
    AddFilesOrFolder,
    SetSaveDir,
}

pub enum ActiveModal {
    TextCompose,
    ManualIp,
    LocalInfo,
    History,
    WebQr {
        is_upload: bool,
        url: String,
        item_count: usize,
    },
    ConfirmExit,
    ReceivedText { sender: String, text: String },
    FallbackPathInput { purpose: PathFallbackPurpose, draft: String },
}

pub struct PendingIncomingRequest {
    pub session_id: String,
    pub ip: IpAddr,
    pub sender_alias: String,
    pub sender_model: Option<String>,
    pub sender_fingerprint: Option<String>,
    pub files: Vec<FileDto>,
    pub decision_tx: Option<oneshot::Sender<PrepareUploadDecision>>,
}

#[derive(Clone)]
pub enum Message {
    // 导航与主题
    SwitchTab(ActiveTab),
    SetTheme(ThemeMode),
    ToggleTheme,
    ToggleCloseToTray,

    // 接收页与快速保存
    RandomizeAlias,
    SetQuickSave(QuickSaveMode),
    OpenLocalInfoModal,
    OpenHistoryModal,
    OpenHistoryPath(PathBuf),
    ClearHistory,
    OpenWebReceiveModal,
    OpenWebShareModal,
    CloseWebQrModal,

    // 发送页：选择与拖拽追加
    PickFiles,
    PickFolder,
    FileDialogFinished(DialogOutcome),
    FolderDialogFinished(DialogOutcome),
    SaveDirDialogFinished(DialogOutcome),
    PathsExpanded(Vec<SelectedItem>),
    RemoveSelectedItem(usize),
    ClearSelectedItems,
    OpenTextModal,
    TextComposeChanged(String),
    ConfirmTextCompose,
    PasteClipboard,
    ClipboardRead(Option<String>),

    // 发送页：设备发现与发起发送
    RefreshDiscovery,
    ScanSubnet,
    OpenManualIpModal,
    ManualIpChanged(String),
    ManualPortChanged(String),
    ConfirmManualProbe,
    ToggleFavorite(String),
    SendToDevice(String),

    // 设置页草稿与热重启
    PickSaveDir,
    DraftAliasChanged(String),
    DraftPortChanged(String),
    DraftMulticastChanged(String),
    DraftPinChanged(String),
    DraftToggleHttps,
    DraftBoundInterfaceChanged(Option<String>),
    ApplyNetworkSettings,

    // 弹窗与兜底路径选择
    CloseModal,
    CopyTextAndClose(String),
    CopyTextToast(String),
    FallbackPathChanged(String),
    ConfirmFallbackPath,
    ForceExitApp,
    BackendStoppedThenExit,

    // 收件确认与传输进度
    AcceptIncoming,
    DeclineIncoming,
    CancelActiveTransfer,
    CloseTransferModal,
    ProgressTick,

    // 窗口事件、托盘事件与后台事件
    WindowEvent(Event),
    Tray(TrayCommand),
    Backend(Arc<Mutex<Option<BackendEvent>>>),
    BackendRestarted(Result<(), String>),
    ClearToast,
}

static EVENT_RX_SLOT: OnceLock<Mutex<Option<mpsc::UnboundedReceiver<BackendEvent>>>> =
    OnceLock::new();
static TRAY_RX_SLOT: OnceLock<Mutex<Option<mpsc::UnboundedReceiver<TrayCommand>>>> =
    OnceLock::new();

pub struct LocalSendApp {
    pub tab: ActiveTab,
    pub config: AppConfig,
    pub history: ReceiveHistory,
    pub cert: SelfSignedCert,
    pub active_port: u16,
    pub server_error: Option<String>,
    pub multicast_warning: Option<String>,
    pub toast: Option<String>,
    pub tray_available: bool,
    _tray: TrayController,

    pub network_interfaces: Vec<NetworkInterfaceInfo>,
    pub nearby_devices: Vec<DiscoveredDevice>,
    pub selected_items: Vec<SelectedItem>,
    pub scanning_subnet: bool,

    // 设置页表单草稿
    pub draft_alias: String,
    pub draft_port: String,
    pub draft_multicast: String,
    pub draft_pin: String,
    pub draft_https: bool,
    pub draft_bound_interface: Option<String>,

    // 弹窗输入状态
    pub active_modal: Option<ActiveModal>,
    pub text_compose_input: String,
    pub manual_ip_input: String,
    pub manual_port_input: String,

    // 活动收发状态
    pub pending_incoming: Option<PendingIncomingRequest>,
    pub active_transfer: Option<ActiveTransfer>,

    // 后台服务共享句柄（支持优雅热重启）
    backend: Arc<tokio::sync::Mutex<Option<RunningBackend>>>,
    event_tx: mpsc::UnboundedSender<BackendEvent>,
}

impl LocalSendApp {
    pub fn primary_ipv4(&self) -> Option<Ipv4Addr> {
        if let Some(bound) = &self.config.bound_interface
            && let Some(iface) = self.network_interfaces.iter().find(|i| &i.name == bound)
            && let Some(&ip) = iface.ipv4.first()
        {
            return Some(ip);
        }
        self.network_interfaces
            .iter()
            .find_map(|i| i.ipv4.first().copied())
    }

    fn boot() -> (Self, Task<Message>) {
        let config = AppConfig::load();
        let history = ReceiveHistory::load();
        let _ = ensure_dir_exists(&config.save_dir);
        let cert = load_or_generate_cert(&cert_file_path())
            .expect("初始化或生成自签名设备证书失败");
        let interfaces = list_network_interfaces().unwrap_or_default();

        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let _ = EVENT_RX_SLOT.set(Mutex::new(Some(event_rx)));

        let (tray_tx, tray_rx) = mpsc::unbounded_channel();
        let _ = TRAY_RX_SLOT.set(Mutex::new(Some(tray_rx)));
        let tray = init_tray(tray_tx);
        let tray_available = tray.is_available();

        let backend = Arc::new(tokio::sync::Mutex::new(None));
        let app = Self {
            tab: ActiveTab::Receive,
            active_port: config.port,
            draft_alias: config.alias.clone(),
            draft_port: config.port.to_string(),
            draft_multicast: config.multicast_group.clone(),
            draft_pin: config.pin.clone().unwrap_or_default(),
            draft_https: config.https,
            draft_bound_interface: config.bound_interface.clone(),
            config,
            history,
            cert,
            server_error: None,
            multicast_warning: None,
            toast: None,
            tray_available,
            _tray: tray,
            network_interfaces: interfaces,
            nearby_devices: Vec::new(),
            selected_items: Vec::new(),
            scanning_subnet: false,
            active_modal: None,
            text_compose_input: String::new(),
            manual_ip_input: String::new(),
            manual_port_input: "53317".to_string(),
            pending_incoming: None,
            active_transfer: None,
            backend,
            event_tx,
        };

        let start_task = app.spawn_restart_backend();
        (app, start_task)
    }

    fn spawn_restart_backend(&self) -> Task<Message> {
        let backend = self.backend.clone();
        let cfg = self.config.clone();
        let cert = self.cert.clone();
        let event_tx = self.event_tx.clone();
        Task::perform(
            async move {
                let mut guard = backend.lock().await;
                if let Some(old) = guard.take() {
                    old.stop().await;
                }
                match start_backend(cfg, cert, event_tx).await {
                    Ok(running) => {
                        *guard = Some(running);
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            },
            Message::BackendRestarted,
        )
    }

    fn set_toast(&mut self, msg: impl Into<String>) -> Task<Message> {
        self.toast = Some(msg.into());
        Task::perform(
            async {
                tokio::time::sleep(Duration::from_secs(3)).await;
            },
            |_| Message::ClearToast,
        )
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::SwitchTab(tab) => {
                self.tab = tab;
                if tab == ActiveTab::Settings {
                    self.network_interfaces = list_network_interfaces().unwrap_or_default();
                }
                Task::none()
            }
            Message::SetTheme(mode) => {
                self.config.theme = mode;
                let _ = self.config.save();
                Task::none()
            }
            Message::ToggleTheme => {
                self.config.theme = match self.config.theme {
                    ThemeMode::Light => ThemeMode::Dark,
                    ThemeMode::Dark => ThemeMode::Light,
                };
                let _ = self.config.save();
                Task::none()
            }
            Message::ToggleCloseToTray => {
                self.config.close_to_tray = !self.config.close_to_tray;
                let _ = self.config.save();
                Task::none()
            }
            Message::RandomizeAlias => {
                let new_alias = generate_random_alias();
                self.config.alias = new_alias.clone();
                self.draft_alias = new_alias;
                let _ = self.config.save();
                self.spawn_restart_backend()
            }
            Message::SetQuickSave(mode) => {
                self.config.quick_save = mode;
                let _ = self.config.save();
                Task::none()
            }
            Message::OpenLocalInfoModal => {
                self.network_interfaces = list_network_interfaces().unwrap_or_default();
                self.active_modal = Some(ActiveModal::LocalInfo);
                Task::none()
            }
            Message::OpenHistoryModal => {
                self.active_modal = Some(ActiveModal::History);
                Task::none()
            }
            Message::OpenHistoryPath(path) => {
                open_folder_for_path(&path);
                Task::none()
            }
            Message::ClearHistory => {
                self.history.clear();
                self.set_toast("已清空接收历史")
            }
            Message::OpenWebReceiveModal => {
                let ip = self
                    .primary_ipv4()
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "127.0.0.1".to_string());
                let scheme = if self.config.https { "https" } else { "http" };
                let url = format!("{scheme}://{ip}:{}", self.active_port);
                let backend = self.backend.clone();
                tokio::spawn(async move {
                    if let Some(b) = backend.lock().await.as_ref() {
                        b.server.set_web_mode(WebShareMode::Upload).await;
                    }
                });
                self.active_modal = Some(ActiveModal::WebQr {
                    is_upload: true,
                    url,
                    item_count: 0,
                });
                Task::none()
            }
            Message::OpenWebShareModal => {
                if self.selected_items.is_empty() {
                    return self.set_toast("请先选择要分享的文件或文本");
                }
                let ip = self
                    .primary_ipv4()
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "127.0.0.1".to_string());
                let scheme = if self.config.https { "https" } else { "http" };
                let url = format!("{scheme}://{ip}:{}", self.active_port);
                let mut entries = HashMap::new();
                for item in &self.selected_items {
                    let source = match &item.kind {
                        SelectedItemKind::File { path, .. } => WebShareSource::Path(path.clone()),
                        SelectedItemKind::Text { content } => WebShareSource::Text(content.clone()),
                    };
                    entries.insert(
                        item.id.clone(),
                        WebShareEntry {
                            dto: item.to_file_dto(),
                            source,
                        },
                    );
                }
                let count = entries.len();
                let mode = WebShareMode::Download {
                    session_id: Uuid::new_v4().to_string(),
                    entries,
                };
                let backend = self.backend.clone();
                tokio::spawn(async move {
                    if let Some(b) = backend.lock().await.as_ref() {
                        b.server.set_web_mode(mode).await;
                    }
                });
                self.active_modal = Some(ActiveModal::WebQr {
                    is_upload: false,
                    url,
                    item_count: count,
                });
                Task::none()
            }
            Message::CloseWebQrModal => {
                self.active_modal = None;
                let backend = self.backend.clone();
                tokio::spawn(async move {
                    if let Some(b) = backend.lock().await.as_ref() {
                        b.server.set_web_mode(WebShareMode::Disabled).await;
                    }
                });
                Task::none()
            }
            Message::PickFiles => {
                let dir = self.config.save_dir.clone();
                Task::perform(
                    pick_files_async("选择要发送的文件".to_string(), dir),
                    Message::FileDialogFinished,
                )
            }
            Message::PickFolder => {
                let dir = self.config.save_dir.clone();
                Task::perform(
                    pick_folder_async("选择要发送的文件夹".to_string(), dir),
                    Message::FolderDialogFinished,
                )
            }
            Message::FileDialogFinished(outcome) | Message::FolderDialogFinished(outcome) => {
                match outcome {
                    DialogOutcome::Selected(paths) => {
                        Task::perform(expand_paths_async(paths), Message::PathsExpanded)
                    }
                    DialogOutcome::Cancelled => Task::none(),
                    DialogOutcome::FallbackNeeded => {
                        self.active_modal = Some(ActiveModal::FallbackPathInput {
                            purpose: PathFallbackPurpose::AddFilesOrFolder,
                            draft: String::new(),
                        });
                        Task::none()
                    }
                }
            }
            Message::PathsExpanded(new_items) => {
                let mut existing: HashSet<PathBuf> = self
                    .selected_items
                    .iter()
                    .filter_map(|i| i.dedup_key())
                    .collect();
                let mut added = 0usize;
                for item in new_items {
                    if let Some(key) = item.dedup_key() {
                        if existing.insert(key) {
                            self.selected_items.push(item);
                            added += 1;
                        }
                    } else {
                        self.selected_items.push(item);
                        added += 1;
                    }
                }
                if added > 0 {
                    self.tab = ActiveTab::Send;
                    return self.set_toast(format!("已追加 {added} 个待发送项"));
                }
                self.set_toast("未添加任何文件（空文件夹或已在待发送列表中）")
            }
            Message::RemoveSelectedItem(idx) => {
                if idx < self.selected_items.len() {
                    self.selected_items.remove(idx);
                }
                Task::none()
            }
            Message::ClearSelectedItems => {
                self.selected_items.clear();
                Task::none()
            }
            Message::OpenTextModal => {
                self.text_compose_input.clear();
                self.active_modal = Some(ActiveModal::TextCompose);
                Task::none()
            }
            Message::TextComposeChanged(s) => {
                self.text_compose_input = s;
                Task::none()
            }
            Message::ConfirmTextCompose => {
                let txt = self.text_compose_input.trim().to_string();
                self.active_modal = None;
                if !txt.is_empty() {
                    self.selected_items.push(SelectedItem::from_text(txt));
                    self.tab = ActiveTab::Send;
                }
                Task::none()
            }
            Message::PasteClipboard => {
                // 优先使用 Iced 内置纯 Rust 剪贴板（X11/Wayland/Windows 零外部命令开箱可用）
                iced_clipboard::read().map(Message::ClipboardRead)
            }
            Message::ClipboardRead(iced_txt) => {
                let txt = iced_txt
                    .filter(|s| !s.trim().is_empty())
                    .or_else(read_clipboard_text);
                if let Some(t) = txt
                    && !t.trim().is_empty()
                {
                    self.selected_items.push(SelectedItem::from_text(t));
                    self.tab = ActiveTab::Send;
                    return self.set_toast("已从剪贴板添加文本");
                }
                self.set_toast("剪贴板为空或不含文本")
            }
            Message::RefreshDiscovery => {
                let backend = self.backend.clone();
                tokio::spawn(async move {
                    if let Some(b) = backend.lock().await.as_ref() {
                        b.discovery.announce().await;
                    }
                });
                self.set_toast("正在重新广播搜索附近设备...")
            }
            Message::ScanSubnet => {
                if self.scanning_subnet {
                    return Task::none();
                }
                self.scanning_subnet = true;
                let backend = self.backend.clone();
                let bound = self.config.bound_interface.clone();
                let port = self.config.port;
                let proto = if self.config.https {
                    ProtocolType::Https
                } else {
                    ProtocolType::Http
                };
                let tx = self.event_tx.clone();
                tokio::spawn(async move {
                    if let Some(b) = backend.lock().await.as_ref() {
                        spawn_subnet_scan(b.discovery.clone(), bound, port, proto, tx);
                    }
                });
                Task::none()
            }
            Message::OpenManualIpModal => {
                self.manual_port_input = self.config.port.to_string();
                self.active_modal = Some(ActiveModal::ManualIp);
                Task::none()
            }
            Message::ManualIpChanged(s) => {
                self.manual_ip_input = s;
                Task::none()
            }
            Message::ManualPortChanged(s) => {
                self.manual_port_input = s;
                Task::none()
            }
            Message::ConfirmManualProbe => {
                let host = self.manual_ip_input.trim().to_string();
                let port: u16 = self.manual_port_input.trim().parse().unwrap_or(self.config.port);
                if host.is_empty() {
                    return self.set_toast("请输入有效的目标 IP 地址");
                }
                self.active_modal = None;
                let backend = self.backend.clone();
                let prefer_https = self.config.https;
                let tx = self.event_tx.clone();
                let host_toast = host.clone();
                tokio::spawn(async move {
                    let disc = {
                        let guard = backend.lock().await;
                        guard.as_ref().map(|b| b.discovery.clone())
                    };
                    let Some(disc) = disc else {
                        let _ = tx.send(BackendEvent::ManualProbeResult(Err(
                            "后台服务尚未就绪".to_string(),
                        )));
                        return;
                    };
                    let order = if prefer_https {
                        [ProtocolType::Https, ProtocolType::Http]
                    } else {
                        [ProtocolType::Http, ProtocolType::Https]
                    };
                    let mut last_err = String::new();
                    for proto in order {
                        match disc.probe(&host, port, proto).await {
                            Ok(Some(dev)) => {
                                let _ = tx.send(BackendEvent::ManualProbeResult(Ok(dev)));
                                return;
                            }
                            Ok(None) => {
                                let _ = tx.send(BackendEvent::ManualProbeResult(Err(
                                    "目标地址指向本机自身".to_string(),
                                )));
                                return;
                            }
                            Err(e) => last_err = e.to_string(),
                        }
                    }
                    let _ = tx.send(BackendEvent::ManualProbeResult(Err(format!(
                        "连接 {host}:{port} 失败：{last_err}"
                    ))));
                });
                self.set_toast(format!("正在连接 {host_toast}:{port}..."))
            }
            Message::ToggleFavorite(fp) => {
                if let Some(dev) = self
                    .nearby_devices
                    .iter()
                    .find(|d| d.fingerprint.eq_ignore_ascii_case(&fp))
                {
                    let added = self.config.toggle_favorite(
                        &dev.fingerprint,
                        &dev.alias,
                        &dev.host,
                        dev.port,
                    );
                    let _ = self.config.save();
                    return self.set_toast(if added {
                        format!("已收藏 {}", dev.alias)
                    } else {
                        format!("已取消收藏 {}", dev.alias)
                    });
                }
                Task::none()
            }
            Message::SendToDevice(fp) => {
                if self.selected_items.is_empty() {
                    return self.set_toast("请先选择要发送的文件、文件夹或文本");
                }
                if self.active_transfer.is_some() {
                    return self.set_toast("当前已有正在进行的传输任务");
                }
                let Some(target) = self
                    .nearby_devices
                    .iter()
                    .find(|d| d.fingerprint.eq_ignore_ascii_case(&fp))
                    .cloned()
                else {
                    return Task::none();
                };

                let local_sid = Uuid::new_v4().to_string();
                let items = self.selected_items.clone();
                let trackers: Vec<TransferFileTracker> = items
                    .iter()
                    .map(|i| TransferFileTracker {
                        id: i.id.clone(),
                        name: i.display_name.clone(),
                        total_bytes: i.size,
                        transferred: Arc::new(AtomicU64::new(0)),
                        status: TransferFileStatus::Pending,
                    })
                    .collect();
                let total_bytes: u64 = trackers.iter().map(|t| t.total_bytes).sum();
                let cancel = CancellationToken::new();
                let now = Instant::now();

                self.active_transfer = Some(ActiveTransfer {
                    session_id: local_sid.clone(),
                    direction: TransferDirection::Sending,
                    peer_alias: target.alias.clone(),
                    peer_host: target.host.clone(),
                    peer_port: target.port,
                    peer_protocol: target.protocol,
                    files: trackers.clone(),
                    total_bytes,
                    started_at: now,
                    cancel: cancel.clone(),
                    finished: false,
                    cancelled: false,
                    error: None,
                    last_sample_bytes: 0,
                    last_sample_at: now,
                    speed_bps: 0.0,
                });

                let backend = self.backend.clone();
                let cert = self.cert.clone();
                let tx = self.event_tx.clone();
                tokio::spawn(async move {
                    let sender_info = {
                        let guard = backend.lock().await;
                        guard.as_ref().map(|b| b.device_info.clone())
                    };
                    if let Some(info) = sender_info {
                        spawn_send_session(
                            local_sid, target, items, trackers, info, cert, None, cancel, tx,
                        );
                    }
                });
                Task::none()
            }
            Message::PickSaveDir => {
                let dir = self.config.save_dir.clone();
                Task::perform(
                    pick_folder_async("选择接收保存目录".to_string(), dir),
                    Message::SaveDirDialogFinished,
                )
            }
            Message::SaveDirDialogFinished(outcome) => match outcome {
                DialogOutcome::Selected(mut dirs) => {
                    if let Some(dir) = dirs.pop() {
                        self.config.save_dir = dir;
                        let _ = ensure_dir_exists(&self.config.save_dir);
                        let _ = self.config.save();
                        return self.set_toast("已更新保存目录");
                    }
                    Task::none()
                }
                DialogOutcome::Cancelled => Task::none(),
                DialogOutcome::FallbackNeeded => {
                    self.active_modal = Some(ActiveModal::FallbackPathInput {
                        purpose: PathFallbackPurpose::SetSaveDir,
                        draft: self.config.save_dir.display().to_string(),
                    });
                    Task::none()
                }
            },
            Message::DraftAliasChanged(s) => {
                self.draft_alias = s;
                Task::none()
            }
            Message::DraftPortChanged(s) => {
                self.draft_port = s;
                Task::none()
            }
            Message::DraftMulticastChanged(s) => {
                self.draft_multicast = s;
                Task::none()
            }
            Message::DraftPinChanged(s) => {
                self.draft_pin = s;
                Task::none()
            }
            Message::DraftToggleHttps => {
                self.draft_https = !self.draft_https;
                Task::none()
            }
            Message::DraftBoundInterfaceChanged(iface) => {
                self.draft_bound_interface = iface;
                Task::none()
            }
            Message::ApplyNetworkSettings => {
                let alias = self.draft_alias.trim().to_string();
                if alias.is_empty() {
                    return self.set_toast("设备名称不能为空");
                }
                let Ok(port) = self.draft_port.trim().parse::<u16>() else {
                    return self.set_toast("端口号必须为 1~65535 的整数");
                };
                if port == 0 {
                    return self.set_toast("端口号必须为 1~65535 的整数");
                }
                if self.draft_multicast.trim().parse::<Ipv4Addr>().is_err() {
                    return self.set_toast("多播地址格式无效（默认 224.0.0.167）");
                }
                self.config.alias = alias;
                self.config.port = port;
                self.config.multicast_group = self.draft_multicast.trim().to_string();
                self.config.https = self.draft_https;
                self.config.bound_interface = self.draft_bound_interface.clone();
                let pin_clean = self.draft_pin.trim().to_string();
                self.config.pin = if pin_clean.is_empty() {
                    None
                } else {
                    Some(pin_clean)
                };
                let _ = self.config.save();
                self.server_error = None;
                self.spawn_restart_backend()
            }
            Message::CloseModal => {
                self.active_modal = None;
                Task::none()
            }
            Message::CopyTextAndClose(body) => {
                let _ = write_clipboard_text(&body);
                self.active_modal = None;
                let toast = self.set_toast("已复制到剪贴板");
                Task::batch([iced_clipboard::write(body), toast])
            }
            Message::CopyTextToast(body) => {
                let _ = write_clipboard_text(&body);
                let toast = self.set_toast("已复制到剪贴板");
                Task::batch([iced_clipboard::write(body), toast])
            }
            Message::ForceExitApp => {
                self.active_modal = None;
                let backend = self.backend.clone();
                Task::perform(
                    async move {
                        if let Some(old) = backend.lock().await.take() {
                            old.stop().await;
                        }
                    },
                    |_| Message::BackendStoppedThenExit,
                )
            }
            Message::BackendStoppedThenExit => iced::exit(),
            Message::FallbackPathChanged(s) => {
                if let Some(ActiveModal::FallbackPathInput { draft, .. }) = &mut self.active_modal {
                    *draft = s;
                }
                Task::none()
            }
            Message::ConfirmFallbackPath => {
                let modal = self.active_modal.take();
                if let Some(ActiveModal::FallbackPathInput { purpose, draft }) = modal {
                    let path = PathBuf::from(draft.trim());
                    if !path.exists() {
                        return self.set_toast("输入路径不存在，请检查后重试");
                    }
                    match purpose {
                        PathFallbackPurpose::AddFilesOrFolder => {
                            return Task::perform(
                                expand_paths_async(vec![path]),
                                Message::PathsExpanded,
                            );
                        }
                        PathFallbackPurpose::SetSaveDir => {
                            if path.is_dir() {
                                self.config.save_dir = path;
                                let _ = self.config.save();
                                return self.set_toast("已更新保存目录");
                            }
                            return self.set_toast("保存目录必须是一个已存在的文件夹");
                        }
                    }
                }
                Task::none()
            }
            Message::AcceptIncoming => {
                if let Some(pending) = self.pending_incoming.take() {
                    return self.accept_incoming_request(pending);
                }
                Task::none()
            }
            Message::DeclineIncoming => {
                if let Some(mut pending) = self.pending_incoming.take()
                    && let Some(tx) = pending.decision_tx.take()
                {
                    let _ = tx.send(PrepareUploadDecision::Decline);
                }
                Task::none()
            }
            Message::CancelActiveTransfer => {
                if let Some(transfer) = &mut self.active_transfer {
                    transfer.cancel.cancel();
                    transfer.cancelled = true;
                    if transfer.direction == TransferDirection::Receiving {
                        let backend = self.backend.clone();
                        let sid = transfer.session_id.clone();
                        tokio::spawn(async move {
                            if let Some(b) = backend.lock().await.as_ref() {
                                b.server.cancel_session(&sid).await;
                            }
                        });
                    }
                }
                Task::none()
            }
            Message::CloseTransferModal => {
                if let Some(t) = &self.active_transfer
                    && t.direction == TransferDirection::Sending
                    && t.finished
                    && t.error.is_none()
                    && !t.cancelled
                {
                    self.selected_items.clear();
                }
                self.active_transfer = None;
                Task::none()
            }
            Message::ProgressTick => {
                if let Some(transfer) = &mut self.active_transfer
                    && !transfer.finished
                    && !transfer.cancelled
                    && transfer.error.is_none()
                {
                    transfer.update_speed_sample();
                }
                Task::none()
            }
            Message::WindowEvent(event) => match event {
                Event::Window(window::Event::FileDropped(path)) => {
                    Task::perform(expand_paths_async(vec![path]), Message::PathsExpanded)
                }
                Event::Window(window::Event::CloseRequested) => {
                    if self.config.close_to_tray {
                        if self.tray_available {
                            return window::latest()
                                .and_then(|id| window::set_mode(id, window::Mode::Hidden));
                        }
                        return window::latest().and_then(|id| window::minimize(id, true));
                    }
                    let has_active = self.active_transfer.as_ref().is_some_and(|t| {
                        !t.finished && !t.cancelled && t.error.is_none()
                    });
                    if has_active {
                        self.active_modal = Some(ActiveModal::ConfirmExit);
                        return Task::none();
                    }
                    self.update(Message::ForceExitApp)
                }
                Event::Keyboard(keyboard::Event::KeyPressed { key, .. })
                    if self.pending_incoming.is_some() =>
                {
                    match key {
                        keyboard::Key::Named(keyboard::key::Named::Enter) => {
                            self.update(Message::AcceptIncoming)
                        }
                        keyboard::Key::Named(keyboard::key::Named::Escape) => {
                            self.update(Message::DeclineIncoming)
                        }
                        _ => Task::none(),
                    }
                }
                _ => Task::none(),
            },
            Message::Tray(cmd) => match cmd {
                TrayCommand::ShowWindow => window::latest().and_then(|id| {
                    Task::batch([
                        window::set_mode(id, window::Mode::Windowed),
                        window::minimize(id, false),
                        window::gain_focus(id),
                    ])
                }),
                TrayCommand::Quit => self.update(Message::ForceExitApp),
            },
            Message::BackendRestarted(res) => match res {
                Ok(()) => {
                    self.server_error = None;
                    self.set_toast("网络服务已就绪")
                }
                Err(err) => {
                    self.server_error = Some(err.clone());
                    self.set_toast(err)
                }
            },
            Message::Backend(slot) => {
                let ev = slot.lock().ok().and_then(|mut g| g.take());
                if let Some(ev) = ev {
                    self.handle_backend_event(ev)
                } else {
                    Task::none()
                }
            }
            Message::ClearToast => {
                self.toast = None;
                Task::none()
            }
        }
    }

    fn accept_incoming_request(&mut self, mut req: PendingIncomingRequest) -> Task<Message> {
        // 若全部为纯文本 preview 消息，直接消费 preview 并返回空接受集（HTTP 204）
        if req.files.iter().all(|f| f.is_text_message()) {
            let combined: String = req
                .files
                .iter()
                .filter_map(|f| f.preview.as_deref())
                .collect::<Vec<_>>()
                .join("\n\n");
            if let Some(tx) = req.decision_tx.take() {
                let _ = tx.send(PrepareUploadDecision::Accept(HashSet::new()));
            }
            self.history.push(ReceiveHistoryEntry::new_text(
                combined.clone(),
                combined.len() as u64,
                req.sender_alias.clone(),
            ));
            self.active_modal = Some(ActiveModal::ReceivedText {
                sender: req.sender_alias,
                text: combined,
            });
            return Task::none();
        }

        let accepted_ids: HashSet<String> = req.files.iter().map(|f| f.id.clone()).collect();
        let trackers: Vec<TransferFileTracker> = req
            .files
            .iter()
            .map(|f| TransferFileTracker {
                id: f.id.clone(),
                name: f.file_name.clone(),
                total_bytes: f.size,
                transferred: Arc::new(AtomicU64::new(0)),
                status: TransferFileStatus::Pending,
            })
            .collect();
        let total_bytes: u64 = trackers.iter().map(|t| t.total_bytes).sum();
        let now = Instant::now();

        self.active_transfer = Some(ActiveTransfer {
            session_id: req.session_id.clone(),
            direction: TransferDirection::Receiving,
            peer_alias: req.sender_alias,
            peer_host: req.ip.to_string(),
            peer_port: 0,
            peer_protocol: if self.config.https {
                ProtocolType::Https
            } else {
                ProtocolType::Http
            },
            files: trackers,
            total_bytes,
            started_at: now,
            cancel: CancellationToken::new(),
            finished: false,
            cancelled: false,
            error: None,
            last_sample_bytes: 0,
            last_sample_at: now,
            speed_bps: 0.0,
        });

        if let Some(tx) = req.decision_tx.take() {
            let _ = tx.send(PrepareUploadDecision::Accept(accepted_ids));
        }
        Task::none()
    }

    fn handle_backend_event(&mut self, ev: BackendEvent) -> Task<Message> {
        match ev {
            BackendEvent::ServiceStarted {
                port,
                https: _,
                multicast_warning,
            } => {
                self.active_port = port;
                self.server_error = None;
                self.multicast_warning = multicast_warning;
                Task::none()
            }
            BackendEvent::ServiceError(err) => {
                self.server_error = Some(err);
                Task::none()
            }
            BackendEvent::DeviceUpserted(dev) => {
                if let Some(existing) = self
                    .nearby_devices
                    .iter_mut()
                    .find(|d| d.fingerprint.eq_ignore_ascii_case(&dev.fingerprint))
                {
                    *existing = dev;
                } else {
                    self.nearby_devices.push(dev);
                }
                self.nearby_devices.sort_by(|a, b| a.alias.cmp(&b.alias));
                Task::none()
            }
            BackendEvent::SubnetScanDone { found_count } => {
                self.scanning_subnet = false;
                self.set_toast(format!("网段扫描完成，发现 {found_count} 台设备"))
            }
            BackendEvent::ManualProbeResult(res) => match res {
                Ok(dev) => {
                    let alias = dev.alias.clone();
                    let _ = self.handle_backend_event(BackendEvent::DeviceUpserted(dev));
                    self.set_toast(format!("已连接并添加设备：{alias}"))
                }
                Err(e) => self.set_toast(e),
            },
            BackendEvent::IncomingPrepareUpload {
                session_id,
                ip,
                sender_alias,
                sender_model,
                sender_fingerprint,
                files,
                decision_tx,
            } => {
                let mut file_list: Vec<FileDto> = files.into_values().collect();
                file_list.sort_by(|a, b| a.file_name.cmp(&b.file_name));

                let is_text_only = file_list.iter().all(|f| f.is_text_message());
                let auto_accept = !is_text_only
                    && match self.config.quick_save {
                        QuickSaveMode::On => true,
                        QuickSaveMode::Favorites => sender_fingerprint
                            .as_deref()
                            .is_some_and(|fp| self.config.is_favorite(fp)),
                        QuickSaveMode::Off => false,
                    };

                let req = PendingIncomingRequest {
                    session_id,
                    ip,
                    sender_alias,
                    sender_model,
                    sender_fingerprint,
                    files: file_list,
                    decision_tx: Some(decision_tx),
                };

                if auto_accept {
                    return self.accept_incoming_request(req);
                }
                self.pending_incoming = Some(req);
                Task::none()
            }
            BackendEvent::IncomingFileStarted {
                session_id,
                file_id,
                file: _,
                target_tx,
            } => {
                let atomic = if let Some(t) = &mut self.active_transfer
                    && t.session_id == session_id
                    && let Some(f) = t.files.iter_mut().find(|f| f.id == file_id)
                {
                    f.status = TransferFileStatus::InProgress;
                    f.transferred.clone()
                } else {
                    Arc::new(AtomicU64::new(0))
                };

                let (prog_tx, mut prog_rx) = mpsc::channel::<u64>(16);
                let (res_tx, res_rx) = oneshot::channel();
                let save_dir = self.config.save_dir.clone();
                let _ = ensure_dir_exists(&save_dir);

                let _ = target_tx.send(UploadSaveTarget {
                    save_dir,
                    progress_tx: Some(prog_tx),
                    result_tx: res_tx,
                });

                // 后台直接更新原子计数，绝不向 Iced 推送高频消息
                tokio::spawn(async move {
                    while let Some(written) = prog_rx.recv().await {
                        atomic.store(written, Ordering::Relaxed);
                    }
                });

                let ev_tx = self.event_tx.clone();
                tokio::spawn(async move {
                    let result = match res_rx.await {
                        Ok(r) => r,
                        Err(_) => Err("接收中断".to_string()),
                    };
                    let _ = ev_tx.send(BackendEvent::IncomingFileFinished {
                        session_id,
                        file_id,
                        result,
                    });
                });
                Task::none()
            }
            BackendEvent::IncomingFileFinished {
                session_id,
                file_id,
                result,
            } => {
                if let Some(t) = &mut self.active_transfer
                    && t.session_id == session_id
                    && let Some(f) = t.files.iter_mut().find(|f| f.id == file_id)
                {
                    match result {
                        Ok(saved_path) => {
                            f.transferred.store(f.total_bytes, Ordering::Relaxed);
                            f.status = TransferFileStatus::Finished;
                            self.history.push(ReceiveHistoryEntry::new_file(
                                f.name.clone(),
                                saved_path,
                                f.total_bytes,
                                t.peer_alias.clone(),
                            ));
                        }
                        Err(e) => {
                            f.status = TransferFileStatus::Failed(e);
                        }
                    }
                }
                Task::none()
            }
            BackendEvent::IncomingSessionEnded { session_id, reason } => {
                if let Some(t) = &mut self.active_transfer
                    && t.session_id == session_id
                {
                    match reason {
                        SessionEndReason::Finished => t.finished = true,
                        SessionEndReason::Cancelled => t.cancelled = true,
                    }
                }
                Task::none()
            }
            BackendEvent::IncomingPrepareAborted { session_id } => {
                if let Some(p) = &self.pending_incoming
                    && p.session_id == session_id
                {
                    self.pending_incoming = None;
                    return self.set_toast("发送方已取消请求");
                }
                Task::none()
            }
            BackendEvent::OutgoingStatus { session_id, status } => {
                if let Some(t) = &mut self.active_transfer
                    && t.session_id == session_id
                {
                    match status {
                        OutgoingUpdate::Accepted {
                            remote_session_id: _,
                            text_only_204: _,
                        } => {}
                        OutgoingUpdate::FileStatus { file_id, status } => {
                            if let Some(f) = t.files.iter_mut().find(|f| f.id == file_id) {
                                f.status = status;
                            }
                        }
                        OutgoingUpdate::Finished => t.finished = true,
                        OutgoingUpdate::Failed(e) => t.error = Some(e),
                        OutgoingUpdate::Cancelled => t.cancelled = true,
                    }
                }
                Task::none()
            }
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            iced::event::listen_with(|event, _status, _id| match event {
                Event::Window(window::Event::FileDropped(_))
                | Event::Window(window::Event::CloseRequested)
                | Event::Keyboard(keyboard::Event::KeyPressed { .. }) => {
                    Some(Message::WindowEvent(event))
                }
                _ => None,
            }),
            Subscription::run(backend_event_stream)
                .map(|ev| Message::Backend(Arc::new(Mutex::new(Some(ev))))),
            Subscription::run(tray_event_stream).map(Message::Tray),
        ];

        // 仅在活动传输进行中按 100ms 定时刷新进度与速率（空闲时 0 轮询开销）
        if let Some(t) = &self.active_transfer
            && !t.finished
            && !t.cancelled
            && t.error.is_none()
        {
            subs.push(iced::time::every(Duration::from_millis(100)).map(|_| Message::ProgressTick));
        }

        Subscription::batch(subs)
    }

    fn view(&self) -> Element<'_, Message> {
        let p = theme::palette(self.config.theme);
        let soft_hex = if p.is_dark { "#1B3B38" } else { "#D8F0EC" };

        // 左侧固定导航栏
        let sidebar = container(
            column![
                row![
                    icons::brand_emblem(p.primary_hex, soft_hex, 34.0),
                    column![
                        text("LocalSend").size(16),
                        text("信创离线版").size(11).color(p.muted),
                    ]
                    .spacing(1),
                ]
                .spacing(10)
                .align_y(Alignment::Center)
                .padding([6, 8]),
                nav_item(p, "receive", "接收", self.tab == ActiveTab::Receive, ActiveTab::Receive),
                nav_item(p, "send", "发送", self.tab == ActiveTab::Send, ActiveTab::Send),
                nav_item(p, "settings", "设置", self.tab == ActiveTab::Settings, ActiveTab::Settings),
                space::vertical(),
                row![
                    text(format!("v{APP_VERSION}")).size(12).color(p.muted),
                    space::horizontal(),
                    button(icons::icon(
                        if p.is_dark { "sun" } else { "moon" },
                        p.muted_hex,
                        16.0,
                    ))
                    .padding([6, 8])
                    .style(theme::nav_btn_style(p, false))
                    .on_press(Message::ToggleTheme),
                ]
                .align_y(Alignment::Center)
                .padding([4, 6]),
            ]
            .spacing(8),
        )
        .width(Length::Fixed(186.0))
        .height(Length::Fill)
        .padding(12)
        .style(theme::sidebar_style(p));

        let page: Element<'_, Message> = match self.tab {
            ActiveTab::Receive => receive_tab::view(self, p),
            ActiveTab::Send => send_tab::view(self, p),
            ActiveTab::Settings => settings_tab::view(self, p),
        };

        let mut main_area = container(page)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(theme::main_bg_style(p));

        if let Some(toast) = &self.toast {
            main_area = container(stack![
                main_area,
                container(
                    container(text(toast).size(13))
                        .padding([8, 16])
                        .style(theme::pill_style(p.primary, iced::Color::WHITE))
                )
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(Alignment::Center)
                .align_y(Alignment::End)
                .padding(20),
            ])
            .width(Length::Fill)
            .height(Length::Fill);
        }

        let base: Element<'_, Message> = row![sidebar, main_area]
            .width(Length::Fill)
            .height(Length::Fill)
            .into();

        if let Some(overlay) = modals::view_overlay(self, p) {
            stack![base, overlay].into()
        } else {
            base
        }
    }
}

fn nav_item<'a>(
    p: theme::Palette,
    icon_name: &str,
    label: &'a str,
    active: bool,
    tab: ActiveTab,
) -> Element<'a, Message> {
    let icon_color = if active { p.primary_hex } else { p.icon_hex };
    button(
        row![icons::icon(icon_name, icon_color, 18.0), text(label).size(14)]
            .spacing(10)
            .align_y(Alignment::Center),
    )
    .padding([10, 14])
    .width(Length::Fill)
    .style(theme::nav_btn_style(p, active))
    .on_press(Message::SwitchTab(tab))
    .into()
}

fn backend_event_stream() -> impl iced::futures::Stream<Item = BackendEvent> {
    iced::stream::channel(64, |mut output: iced::futures::channel::mpsc::Sender<BackendEvent>| async move {
        let rx = EVENT_RX_SLOT
            .get()
            .and_then(|slot| slot.lock().ok().and_then(|mut g| g.take()));
        let Some(mut rx) = rx else {
            std::future::pending::<()>().await;
            return;
        };
        while let Some(ev) = rx.recv().await {
            let _ = output.send(ev).await;
        }
    })
}

fn tray_event_stream() -> impl iced::futures::Stream<Item = TrayCommand> {
    iced::stream::channel(16, |mut output: iced::futures::channel::mpsc::Sender<TrayCommand>| async move {
        let rx = TRAY_RX_SLOT
            .get()
            .and_then(|slot| slot.lock().ok().and_then(|mut g| g.take()));
        let Some(mut rx) = rx else {
            std::future::pending::<()>().await;
            return;
        };
        while let Some(cmd) = rx.recv().await {
            let _ = output.send(cmd).await;
        }
    })
}

pub fn run() -> iced::Result {
    let (sc_font, font_bytes) = theme::detect_preferred_sc_font();
    let mut builder = iced::application(
        LocalSendApp::boot,
        LocalSendApp::update,
        LocalSendApp::view,
    )
    .title(|_: &LocalSendApp| APP_WINDOW_TITLE.to_string())
    .theme(|app: &LocalSendApp| theme::iced_theme(app.config.theme))
    .subscription(LocalSendApp::subscription)
    .default_font(sc_font)
    .antialiasing(true)
    .window(window::Settings {
        size: Size::new(980.0, 680.0),
        min_size: Some(Size::new(760.0, 520.0)),
        exit_on_close_request: false,
        ..Default::default()
    });

    if let Some(bytes) = font_bytes {
        builder = builder.font(bytes);
    }

    builder.run()
}
