//! 后台网络服务管理器：支持热重启 HTTP/HTTPS Server 与 UDP 组播、设备发现聚合与无锁原子进度追踪。

use crate::app::config::{detect_device_model, AppConfig};
use crate::app::files::{SelectedItem, SelectedItemKind};
use crate::protocol::client::{ClientError, LsHttpClientV2};
use crate::protocol::crypto::SelfSignedCert;
use crate::protocol::discovery::{
    start_discovery, DeviceIdentity, DiscoveredDevice, DiscoveryConfig, DiscoveryEvent,
    DiscoveryHandle, DEFAULT_DISCOVERY_TIMEOUT,
};
use crate::protocol::interface::{local_ipv4_addresses, InterfaceFilter};
use crate::protocol::model::{
    DeviceType, FileContent, FileDto, LocalDeviceInfo, PrepareUploadRequestDtoV2, ProtocolType,
    PROTOCOL_VERSION_V2,
};
use crate::protocol::multicast::{DEFAULT_MULTICAST_GROUP, DEFAULT_MULTICAST_GROUP_V6};
use crate::protocol::server::{
    start_server, PrepareUploadDecision, ServerConfigV2, ServerEventV2, ServerHandle,
    SessionEndReason, TlsServerConfig, UploadSaveTarget,
};
use bytes::Bytes;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

/// 单个传输文件的无锁进度状态（后台流式线程仅更新 `transferred` 原子计数，UI 按 100ms 轮询刷新）。
#[derive(Clone, Debug)]
pub struct TransferFileTracker {
    pub id: String,
    pub name: String,
    pub total_bytes: u64,
    pub transferred: Arc<AtomicU64>,
    pub status: TransferFileStatus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferFileStatus {
    Pending,
    InProgress,
    Finished,
    Failed(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferDirection {
    Sending,
    Receiving,
}

/// 活动传输会话（发送或接收共用），包含所有文件的原子进度句柄与取消令牌。
#[derive(Clone, Debug)]
pub struct ActiveTransfer {
    pub session_id: String,
    pub direction: TransferDirection,
    pub peer_alias: String,
    pub peer_host: String,
    pub peer_port: u16,
    pub peer_protocol: ProtocolType,
    pub files: Vec<TransferFileTracker>,
    pub total_bytes: u64,
    pub started_at: Instant,
    pub cancel: CancellationToken,
    pub finished: bool,
    pub cancelled: bool,
    pub error: Option<String>,
    pub last_sample_bytes: u64,
    pub last_sample_at: Instant,
    pub speed_bps: f64,
}

impl ActiveTransfer {
    pub fn transferred_bytes(&self) -> u64 {
        self.files
            .iter()
            .map(|f| f.transferred.load(Ordering::Relaxed).min(f.total_bytes))
            .sum()
    }

    pub fn completed_count(&self) -> usize {
        self.files
            .iter()
            .filter(|f| matches!(f.status, TransferFileStatus::Finished))
            .count()
    }

    pub fn update_speed_sample(&mut self) {
        let now = Instant::now();
        let cur = self.transferred_bytes();
        let dt = now.duration_since(self.last_sample_at).as_secs_f64();
        if dt >= 0.08 {
            let delta = cur.saturating_sub(self.last_sample_bytes) as f64;
            let inst = delta / dt;
            // 指数平滑，避免瞬时速率抖动
            self.speed_bps = if self.speed_bps <= 1.0 {
                inst
            } else {
                self.speed_bps * 0.65 + inst * 0.35
            };
            self.last_sample_bytes = cur;
            self.last_sample_at = now;
        }
    }
}

/// 后台发往 UI 的事件（均低频事件，绝不包含高频分块进度）。
pub enum BackendEvent {
    ServiceStarted {
        port: u16,
        https: bool,
        multicast_warning: Option<String>,
    },
    ServiceError(String),
    DeviceUpserted(DiscoveredDevice),
    SubnetScanDone {
        found_count: usize,
    },
    ManualProbeResult(Result<DiscoveredDevice, String>),
    IncomingPrepareUpload {
        session_id: String,
        ip: IpAddr,
        sender_alias: String,
        sender_model: Option<String>,
        sender_fingerprint: Option<String>,
        files: HashMap<String, FileDto>,
        decision_tx: oneshot::Sender<PrepareUploadDecision>,
    },
    IncomingFileStarted {
        session_id: String,
        file_id: String,
        file: FileDto,
        target_tx: oneshot::Sender<UploadSaveTarget>,
    },
    IncomingFileFinished {
        session_id: String,
        file_id: String,
        result: Result<PathBuf, String>,
    },
    IncomingSessionEnded {
        session_id: String,
        reason: SessionEndReason,
    },
    IncomingPrepareAborted {
        session_id: String,
    },
    OutgoingStatus {
        session_id: String,
        status: OutgoingUpdate,
    },
}

#[derive(Debug)]
pub enum OutgoingUpdate {
    Accepted {
        remote_session_id: String,
        text_only_204: bool,
    },
    FileStatus {
        file_id: String,
        status: TransferFileStatus,
    },
    Finished,
    Failed(String),
    Cancelled,
}

/// 正在运行的后台服务实例，支持随时优雅热重启。
pub struct RunningBackend {
    pub server: Arc<ServerHandle>,
    pub discovery: Arc<DiscoveryHandle>,
    pub cancel: CancellationToken,
    pub device_info: LocalDeviceInfo,
}

impl RunningBackend {
    pub async fn stop(self) {
        self.cancel.cancel();
        self.discovery.stop().await;
        self.server.stop().await;
    }
}

pub async fn start_backend(
    cfg: AppConfig,
    cert: SelfSignedCert,
    event_tx: mpsc::UnboundedSender<BackendEvent>,
) -> Result<RunningBackend, String> {
    let protocol = if cfg.https {
        ProtocolType::Https
    } else {
        ProtocolType::Http
    };

    let multicast_group: Ipv4Addr = cfg
        .multicast_group
        .trim()
        .parse()
        .unwrap_or(DEFAULT_MULTICAST_GROUP);

    let interface_filter = InterfaceFilter {
        bound_interface: cfg.bound_interface.clone(),
        whitelist: None,
        blacklist: None,
    };

    // 若手动绑定了网卡且该网卡有唯一 IPv4，可选择绑定该 IPv4 或保持 0.0.0.0 以便本机与局域网均可达；
    // 为保证本机调试及双栈可达，TCP 服务监听 0.0.0.0，组播与网段扫描严格按 interface_filter 过滤！
    let device_info = LocalDeviceInfo {
        alias: cfg.alias.clone(),
        version: PROTOCOL_VERSION_V2.to_string(),
        device_model: Some(detect_device_model()),
        device_type: Some(DeviceType::Desktop),
        fingerprint: cert.fingerprint.clone(),
        port: cfg.port,
        protocol,
        download: false,
    };

    let (srv_tx, mut srv_rx) = mpsc::channel::<ServerEventV2>(64);
    let tls = if cfg.https {
        Some(TlsServerConfig {
            cert_pem: cert.certificate_pem.clone(),
            private_key_pem: cert.private_key_pem.clone(),
            mandatory_client_auth: false,
        })
    } else {
        None
    };

    let server = start_server(ServerConfigV2 {
        bind_ip: None,
        port: cfg.port,
        tls,
        device: device_info.clone(),
        pin: cfg.pin.clone().filter(|p| !p.trim().is_empty()),
        verify_checksums: true,
        event_tx: srv_tx,
    })
    .await
    .map_err(|e| {
        format!(
            "启动监听端口 {} 失败（端口可能被占用或权限不足）：{e}",
            cfg.port
        )
    })?;

    let bound_port = server.port();
    let server = Arc::new(server);

    let (disc_tx, mut disc_rx) = mpsc::channel::<DiscoveryEvent>(64);
    let discovery = start_discovery(DiscoveryConfig {
        group: multicast_group,
        group_v6: Some(DEFAULT_MULTICAST_GROUP_V6),
        port: cfg.port,
        interface_filter,
        device: device_info.clone(),
        identity: DeviceIdentity {
            cert_pem: cert.certificate_pem.clone(),
            private_key_pem: cert.private_key_pem.clone(),
        },
        timeout: DEFAULT_DISCOVERY_TIMEOUT,
        event_tx: Some(disc_tx),
    })
    .await;
    let multicast_warning = discovery
        .multicast_error()
        .map(|e| format!("UDP 组播监听受限（仍可使用网段扫描与手动 IP）：{e}"));
    let discovery = Arc::new(discovery);

    let cancel = CancellationToken::new();

    // 转发服务端事件
    tokio::spawn({
        let event_tx = event_tx.clone();
        let discovery = discovery.clone();
        let cancel = cancel.clone();
        async move {
            loop {
                let ev = tokio::select! {
                    _ = cancel.cancelled() => break,
                    ev = srv_rx.recv() => match ev {
                        Some(e) => e,
                        None => break,
                    }
                };
                match ev {
                    ServerEventV2::Register {
                        ip,
                        info,
                        verified_fingerprint,
                    } => {
                        tracing::info!(
                            "[DISCOVER/TCP] 收到 /register: {} ({}) proto={:?} verified_tls={}",
                            info.alias,
                            ip,
                            info.protocol,
                            verified_fingerprint.is_some()
                        );
                        let fp = verified_fingerprint
                            .clone()
                            .unwrap_or_else(|| info.fingerprint.clone());
                        let dev = DiscoveredDevice {
                            alias: info.alias,
                            version: info.version,
                            device_model: info.device_model,
                            device_type: info.device_type,
                            fingerprint: fp,
                            host: ip.to_string(),
                            port: info.port,
                            protocol: info.protocol,
                            download: info.download,
                            verified_tls: info.protocol == ProtocolType::Https
                                && verified_fingerprint.is_some(),
                            last_seen: SystemTime::now(),
                        };
                        let stored = discovery.observe_inbound(dev);
                        let _ = event_tx.send(BackendEvent::DeviceUpserted(stored));
                    }
                    ServerEventV2::PrepareUpload {
                        session_id,
                        ip,
                        info,
                        sender_fingerprint,
                        files,
                        decision_tx,
                    } => {
                        tracing::info!(
                            "[RECEIVE] 收到传输请求 session={} from={} ({}) files={}",
                            session_id,
                            info.alias,
                            ip,
                            files.len()
                        );
                        let _ = event_tx.send(BackendEvent::IncomingPrepareUpload {
                            session_id,
                            ip,
                            sender_alias: info.alias,
                            sender_model: info.device_model,
                            sender_fingerprint,
                            files,
                            decision_tx,
                        });
                    }
                    ServerEventV2::FileUpload {
                        session_id,
                        file_id,
                        file,
                        target_tx,
                    } => {
                        let _ = event_tx.send(BackendEvent::IncomingFileStarted {
                            session_id,
                            file_id,
                            file,
                            target_tx,
                        });
                    }
                    ServerEventV2::SessionEnd { session_id, reason } => {
                        tracing::info!("[RECEIVE] 会话结束 session={session_id} reason={reason:?}");
                        let _ = event_tx.send(BackendEvent::IncomingSessionEnded {
                            session_id,
                            reason,
                        });
                    }
                    ServerEventV2::PrepareUploadAborted { session_id } => {
                        let _ = event_tx.send(BackendEvent::IncomingPrepareAborted { session_id });
                    }
                    ServerEventV2::CancelReceived { ip, session_id } => {
                        tracing::info!("[CANCEL] 收到对端取消请求 ip={ip} session={session_id}");
                    }
                }
            }
        }
    });

    // 转发发现事件
    tokio::spawn({
        let event_tx = event_tx.clone();
        let cancel = cancel.clone();
        async move {
            loop {
                let ev = tokio::select! {
                    _ = cancel.cancelled() => break,
                    ev = disc_rx.recv() => match ev {
                        Some(e) => e,
                        None => break,
                    }
                };
                match ev {
                    DiscoveryEvent::Discovered(dev) | DiscoveryEvent::Updated(dev) => {
                        tracing::info!(
                            "[DISCOVER/UDP] 发现设备: {} ({}:{}, {:?})",
                            dev.alias,
                            dev.host,
                            dev.port,
                            dev.protocol
                        );
                        let _ = event_tx.send(BackendEvent::DeviceUpserted(dev));
                    }
                    DiscoveryEvent::MulticastFailed => {
                        let _ = event_tx.send(BackendEvent::ServiceError(
                            "UDP 组播套接字失效，可尝试在设置页重启网络服务".to_string(),
                        ));
                    }
                }
            }
        }
    });

    // 启动后立即发起首轮组播通告
    tokio::spawn({
        let discovery = discovery.clone();
        async move {
            discovery.announce().await;
        }
    });

    let _ = event_tx.send(BackendEvent::ServiceStarted {
        port: bound_port,
        https: cfg.https,
        multicast_warning,
    });

    Ok(RunningBackend {
        server,
        discovery,
        cancel,
        device_info,
    })
}

/// 发起同 `/24` 网段并发扫描（遵循当前网卡绑定过滤规则）。
pub fn spawn_subnet_scan(
    discovery: Arc<DiscoveryHandle>,
    bound_interface: Option<String>,
    port: u16,
    protocol: ProtocolType,
    event_tx: mpsc::UnboundedSender<BackendEvent>,
) {
    tokio::spawn(async move {
        let filter = InterfaceFilter {
            bound_interface,
            whitelist: None,
            blacklist: None,
        };
        let ips = local_ipv4_addresses(&filter).unwrap_or_default();
        let mut total_found = 0usize;
        for ip in ips {
            tracing::info!("[SCAN] 正在扫描网段 {ip}/24 :{port} ({protocol:?})");
            if let Ok(found) = discovery.scan_subnet(ip, port, protocol).await {
                total_found += found.len();
                for dev in found {
                    let _ = event_tx.send(BackendEvent::DeviceUpserted(dev));
                }
            }
        }
        let _ = event_tx.send(BackendEvent::SubnetScanDone {
            found_count: total_found,
        });
    });
}

/// 发起单设备发送会话（支持纯文本 preview 直传与多文件/文件夹流式传输，进度仅写 `Arc<AtomicU64>`）。
#[allow(clippy::too_many_arguments)]
pub fn spawn_send_session(
    local_session_id: String,
    target: DiscoveredDevice,
    items: Vec<SelectedItem>,
    trackers: Vec<TransferFileTracker>,
    sender_info: LocalDeviceInfo,
    cert: SelfSignedCert,
    pin: Option<String>,
    cancel: CancellationToken,
    event_tx: mpsc::UnboundedSender<BackendEvent>,
) {
    tokio::spawn(async move {
        let expected_fp = if target.protocol == ProtocolType::Https && target.verified_tls {
            Some(target.fingerprint.clone())
        } else {
            None
        };

        let client = match LsHttpClientV2::try_new(
            &cert.private_key_pem,
            &cert.certificate_pem,
            expected_fp,
            None,
        ) {
            Ok(c) => c,
            Err(e) => {
                let _ = event_tx.send(BackendEvent::OutgoingStatus {
                    session_id: local_session_id,
                    status: OutgoingUpdate::Failed(format!("创建客户端失败：{e}")),
                });
                return;
            }
        };

        let mut file_map = HashMap::new();
        for item in &items {
            file_map.insert(item.id.clone(), item.to_file_dto());
        }

        let req = PrepareUploadRequestDtoV2 {
            info: sender_info.to_register_dto(),
            files: file_map,
        };

        let prep = match client
            .prepare_upload(
                target.protocol,
                &target.host,
                target.port,
                &req,
                pin.as_deref(),
                cancel.clone(),
            )
            .await
        {
            Ok(p) => p,
            Err(ClientError::Cancelled) => {
                let _ = event_tx.send(BackendEvent::OutgoingStatus {
                    session_id: local_session_id,
                    status: OutgoingUpdate::Cancelled,
                });
                return;
            }
            Err(ClientError::StatusCode { status: 403, .. }) => {
                let _ = event_tx.send(BackendEvent::OutgoingStatus {
                    session_id: local_session_id,
                    status: OutgoingUpdate::Failed("对方拒绝了接收请求".to_string()),
                });
                return;
            }
            Err(ClientError::StatusCode { status: 401, .. }) => {
                let _ = event_tx.send(BackendEvent::OutgoingStatus {
                    session_id: local_session_id,
                    status: OutgoingUpdate::Failed("对方需要正确的接收 PIN 码".to_string()),
                });
                return;
            }
            Err(ClientError::StatusCode { status: 409, .. }) => {
                let _ = event_tx.send(BackendEvent::OutgoingStatus {
                    session_id: local_session_id,
                    status: OutgoingUpdate::Failed("对方正在处理另一个传输任务".to_string()),
                });
                return;
            }
            Err(e) => {
                let _ = event_tx.send(BackendEvent::OutgoingStatus {
                    session_id: local_session_id,
                    status: OutgoingUpdate::Failed(format!("发起传输失败：{e}")),
                });
                return;
            }
        };

        // HTTP 204：纯文本消息已由对端直接接收，无需后续 /upload
        if prep.status_code == 204 || prep.response.is_none() {
            for t in &trackers {
                t.transferred.store(t.total_bytes, Ordering::Relaxed);
                let _ = event_tx.send(BackendEvent::OutgoingStatus {
                    session_id: local_session_id.clone(),
                    status: OutgoingUpdate::FileStatus {
                        file_id: t.id.clone(),
                        status: TransferFileStatus::Finished,
                    },
                });
            }
            let _ = event_tx.send(BackendEvent::OutgoingStatus {
                session_id: local_session_id.clone(),
                status: OutgoingUpdate::Accepted {
                    remote_session_id: String::new(),
                    text_only_204: true,
                },
            });
            let _ = event_tx.send(BackendEvent::OutgoingStatus {
                session_id: local_session_id,
                status: OutgoingUpdate::Finished,
            });
            return;
        }

        let body = prep.response.unwrap();
        let remote_sid = body.session_id.clone();
        let _ = event_tx.send(BackendEvent::OutgoingStatus {
            session_id: local_session_id.clone(),
            status: OutgoingUpdate::Accepted {
                remote_session_id: remote_sid.clone(),
                text_only_204: false,
            },
        });

        let mut tracker_by_id: HashMap<String, Arc<AtomicU64>> = HashMap::new();
        for t in &trackers {
            tracker_by_id.insert(t.id.clone(), t.transferred.clone());
        }

        let mut had_error = false;
        let accepted_ids: HashSet<String> = body.files.keys().cloned().collect();

        for item in items {
            if cancel.is_cancelled() {
                let _ = client
                    .cancel(target.protocol, &target.host, target.port, &remote_sid)
                    .await;
                let _ = event_tx.send(BackendEvent::OutgoingStatus {
                    session_id: local_session_id,
                    status: OutgoingUpdate::Cancelled,
                });
                return;
            }

            let Some(token) = body.files.get(&item.id) else {
                if !accepted_ids.contains(&item.id) {
                    let _ = event_tx.send(BackendEvent::OutgoingStatus {
                        session_id: local_session_id.clone(),
                        status: OutgoingUpdate::FileStatus {
                            file_id: item.id,
                            status: TransferFileStatus::Failed("已跳过".to_string()),
                        },
                    });
                }
                continue;
            };

            let _ = event_tx.send(BackendEvent::OutgoingStatus {
                session_id: local_session_id.clone(),
                status: OutgoingUpdate::FileStatus {
                    file_id: item.id.clone(),
                    status: TransferFileStatus::InProgress,
                },
            });

            let atomic = tracker_by_id
                .get(&item.id)
                .cloned()
                .unwrap_or_else(|| Arc::new(AtomicU64::new(0)));

            let content = match item.kind {
                SelectedItemKind::File { path, .. } => FileContent::Path(path),
                SelectedItemKind::Text { content } => FileContent::Bytes(Bytes::from(content)),
            };

            let res = client
                .upload(
                    target.protocol,
                    &target.host,
                    target.port,
                    &remote_sid,
                    &item.id,
                    token,
                    content,
                    move |sent| {
                        atomic.store(sent, Ordering::Relaxed);
                    },
                    cancel.clone(),
                )
                .await;

            match res {
                Ok(()) => {
                    if let Some(a) = tracker_by_id.get(&item.id) {
                        a.store(item.size, Ordering::Relaxed);
                    }
                    let _ = event_tx.send(BackendEvent::OutgoingStatus {
                        session_id: local_session_id.clone(),
                        status: OutgoingUpdate::FileStatus {
                            file_id: item.id,
                            status: TransferFileStatus::Finished,
                        },
                    });
                }
                Err(ClientError::Cancelled) => {
                    let _ = client
                        .cancel(target.protocol, &target.host, target.port, &remote_sid)
                        .await;
                    let _ = event_tx.send(BackendEvent::OutgoingStatus {
                        session_id: local_session_id,
                        status: OutgoingUpdate::Cancelled,
                    });
                    return;
                }
                Err(e) => {
                    had_error = true;
                    let _ = event_tx.send(BackendEvent::OutgoingStatus {
                        session_id: local_session_id.clone(),
                        status: OutgoingUpdate::FileStatus {
                            file_id: item.id,
                            status: TransferFileStatus::Failed(e.to_string()),
                        },
                    });
                }
            }
        }

        if had_error {
            let _ = event_tx.send(BackendEvent::OutgoingStatus {
                session_id: local_session_id,
                status: OutgoingUpdate::Failed("部分文件发送失败".to_string()),
            });
        } else {
            let _ = event_tx.send(BackendEvent::OutgoingStatus {
                session_id: local_session_id,
                status: OutgoingUpdate::Finished,
            });
        }
    });
}
