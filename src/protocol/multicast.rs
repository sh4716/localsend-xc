//! LocalSend v2.2 UDP 组播发现（默认 `224.0.0.167:53317` + IPv6 `ff12::fd3a:e420`）。

use crate::protocol::interface::{local_interfaces, InterfaceFilter};
use crate::protocol::model::{LocalDeviceInfo, MulticastMessageV2};
use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use tokio_util::sync::CancellationToken;

pub const DEFAULT_MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);
pub const DEFAULT_MULTICAST_GROUP_V6: Ipv6Addr =
    Ipv6Addr::new(0xff12, 0, 0, 0, 0, 0, 0xfd3a, 0xe420);
pub const DEFAULT_PORT: u16 = 53317;

const ANNOUNCE_DELAYS: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_millis(500),
    Duration::from_millis(2000),
];
const RECEIVE_BUFFER_SIZE: usize = 65536;
const MAX_CONSECUTIVE_ERRORS: u32 = 10;

pub struct MulticastConfig {
    pub group: Ipv4Addr,
    pub group_v6: Option<Ipv6Addr>,
    pub port: u16,
    pub interface_filter: InterfaceFilter,
    pub device: LocalDeviceInfo,
    pub event_tx: mpsc::Sender<MulticastEvent>,
}

#[derive(Clone, Debug)]
pub enum MulticastEvent {
    Discovered {
        ip: IpAddr,
        scope_id: Option<u32>,
        message: MulticastMessageV2,
    },
    SocketsFailed,
}

#[derive(Clone)]
struct SendSocket {
    target: SocketAddr,
    socket: Arc<UdpSocket>,
}

struct BoundMulticastSocket {
    description: String,
    target: SocketAddr,
    socket: Arc<UdpSocket>,
}

#[derive(Serialize)]
struct AnnouncedMessage {
    #[serde(flatten)]
    message: MulticastMessageV2,
    announce: bool,
}

struct MulticastState {
    device: LocalDeviceInfo,
    sockets: RwLock<Vec<SendSocket>>,
}

impl MulticastState {
    async fn send_once(&self) {
        let payload = match serde_json::to_vec(&AnnouncedMessage {
            message: self.device.to_multicast_message(),
            announce: true,
        }) {
            Ok(p) => p,
            Err(e) => {
                tracing::error!("序列化组播消息失败: {e:#}");
                return;
            }
        };

        let sockets = self.sockets.read().await.clone();
        for SendSocket { target, socket } in sockets {
            if let Err(e) = socket.send_to(&payload, target).await {
                tracing::debug!("组播发送至 {target} 失败: {e:#}");
            }
        }
    }
}

pub struct MulticastHandle {
    state: Arc<MulticastState>,
    cancel: CancellationToken,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl MulticastHandle {
    /// 发送一轮标准 3 次组播通告突发。
    pub async fn announce(&self) {
        for delay in ANNOUNCE_DELAYS {
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = tokio::time::sleep(delay) => {}
            }
            self.state.send_once().await;
        }
    }

    /// 立即发送单次组播通告（便于快速刷新与测试）。
    pub async fn announce_once(&self) {
        if !self.cancel.is_cancelled() {
            self.state.send_once().await;
        }
    }

    pub async fn wait_stopped(&self) {
        if let Some(task) = self.task.lock().await.take() {
            let _ = task.await;
        }
    }
}

pub async fn start(
    config: MulticastConfig,
    stop_rx: oneshot::Receiver<()>,
) -> anyhow::Result<MulticastHandle> {
    let sockets = bind_multicast_sockets(
        config.group,
        config.group_v6,
        config.port,
        &config.interface_filter,
    )?;

    if sockets.is_empty() {
        anyhow::bail!("没有可用网卡用于端口 {} 的 UDP 组播", config.port);
    }

    let send_sockets = sockets
        .iter()
        .map(|s| SendSocket {
            target: s.target,
            socket: s.socket.clone(),
        })
        .collect();

    let state = Arc::new(MulticastState {
        device: config.device,
        sockets: RwLock::new(send_sockets),
    });

    let cancel = CancellationToken::new();
    let task = tokio::spawn({
        let state = state.clone();
        let cancel = cancel.clone();
        let event_tx = config.event_tx;
        async move {
            let mut receivers = tokio::task::JoinSet::new();
            for sock in sockets {
                receivers.spawn(receive_loop(
                    sock,
                    state.clone(),
                    event_tx.clone(),
                    cancel.clone(),
                ));
            }

            tokio::select! {
                _ = async { while receivers.join_next().await.is_some() {} } => {
                    let _ = event_tx.try_send(MulticastEvent::SocketsFailed);
                }
                _ = stop_rx => {}
            }

            cancel.cancel();
            receivers.shutdown().await;
            state.sockets.write().await.clear();
        }
    });

    Ok(MulticastHandle {
        state,
        cancel,
        task: Mutex::new(Some(task)),
    })
}

async fn receive_loop(
    socket: BoundMulticastSocket,
    state: Arc<MulticastState>,
    event_tx: mpsc::Sender<MulticastEvent>,
    cancel: CancellationToken,
) {
    let mut buf = vec![0u8; RECEIVE_BUFFER_SIZE];
    let mut consecutive_errors = 0u32;

    loop {
        let recv = tokio::select! {
            _ = cancel.cancelled() => return,
            r = socket.socket.recv_from(&mut buf) => r,
        };

        let (size, source) = match recv {
            Ok(v) => {
                consecutive_errors = 0;
                v
            }
            Err(e) => {
                consecutive_errors += 1;
                tracing::debug!("组播接收错误 ({}): {e:#}", socket.description);
                if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                    return;
                }
                continue;
            }
        };

        let Ok(message) = serde_json::from_slice::<MulticastMessageV2>(&buf[..size]) else {
            continue;
        };

        if message.fingerprint.eq_ignore_ascii_case(&state.device.fingerprint) {
            continue;
        }

        let scope_id = match source {
            SocketAddr::V6(v6) if v6.scope_id() != 0 => Some(v6.scope_id()),
            _ => None,
        };

        if event_tx
            .send(MulticastEvent::Discovered {
                ip: source.ip(),
                scope_id,
                message,
            })
            .await
            .is_err()
        {
            return;
        }
    }
}

fn bind_multicast_sockets(
    group: Ipv4Addr,
    group_v6: Option<Ipv6Addr>,
    port: u16,
    filter: &InterfaceFilter,
) -> anyhow::Result<Vec<BoundMulticastSocket>> {
    let ifaces = local_interfaces(filter)?;
    let mut result = Vec::new();

    for iface in ifaces.v4 {
        match bind_v4_socket(group, port, iface.address) {
            Ok(sock) => result.push(BoundMulticastSocket {
                description: format!("{} ({})", iface.name, iface.address),
                target: SocketAddr::V4(SocketAddrV4::new(group, port)),
                socket: Arc::new(sock),
            }),
            Err(e) => tracing::debug!("绑定 IPv4 组播网卡 {} ({}) 失败: {e:#}", iface.name, iface.address),
        }
    }

    if let Some(g6) = group_v6 {
        for iface in ifaces.v6 {
            match bind_v6_socket(g6, port, iface.index) {
                Ok(sock) => result.push(BoundMulticastSocket {
                    description: format!("{} (v6 idx={})", iface.name, iface.index),
                    target: SocketAddr::V6(SocketAddrV6::new(g6, port, 0, iface.index)),
                    socket: Arc::new(sock),
                }),
                Err(e) => tracing::debug!("绑定 IPv6 组播网卡 {} 失败: {e:#}", iface.name),
            }
        }
    }

    // 兜底：若无非回环网卡可用（如离线测试环境），尝试在回环网卡绑定以便本机双实例测试
    if result.is_empty()
        && let Ok(sock) = bind_v4_socket(group, port, Ipv4Addr::LOCALHOST)
    {
        result.push(BoundMulticastSocket {
            description: "loopback (127.0.0.1)".to_string(),
            target: SocketAddr::V4(SocketAddrV4::new(group, port)),
            socket: Arc::new(sock),
        });
    }

    Ok(result)
}

fn bind_v4_socket(group: Ipv4Addr, port: u16, interface_ip: Ipv4Addr) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        let _ = socket.set_reuse_port(true);
    }
    socket.set_nonblocking(true)?;
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    socket.bind(&bind_addr.into())?;
    socket.set_multicast_loop_v4(true)?;
    socket.set_multicast_if_v4(&interface_ip)?;
    socket.join_multicast_v4(&group, &interface_ip)?;
    UdpSocket::from_std(socket.into())
}

fn bind_v6_socket(group: Ipv6Addr, port: u16, interface_index: u32) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        let _ = socket.set_reuse_port(true);
    }
    socket.set_nonblocking(true)?;
    let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
    socket.bind(&bind_addr.into())?;
    socket.set_multicast_loop_v6(true)?;
    socket.set_multicast_if_v6(interface_index)?;
    socket.join_multicast_v6(&group, interface_index)?;
    UdpSocket::from_std(socket.into())
}
