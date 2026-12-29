//! 设备发现管理：UDP 组播 + HTTP/HTTPS `register` 双向确认 + `/24` 并发网段扫描 + 手动 IP 探测。

use crate::protocol::client::{ClientError, LsHttpClientV2};
use crate::protocol::interface::InterfaceFilter;
use crate::protocol::model::{DeviceType, LocalDeviceInfo, ProtocolType, RegisterResponseDtoV2};
use crate::protocol::multicast::{self, MulticastConfig, MulticastEvent, MulticastHandle};
use futures_util::StreamExt;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::sync::{mpsc, oneshot};

pub const DEFAULT_DISCOVERY_TIMEOUT: Duration = Duration::from_millis(600);
const SCAN_CONCURRENCY: usize = 50;

#[derive(Clone)]
pub struct DeviceIdentity {
    pub cert_pem: String,
    pub private_key_pem: String,
}

#[derive(Clone, Debug)]
pub struct DiscoveredDevice {
    pub alias: String,
    pub version: String,
    pub device_model: Option<String>,
    pub device_type: Option<DeviceType>,
    pub fingerprint: String,
    pub host: String,
    pub port: u16,
    pub protocol: ProtocolType,
    pub download: bool,
    pub verified_tls: bool,
    pub last_seen: SystemTime,
}

#[derive(Clone, Debug)]
pub enum DiscoveryEvent {
    Discovered(DiscoveredDevice),
    Updated(DiscoveredDevice),
    MulticastFailed,
}

pub struct DiscoveryConfig {
    pub group: Ipv4Addr,
    pub group_v6: Option<Ipv6Addr>,
    pub port: u16,
    pub interface_filter: InterfaceFilter,
    pub device: LocalDeviceInfo,
    pub identity: DeviceIdentity,
    pub timeout: Duration,
    pub event_tx: Option<mpsc::Sender<DiscoveryEvent>>,
}

struct DiscoveryState {
    device: LocalDeviceInfo,
    identity: DeviceIdentity,
    timeout: Duration,
    devices: Mutex<HashMap<String, DiscoveredDevice>>,
    event_tx: Option<mpsc::Sender<DiscoveryEvent>>,
}

impl DiscoveryState {
    fn unpinned_client(&self) -> Result<LsHttpClientV2, ClientError> {
        LsHttpClientV2::try_new(
            &self.identity.private_key_pem,
            &self.identity.cert_pem,
            None,
            Some(self.timeout),
        )
    }

    fn upsert(&self, dev: DiscoveredDevice) -> DiscoveredDevice {
        let key = dev.fingerprint.to_ascii_uppercase();
        let mut map = self.devices.lock().unwrap();
        let is_new = !map.contains_key(&key);
        // 若已有经 HTTPS 校验过的记录，忽略同一指纹的明文 HTTP 降级覆盖
        if let Some(existing) = map.get(&key)
            && existing.verified_tls
            && !dev.verified_tls
        {
            return existing.clone();
        }
        map.insert(key, dev.clone());
        drop(map);

        if let Some(tx) = &self.event_tx {
            let ev = if is_new {
                DiscoveryEvent::Discovered(dev.clone())
            } else {
                DiscoveryEvent::Updated(dev.clone())
            };
            let _ = tx.try_send(ev);
        }
        dev
    }

    async fn probe_host(
        &self,
        client: &LsHttpClientV2,
        host: &str,
        port: u16,
        protocol: ProtocolType,
    ) -> Result<Option<DiscoveredDevice>, ClientError> {
        let res = client
            .register(protocol, host, port, &self.device.to_register_dto())
            .await?;

        let (fingerprint, verified_tls) = match protocol {
            ProtocolType::Https => {
                let fp = res
                    .cert_fingerprint
                    .ok_or_else(|| anyhow::anyhow!("HTTPS register 响应缺少证书指纹"))?;
                (fp, true)
            }
            ProtocolType::Http => (res.body.fingerprint.clone(), false),
        };

        if fingerprint.eq_ignore_ascii_case(&self.device.fingerprint) {
            return Ok(None);
        }

        let dev = build_discovered(res.body, host.to_string(), port, protocol, fingerprint, verified_tls);
        Ok(Some(self.upsert(dev)))
    }
}

fn build_discovered(
    body: RegisterResponseDtoV2,
    host: String,
    port: u16,
    protocol: ProtocolType,
    fingerprint: String,
    verified_tls: bool,
) -> DiscoveredDevice {
    DiscoveredDevice {
        alias: body.alias,
        version: body.version,
        device_model: body.device_model,
        device_type: body.device_type,
        fingerprint,
        host,
        port,
        protocol,
        download: body.download,
        verified_tls,
        last_seen: SystemTime::now(),
    }
}

pub struct DiscoveryHandle {
    multicast: Result<MulticastHandle, anyhow::Error>,
    state: Arc<DiscoveryState>,
    stop_tx: tokio::sync::Mutex<Option<oneshot::Sender<()>>>,
}

impl DiscoveryHandle {
    pub async fn announce(&self) {
        if let Ok(m) = &self.multicast {
            m.announce().await;
        }
    }

    pub async fn announce_once(&self) {
        if let Ok(m) = &self.multicast {
            m.announce_once().await;
        }
    }

    pub fn multicast_error(&self) -> Option<&anyhow::Error> {
        self.multicast.as_ref().err()
    }

    /// 手动输入 IP:Port 探测对端设备（解决跨子网或禁组播环境）。
    pub async fn probe(
        &self,
        host: &str,
        port: u16,
        protocol: ProtocolType,
    ) -> Result<Option<DiscoveredDevice>, ClientError> {
        let client = self.state.unpinned_client()?;
        self.state.probe_host(&client, host, port, protocol).await
    }

    /// 一键并发扫描同 `/24` 网段 `:port`（解决单位路由器禁用 UDP 组播）。
    pub async fn scan_subnet(
        &self,
        interface_ip: Ipv4Addr,
        port: u16,
        protocol: ProtocolType,
    ) -> Result<Vec<DiscoveredDevice>, ClientError> {
        let client = self.state.unpinned_client()?;
        let base = interface_ip.octets();
        let state = &self.state;
        let client_ref = &client;

        let found = futures_util::stream::iter(
            (1..=254u8)
                .map(|last| Ipv4Addr::new(base[0], base[1], base[2], last))
                .filter(|ip| *ip != interface_ip),
        )
        .map(|ip| async move {
            state
                .probe_host(client_ref, &ip.to_string(), port, protocol)
                .await
                .ok()
                .flatten()
        })
        .buffer_unordered(SCAN_CONCURRENCY)
        .filter_map(std::future::ready)
        .collect()
        .await;

        Ok(found)
    }

    /// 记录通过服务端 `POST /register` 主动连入的设备。
    pub fn observe_inbound(&self, dev: DiscoveredDevice) -> DiscoveredDevice {
        self.state.upsert(dev)
    }

    pub fn devices(&self) -> Vec<DiscoveredDevice> {
        let map = self.state.devices.lock().unwrap();
        let mut list: Vec<_> = map.values().cloned().collect();
        list.sort_by(|a, b| a.alias.cmp(&b.alias));
        list
    }

    pub async fn stop(&self) {
        if let Some(tx) = self.stop_tx.lock().await.take() {
            let _ = tx.send(());
        }
        if let Ok(m) = &self.multicast {
            m.wait_stopped().await;
        }
    }
}

pub async fn start_discovery(config: DiscoveryConfig) -> DiscoveryHandle {
    let (mc_tx, mut mc_rx) = mpsc::channel(64);
    let (stop_tx, stop_rx) = oneshot::channel();

    let multicast = multicast::start(
        MulticastConfig {
            group: config.group,
            group_v6: config.group_v6,
            port: config.port,
            interface_filter: config.interface_filter,
            device: config.device.clone(),
            event_tx: mc_tx,
        },
        stop_rx,
    )
    .await;

    let state = Arc::new(DiscoveryState {
        device: config.device,
        identity: config.identity,
        timeout: config.timeout,
        devices: Mutex::new(HashMap::new()),
        event_tx: config.event_tx,
    });

    tokio::spawn({
        let state = state.clone();
        async move {
            while let Some(event) = mc_rx.recv().await {
                match event {
                    MulticastEvent::Discovered {
                        ip,
                        scope_id: _,
                        message,
                    } => {
                        let state = state.clone();
                        tokio::spawn(async move {
                            let host = match ip {
                                IpAddr::V4(v4) => v4.to_string(),
                                IpAddr::V6(v6) => v6.to_string(),
                            };
                            let expected_fp = match message.protocol {
                                ProtocolType::Https => Some(message.fingerprint.clone()),
                                ProtocolType::Http => None,
                            };
                            if let Ok(client) = LsHttpClientV2::try_new(
                                &state.identity.private_key_pem,
                                &state.identity.cert_pem,
                                expected_fp,
                                Some(state.timeout),
                            ) {
                                let _ = state
                                    .probe_host(&client, &host, message.port, message.protocol)
                                    .await;
                            }
                        });
                    }
                    MulticastEvent::SocketsFailed => {
                        if let Some(tx) = &state.event_tx {
                            let _ = tx.try_send(DiscoveryEvent::MulticastFailed);
                        }
                    }
                }
            }
        }
    });

    DiscoveryHandle {
        multicast,
        state,
        stop_tx: tokio::sync::Mutex::new(Some(stop_tx)),
    }
}
