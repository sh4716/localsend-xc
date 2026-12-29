//! 本机网卡枚举、白名单/黑名单过滤与手动绑定网卡支持。

use std::net::{IpAddr, Ipv4Addr};

/// 网卡过滤规则（支持手动指定绑定网卡名或 IP 通配符白名单/黑名单）。
#[derive(Clone, Debug, Default)]
pub struct InterfaceFilter {
    /// 手动指定的绑定网卡名称（如 `"Ethernet"`, `"enp3s0"`, `"WLAN"`）；为 `None` 时自动使用全部可用网卡。
    pub bound_interface: Option<String>,
    /// IP 白名单（支持 `*` 通配单段，如 `192.168.1.*`）。
    pub whitelist: Option<Vec<String>>,
    /// IP 黑名单。
    pub blacklist: Option<Vec<String>>,
}

impl InterfaceFilter {
    pub fn is_ignored(&self, name: &str, addresses: &[IpAddr]) -> bool {
        if let Some(bound) = &self.bound_interface
            && !bound.is_empty()
            && bound != name
        {
            return true;
        }
        if let Some(whitelist) = &self.whitelist
            && !any_address_matches(addresses, whitelist)
        {
            return true;
        }
        if let Some(blacklist) = &self.blacklist
            && any_address_matches(addresses, blacklist)
        {
            return true;
        }
        false
    }
}

fn any_address_matches(addresses: &[IpAddr], patterns: &[String]) -> bool {
    addresses.iter().any(|addr| {
        let s = addr.to_string();
        patterns.iter().any(|pat| matches_ip_filter(pat, &s))
    })
}

fn matches_ip_filter(pattern: &str, address: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == address,
        Some((prefix, rest)) => {
            let Some(remainder) = address.strip_prefix(prefix) else {
                return false;
            };
            let max_len = remainder.find('.').unwrap_or(remainder.len());
            (1..=max_len).any(|len| matches_ip_filter(rest, &remainder[len..]))
        }
    }
}

/// 供界面展示与网卡选择使用的本机网卡摘要。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub index: Option<u32>,
    pub ipv4: Vec<Ipv4Addr>,
    pub ipv6: Vec<std::net::Ipv6Addr>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalInterfaceV4 {
    pub name: String,
    pub address: Ipv4Addr,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalInterfaceV6 {
    pub name: String,
    pub index: u32,
}

pub struct LocalInterfaces {
    pub v4: Vec<LocalInterfaceV4>,
    pub v6: Vec<LocalInterfaceV6>,
}

/// 列出全部非回环本机网卡（按名称聚合 IPv4/IPv6 地址）。
pub fn list_network_interfaces() -> std::io::Result<Vec<NetworkInterfaceInfo>> {
    let mut by_name: Vec<NetworkInterfaceInfo> = Vec::new();
    for iface in if_addrs::get_if_addrs()? {
        if iface.is_loopback() {
            continue;
        }
        let entry = match by_name.iter_mut().find(|e| e.name == iface.name) {
            Some(e) => e,
            None => {
                by_name.push(NetworkInterfaceInfo {
                    name: iface.name.clone(),
                    index: iface.index,
                    ipv4: Vec::new(),
                    ipv6: Vec::new(),
                });
                by_name.last_mut().unwrap()
            }
        };
        entry.index = entry.index.or(iface.index);
        match iface.ip() {
            IpAddr::V4(v4) if !entry.ipv4.contains(&v4) => entry.ipv4.push(v4),
            IpAddr::V6(v6) if !entry.ipv6.contains(&v6) => entry.ipv6.push(v6),
            _ => {}
        }
    }
    Ok(by_name)
}

/// 按过滤规则返回可用于组播与网段扫描的本地网卡集合。
pub fn local_interfaces(filter: &InterfaceFilter) -> std::io::Result<LocalInterfaces> {
    let mut result = LocalInterfaces {
        v4: Vec::new(),
        v6: Vec::new(),
    };

    for entry in list_network_interfaces()? {
        let mut addrs: Vec<IpAddr> = entry.ipv4.iter().copied().map(IpAddr::V4).collect();
        addrs.extend(entry.ipv6.iter().copied().map(IpAddr::V6));
        if filter.is_ignored(&entry.name, &addrs) {
            continue;
        }
        for v4 in &entry.ipv4 {
            result.v4.push(LocalInterfaceV4 {
                name: entry.name.clone(),
                address: *v4,
            });
        }
        if !entry.ipv6.is_empty()
            && let Some(index) = entry.index
        {
            result.v6.push(LocalInterfaceV6 {
                name: entry.name,
                index,
            });
        }
    }

    Ok(result)
}

/// 返回符合过滤条件的全部本地 IPv4 地址（用于 `/24` 网段扫描与短码展示）。
pub fn local_ipv4_addresses(filter: &InterfaceFilter) -> std::io::Result<Vec<Ipv4Addr>> {
    Ok(local_interfaces(filter)?
        .v4
        .into_iter()
        .map(|i| i.address)
        .collect())
}
