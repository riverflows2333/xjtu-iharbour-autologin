use anyhow::{anyhow, Result};
use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use std::net::Ipv4Addr;

pub struct NetInfo {
    pub user_ip: String,
    pub mac: String,
}

/// 判断是否属于校园网 IP 段（10.180.x.x ~ 10.184.x.x）
fn is_campus_ip(ip: &Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 && (180..=184).contains(&o[1])
}

/// 自动探测网络信息：优先选校园网段，fallback 到第一个有效 IPv4 接口
pub fn detect_netinfo(iface_filter: Option<&str>) -> Result<NetInfo> {
    let interfaces = NetworkInterface::show().map_err(|e| anyhow!("枚举网络接口失败: {}", e))?;

    let mut campus: Option<NetInfo> = None;
    let mut fallback: Option<NetInfo> = None;

    for iface in &interfaces {
        // 跳过回环
        if iface.name.to_lowercase().contains("loopback") || iface.name == "lo" {
            continue;
        }

        // 如指定接口名，仅匹配该接口
        if let Some(filter) = iface_filter {
            if iface.name != filter {
                continue;
            }
        }

        let mac = match &iface.mac_addr {
            Some(m) if !m.is_empty() && m != "00:00:00:00:00:00" => m.clone(),
            _ => continue,
        };

        for addr in &iface.addr {
            let ip = match addr {
                Addr::V4(v4) => v4.ip,
                _ => continue,
            };

            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }

            let info = NetInfo {
                user_ip: ip.to_string(),
                mac: mac.clone(),
            };

            if is_campus_ip(&ip) {
                campus = Some(info);
                break;
            } else if fallback.is_none() {
                fallback = Some(info);
            }
        }

        if campus.is_some() {
            break;
        }
    }

    campus
        .or(fallback)
        .ok_or_else(|| anyhow!("未找到有效网络接口，请使用 --user-ip 和 --mac 手动指定"))
}
