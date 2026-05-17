use anyhow::{anyhow, Result};
use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use std::net::Ipv4Addr;
use std::time::Duration;

pub struct NetInfo {
    pub user_ip: String,
    pub mac: String,
}

/// Portal 探测结果
pub enum PortalDetectResult {
    /// 已在线（收到 204），无需认证
    AlreadyOnline,
    /// 未认证，Portal 返回了 302 重定向，包含 WAN 口信息
    NeedAuth {
        user_ip: String,
        mac: String,
        nasip: Option<String>,
    },
}

/// 通过 Portal 重定向探测 WAN 口 IP / MAC / nasip。
/// 已认证时，请求正常到达目标，返回 2xx。
pub fn detect_from_portal() -> Result<PortalDetectResult> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(2))
        .timeout(Duration::from_secs(4))
        .redirects(0) // 不跟随重定向，直接拿 302 Location
        .build();

    // 使用直连 IP 地址，避免 DNS 解析问题（未认证时 DNS 可能不可用）
    // 校园网网关会透明劫持任何对外 HTTP 请求并返回 302
    let probe_urls = [
        "http://223.5.5.5/generate_204",            // 阿里 DNS（直连 IP）
        "http://1.1.1.1/generate_204",              // Cloudflare（直连 IP）
        "http://connect.rom.miui.com/generate_204", // 域名备用
    ];

    for url in &probe_urls {
        match agent.get(url).call() {
            Ok(resp) => {
                let status = resp.status();
                if (300..400).contains(&status) {
                    // 3xx = Portal 劫持重定向，解析 WAN 口信息
                    if let Some(location) = resp.header("Location") {
                        if let Some(info) = parse_portal_redirect(location) {
                            return Ok(info);
                        }
                    }
                } else {
                    // 2xx 等非重定向响应 = 已在线
                    return Ok(PortalDetectResult::AlreadyOnline);
                }
            }
            // 某些 ureq 版本可能将 3xx 作为 Err 返回，兜底处理
            Err(ureq::Error::Status(status, resp)) if (300..400).contains(&status) => {
                if let Some(location) = resp.header("Location") {
                    if let Some(info) = parse_portal_redirect(location) {
                        return Ok(info);
                    }
                }
            }
            // 超时或其他错误，继续尝试
            _ => continue,
        }
    }

    Err(anyhow!("Portal 探测失败：未收到有效响应或 302 重定向"))
}

/// 从 Portal 重定向 URL 中解析 userip / usermac / nasip
fn parse_portal_redirect(location: &str) -> Option<PortalDetectResult> {
    let query = location.split('?').nth(1)?;

    let mut user_ip = None;
    let mut mac = None;
    let mut nasip = None;

    for pair in query.split('&') {
        let mut kv = pair.splitn(2, '=');
        let key = kv.next()?;
        let value = kv.next().unwrap_or("");
        match key {
            "userip" => user_ip = Some(value.to_string()),
            "usermac" => mac = Some(value.to_string()),
            "nasip" => nasip = Some(value.to_string()),
            _ => {}
        }
    }

    Some(PortalDetectResult::NeedAuth {
        user_ip: user_ip?,
        mac: mac?,
        nasip,
    })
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
