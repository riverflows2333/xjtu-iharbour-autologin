use crate::auth::{do_auth, AuthConfig};
use crate::netinfo::{detect_from_portal, PortalDetectResult};
use anyhow::Result;
use std::time::Duration;

/// 运行监测循环
///
/// - `auth_cfg`: 提供时，网络断线后自动触发重连
/// - `interval_secs`: 检测间隔（秒）
/// - `count`: 最多检测次数，None 为无限循环
pub fn run_monitor(
    auth_cfg: Option<AuthConfig>,
    interval_secs: u64,
    count: Option<u64>,
) -> Result<()> {
    let mut iteration = 0u64;

    loop {
        if let Some(max) = count {
            if iteration >= max {
                break;
            }
        }

        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");

        match detect_from_portal() {
            Ok(PortalDetectResult::AlreadyOnline) => {
                println!("[{}] ✓ 网络在线", now);
            }
            Ok(PortalDetectResult::NeedAuth {
                user_ip,
                mac,
                nasip,
            }) => {
                println!("[{}] ✗ 网络离线（需认证）", now);

                if let Some(ref cfg) = auth_cfg {
                    // 用 Portal 探测到的 WAN 信息覆盖 cfg 中的 IP/MAC/nasip
                    let effective_cfg = AuthConfig {
                        user_ip: user_ip.clone(),
                        mac: mac.clone(),
                        nasip: nasip.unwrap_or_else(|| cfg.nasip.clone()),
                        username: cfg.username.clone(),
                        password: cfg.password.clone(),
                        device_type: cfg.device_type.clone(),
                        portal_url: cfg.portal_url.clone(),
                    };
                    println!(
                        "[{}] → 尝试重新认证 (IP: {}, MAC: {})...",
                        now, user_ip, mac
                    );
                    match do_auth(&effective_cfg) {
                        Ok(result) if result.is_success() => {
                            println!("[{}] ✓ 重连成功: {}", now, result.message);
                        }
                        Ok(result) => {
                            println!("[{}] ✗ 重连失败: {}", now, result.message);
                        }
                        Err(e) => println!("[{}] ✗ 重连失败: {}", now, e),
                    }
                } else {
                    println!("[{}] ! 未配置认证信息，跳过自动重连", now);
                }
            }
            Err(e) => {
                // 探测本身失败（超时/网络不通），视为离线
                println!("[{}] ✗ 网络离线（探测失败: {}）", now, e);

                if let Some(ref cfg) = auth_cfg {
                    println!("[{}] → 尝试重新认证...", now);
                    match do_auth(cfg) {
                        Ok(result) if result.is_success() => {
                            println!("[{}] ✓ 重连成功: {}", now, result.message);
                        }
                        Ok(result) => {
                            println!("[{}] ✗ 重连失败: {}", now, result.message);
                        }
                        Err(e) => println!("[{}] ✗ 重连失败: {}", now, e),
                    }
                } else {
                    println!("[{}] ! 未配置认证信息，跳过自动重连", now);
                }
            }
        }

        iteration += 1;

        // 最后一次不需要等待
        if count.map_or(true, |max| iteration < max) {
            std::thread::sleep(Duration::from_secs(interval_secs));
        }
    }

    Ok(())
}
