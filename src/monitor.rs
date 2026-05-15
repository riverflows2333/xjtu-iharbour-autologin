use crate::auth::{do_auth, AuthConfig};
use anyhow::Result;
use std::time::Duration;

/// 检测网络是否真正在线。
///
/// 原理：向标准 generate_204 端点发请求，**禁用重定向跟随**，
/// 只有收到真实的 `204 No Content` 才判定为在线。
///
/// 校园网未认证时，Portal 会将请求劫持并 302 重定向到登录页，
/// 跟随重定向后得到的是 `200` 登录页——若信任 200 则会误判为在线，
/// 导致断线后永远不会触发重连。禁用重定向后，302 本身不等于 204，
/// 可以正确识别为"离线/未认证"状态。
pub fn check_online() -> bool {
    // 禁止跟随重定向：Portal 劫持会返回 302，而真正在线只会返回 204
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout(Duration::from_secs(8))
        .redirects(0) // ← 关键：不跟随重定向
        .build();

    // 按顺序尝试，任意一个返回 204 即判定在线
    let targets = [
        "http://connect.rom.miui.com/generate_204",
        "http://connectivitycheck.platform.hicloud.com/generate_204",
        "http://wifi.vivo.com.cn/generate_204",
    ];

    for url in &targets {
        // ureq 在禁用重定向时，3xx 会作为 Err(Transport) 或直接返回 3xx Response，
        // 取决于版本；这里统一只信任明确的 204
        match agent.get(url).call() {
            Ok(resp) if resp.status() == 204 => return true,
            _ => continue,
        }
    }
    false
}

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

        if check_online() {
            println!("[{}] ✓ 网络在线", now);
        } else {
            println!("[{}] ✗ 网络离线", now);

            if let Some(ref cfg) = auth_cfg {
                println!("[{}] → 尝试重新认证...", now);
                match do_auth(cfg) {
                    Ok(result) => println!("[{}] ✓ 重连成功: {}", now, result.message),
                    Err(e) => println!("[{}] ✗ 重连失败: {}", now, e),
                }
            } else {
                println!("[{}] ! 未配置认证信息，跳过自动重连", now);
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
