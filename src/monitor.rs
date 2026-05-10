use crate::auth::{do_auth, AuthConfig};
use anyhow::Result;
use std::time::Duration;

/// 检测网络是否在线：向 generate_204 发 GET，返回 204 即在线
pub fn check_online() -> bool {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout(Duration::from_secs(8))
        .build();

    // 使用 Google 204 检测，如果被墙可换成百度
    let targets = [
        "http://connect.rom.miui.com/generate_204",
        "http://connectivitycheck.platform.hicloud.com/generate_204",
        "http://www.baidu.com",
    ];

    for url in &targets {
        match agent.get(url).call() {
            Ok(resp) => {
                let status = resp.status();
                if status == 204 || status == 200 {
                    return true;
                }
            }
            Err(_) => continue,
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
                    Ok(resp) => println!("[{}] ✓ 重连成功: {}", now, resp),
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
