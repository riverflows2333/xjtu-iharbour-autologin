use anyhow::Result;
use clap::{Parser, Subcommand};

mod auth;
mod crypto;
mod monitor;
mod netinfo;
mod session;

use auth::{AuthConfig, DEFAULT_DEVICE_TYPE, DEFAULT_NASIP, PORTAL_URL};

// ─── CLI 定义 ────────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(
    name = "xjtu-login",
    version,
    about = "XJTU iHarbour 校园网自动登录 & 在线监测工具",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 立即执行一次认证登录
    Auth {
        /// 用户名（不含 @xjtu 后缀，如 3123304143）
        #[arg(short, long)]
        username: String,

        /// 密码
        #[arg(short, long)]
        password: String,

        /// 设备名称（映射到 deviceType）
        #[arg(short = 'n', long = "name", default_value_t = default_device_type())]
        name: String,

        /// 用户 IP（默认自动从校园网段 10.180~10.184 探测）
        #[arg(long)]
        user_ip: Option<String>,

        /// 用户 MAC 地址（默认自动探测，格式 aa:bb:cc:dd:ee:ff）
        #[arg(long)]
        mac: Option<String>,

        /// NAS IP
        #[arg(long, default_value = DEFAULT_NASIP)]
        nasip: String,

        /// Portal API 地址
        #[arg(long, default_value = PORTAL_URL)]
        portal_url: String,

        /// 仅打印 payload（明文 + 密文），不发送请求
        #[arg(long)]
        dry_run: bool,
    },

    /// 持续监测网络，断线时自动重连
    Monitor {
        /// 用户名（提供 username+password 时，断线后自动重连）
        #[arg(short, long)]
        username: Option<String>,

        /// 密码
        #[arg(short, long)]
        password: Option<String>,

        /// 检测间隔（秒）
        #[arg(long, default_value_t = 30)]
        interval: u64,

        /// 最多检测次数（不指定则无限循环）
        #[arg(long)]
        count: Option<u64>,

        /// 用户 IP（默认自动探测）
        #[arg(long)]
        user_ip: Option<String>,

        /// 用户 MAC 地址（默认自动探测）
        #[arg(long)]
        mac: Option<String>,

        /// NAS IP
        #[arg(long, default_value = DEFAULT_NASIP)]
        nasip: String,

        /// Portal API 地址
        #[arg(long, default_value = PORTAL_URL)]
        portal_url: String,
    },

    /// 列出当前在线设备
    List {
        /// 用户名
        #[arg(short, long)]
        username: String,

        /// 密码
        #[arg(short, long)]
        password: String,

        /// 用户 IP（默认自动探测）
        #[arg(long)]
        user_ip: Option<String>,

        /// 用户 MAC 地址（默认自动探测）
        #[arg(long)]
        mac: Option<String>,

        /// NAS IP
        #[arg(long, default_value = DEFAULT_NASIP)]
        nasip: String,

        /// Portal API 地址
        #[arg(long, default_value = PORTAL_URL)]
        portal_url: String,
    },

    /// 登出指定 MAC 地址的设备
    Logout {
        /// 用户名
        #[arg(short, long)]
        username: String,

        /// 密码
        #[arg(short, long)]
        password: String,

        /// 要踢下线的设备 MAC 地址（支持 : 或 - 分隔）
        #[arg(short = 'm', long)]
        target_mac: String,

        /// 用户 IP（默认自动探测）
        #[arg(long)]
        user_ip: Option<String>,

        /// 用户 MAC 地址（默认自动探测）
        #[arg(long)]
        mac: Option<String>,

        /// NAS IP
        #[arg(long, default_value = DEFAULT_NASIP)]
        nasip: String,

        /// Portal API 地址
        #[arg(long, default_value = PORTAL_URL)]
        portal_url: String,
    },

    /// 解密一段 hex 密文（调试用）
    Decrypt {
        /// 待解密的 hex 字符串
        hex: String,
    },
}

// ─── 入口 ────────────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        // ── auth ──────────────────────────────────────────────────────────
        Commands::Auth {
            username,
            password,
            name,
            user_ip,
            mac,
            nasip,
            portal_url,
            dry_run,
        } => {
            let (resolved_ip, resolved_mac) = resolve_netinfo(user_ip, mac)?;
            println!("  IP  : {}", resolved_ip);
            println!("  MAC : {}", resolved_mac);

            let cfg = AuthConfig {
                username,
                password,
                device_type: name,
                user_ip: resolved_ip,
                mac: resolved_mac,
                nasip,
                portal_url,
            };

            if dry_run {
                let payload = cfg.build_payload();
                let enc = crypto::encrypt_value(&payload);
                println!("\n[Dry-run] 明文 payload:\n{}", payload);
                println!("\n[Dry-run] 加密后 hex:\n{}", enc);
            } else {
                let result = match auth::do_auth(&cfg) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("✗ 认证失败: {}", e);
                        std::process::exit(1);
                    }
                };

                if result.is_session_limit() {
                    // 设备数量超限，进入交互式踢设备流程
                    eprintln!("✗ {}", result.message);
                    handle_session_limit(&result.token, &cfg)?;
                } else if result.status_code == 200 {
                    println!("✓ 认证成功");
                } else {
                    println!("✓ {}", result.message);
                }
            }
        }

        // ── monitor ───────────────────────────────────────────────────────
        Commands::Monitor {
            username,
            password,
            interval,
            count,
            user_ip,
            mac,
            nasip,
            portal_url,
        } => {
            let auth_cfg = match (username, password) {
                (Some(u), Some(p)) => {
                    let (resolved_ip, resolved_mac) = resolve_netinfo(user_ip, mac)?;
                    println!("  IP  : {}", resolved_ip);
                    println!("  MAC : {}", resolved_mac);
                    Some(AuthConfig {
                        username: u,
                        password: p,
                        device_type: default_device_type(),
                        user_ip: resolved_ip,
                        mac: resolved_mac,
                        nasip,
                        portal_url,
                    })
                }
                _ => {
                    println!("未提供认证信息，仅监测，不自动重连。");
                    None
                }
            };

            println!(
                "开始监测，间隔 {}s{}...",
                interval,
                count.map_or(String::new(), |n| format!("，共 {} 次", n))
            );
            monitor::run_monitor(auth_cfg, interval, count)?;
        }

        // ── list ──────────────────────────────────────────────────────────
        Commands::List {
            username,
            password,
            user_ip,
            mac,
            nasip,
            portal_url,
        } => {
            let (resolved_ip, resolved_mac) = resolve_netinfo(user_ip, mac)?;

            let cfg = AuthConfig {
                username,
                password,
                device_type: default_device_type(),
                user_ip: resolved_ip,
                mac: resolved_mac,
                nasip,
                portal_url: portal_url.clone(),
            };

            // 先认证获取 token
            let result = match auth::do_auth(&cfg) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("✗ 认证失败，无法获取 token: {}", e);
                    std::process::exit(1);
                }
            };

            // 用 token 拉取在线设备列表
            match session::fetch_sessions(&result.token, &portal_url) {
                Ok(resp) => session::print_sessions_table(&resp),
                Err(e) => {
                    eprintln!("✗ 获取设备列表失败: {}", e);
                    std::process::exit(1);
                }
            }
        }

        // ── logout ─────────────────────────────────────────────────────────
        Commands::Logout {
            username,
            password,
            target_mac,
            user_ip,
            mac,
            nasip,
            portal_url,
        } => {
            let (resolved_ip, resolved_mac) = resolve_netinfo(user_ip, mac)?;

            let cfg = AuthConfig {
                username,
                password,
                device_type: default_device_type(),
                user_ip: resolved_ip,
                mac: resolved_mac,
                nasip,
                portal_url: portal_url.clone(),
            };

            // 认证获取 token
            let auth_result = match auth::do_auth(&cfg) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("✗ 认证失败，无法获取 token: {}", e);
                    std::process::exit(1);
                }
            };

            // 获取在线设备列表
            let session_resp = match session::fetch_sessions(&auth_result.token, &portal_url) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("✗ 获取设备列表失败: {}", e);
                    std::process::exit(1);
                }
            };

            // 按 MAC 查找并踢下线
            match session::logout_device(
                &auth_result.token,
                &portal_url,
                &session_resp.sessions,
                &target_mac,
            ) {
                Ok(resp) => println!("✓ 设备已下线\n{}", resp),
                Err(e) => {
                    eprintln!("✗ 登出失败: {}", e);
                    std::process::exit(1);
                }
            }
        }

        // ── decrypt ───────────────────────────────────────────────────────
        Commands::Decrypt { hex } => match crypto::decrypt(&hex) {
            Ok(plain) => println!("{}", plain),
            Err(e) => {
                eprintln!("解密失败: {}", e);
                std::process::exit(1);
            }
        },
    }

    Ok(())
}

// ─── 辅助 ────────────────────────────────────────────────────────────────────

/// 解析 IP / MAC：优先使用命令行传入值，否则自动探测
fn resolve_netinfo(user_ip: Option<String>, mac: Option<String>) -> Result<(String, String)> {
    match (user_ip, mac) {
        (Some(ip), Some(m)) => Ok((ip, m)),
        (Some(ip), None) => {
            let info = netinfo::detect_netinfo(None)?;
            Ok((ip, info.mac))
        }
        (None, Some(m)) => {
            let info = netinfo::detect_netinfo(None)?;
            Ok((info.user_ip, m))
        }
        (None, None) => {
            let info = netinfo::detect_netinfo(None)?;
            Ok((info.user_ip, info.mac))
        }
    }
}

/// 默认设备名称：优先使用主机名，失败时回退为 pc
fn default_device_type() -> String {
    hostname::get()
        .ok()
        .and_then(|name| name.into_string().ok())
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| DEFAULT_DEVICE_TYPE.to_string())
}

/// 设备超限时的交互式处理：列出在线设备 → 用户选择 → 踢下线 → 重新认证
fn handle_session_limit(token: &str, cfg: &AuthConfig) -> Result<()> {
    // 1. 获取在线设备列表
    let session_resp = session::fetch_sessions(token, &cfg.portal_url)?;
    session::print_sessions_table(&session_resp);

    let sessions = &session_resp.sessions;
    if sessions.is_empty() {
        anyhow::bail!("设备列表为空，但服务器报告超限，请稍后重试");
    }

    // 2. 提示用户选择要下线的设备
    println!();
    print!("  请输入要下线的设备序号 (1-{}): ", sessions.len());
    // flush stdout 确保提示符显示在输入之前
    use std::io::Write;
    std::io::stdout().flush()?;

    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    let choice: usize = input
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("无效的序号: {}", input.trim()))?;

    if choice < 1 || choice > sessions.len() {
        anyhow::bail!("序号超出范围: {}，有效范围 1-{}", choice, sessions.len());
    }

    let target = &sessions[choice - 1];
    let target_mac = &target.calling_station_id;

    // 3. 踢选中的设备下线
    match session::logout_device(token, &cfg.portal_url, sessions, target_mac) {
        Ok(resp) => println!("  ✓ 设备已下线: {}", resp),
        Err(e) => {
            eprintln!("  ✗ 踢设备下线失败: {}", e);
            std::process::exit(1);
        }
    }

    // 4. 重新认证
    println!("\n  → 正在重新认证...");
    match auth::do_auth(cfg) {
        Ok(result) => {
            if result.status_code == 200 {
                println!("  ✓ 认证成功");
            } else {
                println!("  ✓ {}", result.message);
            }
        }
        Err(e) => {
            eprintln!("  ✗ 重新认证失败: {}", e);
            std::process::exit(1);
        }
    }

    Ok(())
}
