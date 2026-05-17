use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

mod auth;
mod config;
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
    /// 指定配置文件路径
    #[arg(short, long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 立即执行一次认证登录
    Auth {
        /// 指定配置文件中的设备名称。若未指定则自动探测本机信息。
        #[arg(short, long, value_name = "DEVICENAME")]
        device: Option<String>,

        /// 用户名（不含 @xjtu 后缀，如 3xxxxxxxxx）
        #[arg(short, long)]
        username: Option<String>,

        /// 密码
        #[arg(short, long)]
        password: Option<String>,

        /// 显示连接名称（映射到 deviceType，仅覆盖显示名，不会改变 ip/mac 的选择）
        #[arg(short, long)]
        name: Option<String>,

        /// 用户 IP（默认自动从校园网段 10.180~10.184 探测）
        #[arg(long)]
        user_ip: Option<String>,

        /// 用户 MAC 地址（默认自动探测，格式 aa:bb:cc:dd:ee:ff）
        #[arg(long)]
        mac: Option<String>,

        /// NAS IP
        #[arg(long)]
        nasip: Option<String>,

        /// Portal API 地址
        #[arg(long)]
        portal_url: Option<String>,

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

        /// 显示连接名称（映射到 deviceType，仅覆盖显示名，不会改变 ip/mac 的选择）
        #[arg(short, long)]
        name: Option<String>,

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
        #[arg(long)]
        nasip: Option<String>,

        /// Portal API 地址
        #[arg(long)]
        portal_url: Option<String>,
    },

    /// 尝试登录并列出当前在线设备
    List {
        /// 用户名
        #[arg(short, long)]
        username: Option<String>,

        /// 密码
        #[arg(short, long)]
        password: Option<String>,

        /// 显示连接名称（映射到 deviceType，仅覆盖显示名，不会改变 ip/mac 的选择）
        #[arg(short, long)]
        name: Option<String>,

        /// 用户 IP（默认自动探测）
        #[arg(long)]
        user_ip: Option<String>,

        /// 用户 MAC 地址（默认自动探测）
        #[arg(long)]
        mac: Option<String>,

        /// NAS IP
        #[arg(long)]
        nasip: Option<String>,

        /// Portal API 地址
        #[arg(long)]
        portal_url: Option<String>,
    },

    /// 登出指定 MAC 地址的设备
    Logout {
        /// 指定配置文件中的设备名称。若未指定则自动探测本机信息。
        #[arg(short, long, value_name = "DEVICENAME")]
        device: Option<String>,

        /// 用户名
        #[arg(short, long)]
        username: Option<String>,

        /// 密码
        #[arg(short, long)]
        password: Option<String>,

        /// 显示连接名称（映射到 deviceType，仅覆盖显示名，不会改变 ip/mac 的选择）
        #[arg(short, long)]
        name: Option<String>,

        /// 要踢下线的设备 MAC 地址（支持 : 或 - 分隔）
        #[arg(short = 'm', long)]
        target_mac: Option<String>,

        /// 用户 IP（默认自动探测）
        #[arg(long)]
        user_ip: Option<String>,

        /// 用户 MAC 地址（默认自动探测）
        #[arg(long)]
        mac: Option<String>,

        /// NAS IP
        #[arg(long)]
        nasip: Option<String>,

        /// Portal API 地址
        #[arg(long)]
        portal_url: Option<String>,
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
    let (config, used_path) = config::load_config_with(cli.config.clone())?;
    if let Some(p) = used_path {
        println!("使用配置文件: {}", p.display());
    } else {
        println!("未找到配置文件，使用内置默认或命令行参数。");
    }

    match cli.command {
        // ── auth ──────────────────────────────────────────────────────────
        Commands::Auth {
            device,
            username,
            password,
            name,
            user_ip,
            mac,
            nasip,
            portal_url,
            dry_run,
        } => {
            let (username, password) = resolve_credentials(username, password, &config)?;
            let selected_device = resolve_selected_device(device, &config)?;
            let device_type = resolve_display_name(name, &selected_device);
            let nasip = resolve_nasip(nasip, &config);
            let portal_url = resolve_portal_url(portal_url);
            let (resolved_ip, resolved_mac) =
                resolve_netinfo(user_ip, mac, &selected_device, &config)?;
            println!("  IP  : {}", resolved_ip);
            println!("  MAC : {}", resolved_mac);

            let cfg = AuthConfig {
                username,
                password,
                device_type,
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
            name,
            user_ip,
            mac,
            nasip,
            portal_url,
        } => {
            let selected_device = resolve_selected_device(None, &config)?;
            let auth_cfg = match resolve_credentials_opt(username, password, &config) {
                Some((u, p)) => {
                    let device_type = resolve_display_name(name, &selected_device);
                    let (resolved_ip, resolved_mac) =
                        resolve_netinfo(user_ip, mac, &selected_device, &config)?;
                    println!("  IP  : {}", resolved_ip);
                    println!("  MAC : {}", resolved_mac);
                    Some(AuthConfig {
                        username: u,
                        password: p,
                        device_type,
                        user_ip: resolved_ip,
                        mac: resolved_mac,
                        nasip: resolve_nasip(nasip, &config),
                        portal_url: resolve_portal_url(portal_url),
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
            name,
            user_ip,
            mac,
            nasip,
            portal_url,
        } => {
            let (username, password) = resolve_credentials(username, password, &config)?;
            let selected_device = resolve_selected_device(None, &config)?;
            let device_type = resolve_display_name(name, &selected_device);
            let nasip = resolve_nasip(nasip, &config);
            let portal_url = resolve_portal_url(portal_url);
            let (resolved_ip, resolved_mac) =
                resolve_netinfo(user_ip, mac, &selected_device, &config)?;

            let cfg = AuthConfig {
                username,
                password,
                device_type,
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
            device,
            username,
            password,
            name,
            target_mac,
            user_ip,
            mac,
            nasip,
            portal_url,
        } => {
            let (username, password) = resolve_credentials(username, password, &config)?;
            let selected_device = resolve_selected_device(device, &config)?;
            let device_type = resolve_display_name(name, &selected_device);
            let nasip = resolve_nasip(nasip, &config);
            let portal_url = resolve_portal_url(portal_url);
            let (resolved_ip, resolved_mac) =
                resolve_netinfo(user_ip, mac, &selected_device, &config)?;
            let target_mac = resolve_logout_target_mac(target_mac, &selected_device, &config)?;
            let cfg = AuthConfig {
                username,
                password,
                device_type,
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
                Ok(resp) => println!("  ✓ 设备已下线: {}", resp),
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
fn resolve_netinfo(
    user_ip: Option<String>,
    mac: Option<String>,
    device_name: &str,
    config: &config::AppConfig,
) -> Result<(String, String)> {
    let user_ip = user_ip.or_else(|| config.device_ip(device_name));
    let mac = mac.or_else(|| config.device_mac(device_name));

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

fn resolve_credentials(
    username: Option<String>,
    password: Option<String>,
    config: &config::AppConfig,
) -> Result<(String, String)> {
    resolve_credentials_opt(username, password, config)
        .ok_or_else(|| anyhow::anyhow!("缺少用户名或密码，请通过命令行或配置文件提供"))
}

fn resolve_credentials_opt(
    username: Option<String>,
    password: Option<String>,
    config: &config::AppConfig,
) -> Option<(String, String)> {
    let username = username.or_else(|| config.username());
    let password = password.or_else(|| config.password());

    match (username, password) {
        (Some(username), Some(password)) => Some((username, password)),
        _ => None,
    }
}

fn resolve_selected_device(device: Option<String>, config: &config::AppConfig) -> Result<String> {
    if let Some(selected_device) = device.or_else(|| config.current.device.clone()) {
        if config.device(&selected_device).is_none() {
            anyhow::bail!(
                "设备配置不存在: {}（请在配置文件中添加 [devices.{}]）",
                selected_device,
                selected_device
            );
        }
        return Ok(selected_device);
    }

    Ok(default_device_type())
}

fn resolve_display_name(name: Option<String>, selected_device: &str) -> String {
    name.unwrap_or_else(|| selected_device.to_string())
}

fn resolve_logout_target_mac(
    target_mac: Option<String>,
    selected_device: &str,
    config: &config::AppConfig,
) -> Result<String> {
    if let Some(target_mac) = target_mac {
        return Ok(target_mac);
    }

    config.device_mac(selected_device).ok_or_else(|| {
        anyhow::anyhow!(
            "缺少要踢下线的 MAC：请通过 -m/--target-mac 提供，或在 [devices.{}] 中配置 mac",
            selected_device
        )
    })
}

fn resolve_nasip(nasip: Option<String>, config: &config::AppConfig) -> String {
    nasip
        .or_else(|| config.auth.nasip.clone())
        .unwrap_or_else(|| DEFAULT_NASIP.to_string())
}

fn resolve_portal_url(portal_url: Option<String>) -> String {
    portal_url.unwrap_or_else(|| PORTAL_URL.to_string())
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
