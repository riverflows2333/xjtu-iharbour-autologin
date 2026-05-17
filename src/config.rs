use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Default, Clone, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub current: CurrentConfig,

    #[serde(default)]
    pub account: AccountConfig,

    #[serde(default)]
    pub devices: HashMap<String, DeviceConfig>,

    #[serde(default)]
    pub auth: PortalConfig,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct CurrentConfig {
    pub device: Option<String>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct AccountConfig {
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct DeviceConfig {
    pub ip: Option<String>,
    pub mac: Option<String>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct PortalConfig {
    pub nasip: Option<String>,
}

fn normalize_optional(value: Option<&str>) -> Option<String> {
    let trimmed = value?.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        None
    } else {
        Some(trimmed.to_string())
    }
}

impl AppConfig {
    pub fn username(&self) -> Option<String> {
        self.account.username.clone()
    }

    pub fn password(&self) -> Option<String> {
        self.account.password.clone()
    }

    pub fn device(&self, name: &str) -> Option<&DeviceConfig> {
        self.devices.get(name)
    }

    pub fn device_ip(&self, name: &str) -> Option<String> {
        self.device(name)
            .and_then(|device| normalize_optional(device.ip.as_deref()))
    }

    pub fn device_mac(&self, name: &str) -> Option<String> {
        self.device(name)
            .and_then(|device| normalize_optional(device.mac.as_deref()))
    }
}

pub fn config_path() -> Result<PathBuf> {
    let base_dir = dirs::config_dir()
        .or_else(dirs::home_dir)
        .ok_or_else(|| anyhow::anyhow!("无法确定用户配置目录"))?;

    Ok(base_dir.join("xjtu-login").join("config.toml"))
}

/// 优先级加载：CLI 指定 > 可执行文件同目录 > 用户配置目录
pub fn load_config_with(cli_path: Option<PathBuf>) -> Result<(AppConfig, Option<PathBuf>)> {
    // helper: 尝试从给定路径读取并解析 config
    fn load_from_path(p: &PathBuf) -> Result<AppConfig> {
        let raw =
            fs::read_to_string(p).with_context(|| format!("读取配置文件失败: {}", p.display()))?;
        let config: AppConfig =
            toml::from_str(&raw).with_context(|| format!("解析配置文件失败: {}", p.display()))?;
        Ok(config)
    }

    // 1. CLI 指定路径
    if let Some(p) = cli_path {
        if !p.exists() {
            anyhow::bail!("指定的配置文件不存在: {}", p.display());
        }
        return Ok((load_from_path(&p)?, Some(p)));
    }

    // 2. 可执行文件同目录
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("config.toml");
            if candidate.exists() {
                return Ok((load_from_path(&candidate)?, Some(candidate)));
            }
        }
    }

    // 3. 用户配置目录
    let user_path = config_path()?;
    if user_path.exists() {
        return Ok((load_from_path(&user_path)?, Some(user_path)));
    }

    Ok((AppConfig::default(), None))
}
