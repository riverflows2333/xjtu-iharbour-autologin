use crate::crypto;
use anyhow::Result;
use serde::Deserialize;
use serde_json::json;

pub const PORTAL_URL: &str = "http://10.184.6.32/portal-conversion/api/v3/portal/connect";
pub const REDIRECT_BASE: &str = "http://10.184.6.32:80/";
pub const DEFAULT_NASIP: &str = "10.6.33.9";
pub const DEFAULT_DEVICE_TYPE: &str = "pc";

pub struct AuthConfig {
    pub username: String,
    pub password: String,
    pub device_type: String,
    pub user_ip: String,
    pub mac: String,
    pub nasip: String,
    pub portal_url: String,
}

/// 认证结果，包含 token 供后续 API 调用使用
pub struct AuthResult {
    pub token: String,
    pub message: String,
    pub status_code: u16,
}

impl AuthResult {
    /// 是否因设备数量超限而失败（服务器返回 "already have N sessions"）
    pub fn is_session_limit(&self) -> bool {
        self.status_code != 200 && self.message.contains("already have")
    }
}

/// 解析解密后的 JSON 响应（兼容 200 和 400 两种情况）
#[derive(Deserialize)]
struct AuthResponseJson {
    #[serde(rename = "statusCode")]
    status_code: u16,
    token: Option<String>,
    #[serde(rename = "errorDescription")]
    error_description: Option<String>,
}

impl AuthConfig {
    /// 构造明文 JSON payload
    pub fn build_payload(&self) -> serde_json::Value {
        let redirect_url = format!(
            "{}?userip={}&nasip={}&usermac={}",
            REDIRECT_BASE, self.user_ip, self.nasip, self.mac
        );
        json!({
            "deviceType": self.device_type,
            "redirectUrl": redirect_url,
            "webAuthUser": format!("{}@xjtu", self.username),
            "webAuthPassword": self.password
        })
    }
}

/// 执行认证，返回包含 token 的结果
pub fn do_auth(cfg: &AuthConfig) -> Result<AuthResult> {
    let payload = cfg.build_payload();
    let encrypted = crypto::encrypt_value(&payload);

    println!("  → 正在连接 {} ...", cfg.portal_url);

    // ureq 将 4xx 视为 Err，但 400 响应中仍含有 token，需要提取 body
    let body = match ureq::post(&cfg.portal_url)
        .set("Content-Type", "application/json")
        .send_string(&encrypted)
    {
        Ok(resp) => resp.into_string().unwrap_or_default(),
        Err(ureq::Error::Status(_code, resp)) => resp.into_string().unwrap_or_default(),
        Err(e) => return Err(anyhow::anyhow!("网络请求失败: {}", e)),
    };

    if body.trim().is_empty() {
        return Err(anyhow::anyhow!("服务器返回空响应"));
    }

    let decrypted = crypto::decrypt(body.trim())?;

    let parsed: AuthResponseJson = serde_json::from_str(&decrypted)
        .map_err(|e| anyhow::anyhow!("解析响应失败: {} (原文: {})", e, decrypted))?;

    let token = parsed
        .token
        .ok_or_else(|| anyhow::anyhow!("响应中未包含 token (原文: {})", decrypted))?;

    let message = match parsed.error_description {
        Some(desc) => desc,
        None => match parsed.status_code {
            200 => "认证成功".to_string(),
            _ => format!("状态码: {}", parsed.status_code),
        },
    };

    Ok(AuthResult {
        token,
        message,
        status_code: parsed.status_code,
    })
}
