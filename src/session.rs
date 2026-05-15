use crate::crypto;
use anyhow::{anyhow, Result};
use serde::Deserialize;
use serde_json::json;

/// 将 MAC 地址统一为小写、冒号分隔的格式，用于比较
fn normalize_mac(mac: &str) -> String {
    mac.to_lowercase().replace('-', ":")
}

/// 从 portal URL 推导 session logout URL
fn session_logout_url(portal_url: &str) -> String {
    portal_url.replace("/portal/connect", "/session/acctUniqueId")
}

/// 从 portal URL 推导 session list URL
pub fn session_list_url(portal_url: &str) -> String {
    portal_url.replace("/portal/connect", "/session/list")
}

#[derive(Deserialize, Debug)]
pub struct SessionListResponse {
    pub concurrency: String,
    pub sessions: Vec<Session>,
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub struct Session {
    #[serde(rename = "deviceType")]
    pub device_type: String,
    #[serde(default)]
    pub user_name: String,
    pub nas_ip_address: String,
    pub framed_ip_address: String,
    pub calling_station_id: String,
    pub acct_start_time: String,
    pub acct_unique_id: String,
    #[serde(default)]
    pub acct_session_id: String,
    #[serde(default)]
    pub assignment: String,
}

/// 请求在线设备列表
pub fn fetch_sessions(token: &str, portal_url: &str) -> Result<SessionListResponse> {
    let url = session_list_url(portal_url);

    let body = match ureq::post(&url)
        .set("Accept", "application/json, text/plain, */*")
        .set("Authorization", token)
        .set("Content-Type", "application/json")
        .set("Referer", "http://10.184.6.32/wenet/auth")
        .call()
    {
        Ok(resp) => resp.into_string().unwrap_or_default(),
        Err(ureq::Error::Status(_code, resp)) => resp.into_string().unwrap_or_default(),
        Err(e) => return Err(anyhow!("请求设备列表失败: {}", e)),
    };

    if body.trim().is_empty() {
        return Err(anyhow!("服务器返回空响应"));
    }

    let decrypted = crypto::decrypt(body.trim())?;
    let result: SessionListResponse = serde_json::from_str(&decrypted)
        .map_err(|e| anyhow!("解析设备列表失败: {} (原文: {})", e, decrypted))?;

    Ok(result)
}

/// 以表格形式打印在线设备列表
pub fn print_sessions_table(resp: &SessionListResponse) {
    let sessions = &resp.sessions;

    if sessions.is_empty() {
        println!("当前没有在线设备。");
        return;
    }

    println!(
        "\n  Online Devices ({}/{}):\n",
        sessions.len(),
        resp.concurrency
    );

    // 构建行数据：[#, Type, IP, MAC, NAS IP, Start Time]
    let headers = ["#", "Type", "IP", "MAC", "NAS IP", "Start Time"];
    let rows: Vec<Vec<String>> = sessions
        .iter()
        .enumerate()
        .map(|(i, s)| {
            vec![
                format!("{}", i + 1),
                s.device_type.clone(),
                s.framed_ip_address.clone(),
                s.calling_station_id.replace('-', ":"),
                s.nas_ip_address.clone(),
                s.acct_start_time.clone(),
            ]
        })
        .collect();

    // 计算各列最大宽度

    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            if cell.len() > widths[i] {
                widths[i] = cell.len();
            }
        }
    }

    // 绘制表格
    let sep_line = build_sep(&widths, '─', '┼', '├', '┤');
    let top_line = build_sep(&widths, '─', '┬', '┌', '┐');
    let bot_line = build_sep(&widths, '─', '┴', '└', '┘');

    println!("  {}", top_line);
    println!("  {}", build_row(&headers.map(|s| s.to_string()), &widths));
    println!("  {}", sep_line);
    for row in &rows {
        println!("  {}", build_row(row, &widths));
    }
    println!("  {}", bot_line);
}

fn build_sep(widths: &[usize], fill: char, cross: char, left: char, right: char) -> String {
    let mut s = String::new();
    s.push(left);
    for (i, w) in widths.iter().enumerate() {
        for _ in 0..(*w + 2) {
            s.push(fill);
        }
        if i < widths.len() - 1 {
            s.push(cross);
        }
    }
    s.push(right);
    s
}

fn build_row(cells: &[String], widths: &[usize]) -> String {
    let mut s = String::from("│");
    for (i, cell) in cells.iter().enumerate() {
        s.push_str(&format!(" {:<width$} │", cell, width = widths[i]));
    }
    s
}

/// 根据 MAC 地址登出指定设备
///
/// 流程：在 sessions 中按 MAC 匹配 → 取 acct_unique_id → 加密 payload → POST 踢下线
pub fn logout_device(
    token: &str,
    portal_url: &str,
    sessions: &[Session],
    target_mac: &str,
) -> Result<String> {
    let norm_target = normalize_mac(target_mac);

    // 在设备列表中查找匹配的 session
    let session = sessions
        .iter()
        .find(|s| normalize_mac(&s.calling_station_id) == norm_target)
        .ok_or_else(|| {
            anyhow!(
                "未找到 MAC 为 {} 的在线设备，请先用 list 确认",
                target_mac
            )
        })?;

    println!(
        "  → 正在登出设备: {} (IP: {}, MAC: {})",
        session.device_type, session.framed_ip_address, target_mac
    );

    // 构造 payload：MAC 使用 `-` 分隔格式（与服务器一致）
    let mac_dash = session.calling_station_id.clone();
    let payload = json!({
        "acctUniqueId": session.acct_unique_id,
        "mac": mac_dash
    });
    let encrypted = crypto::encrypt_value(&payload);

    let url = session_logout_url(portal_url);

    let body = match ureq::post(&url)
        .set("Accept", "application/json, text/plain, */*")
        .set("Authorization", token)
        .set("Content-Type", "application/json")
        .set("Referer", "http://10.184.6.32/wenet/auth")
        .send_string(&encrypted)
    {
        Ok(resp) => resp.into_string().unwrap_or_default(),
        Err(ureq::Error::Status(_code, resp)) => resp.into_string().unwrap_or_default(),
        Err(e) => return Err(anyhow!("登出请求失败: {}", e)),
    };

    if body.trim().is_empty() {
        return Ok("(空响应，设备可能已下线)".to_string());
    }

    // 尝试解密响应
    crypto::decrypt(body.trim()).or_else(|_| Ok(body))
}
