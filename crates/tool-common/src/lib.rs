use rmcp::model::{CallToolResult, ContentBlock};
use serde::Serialize;
use std::future::Future;
use std::time::Duration;

/// 构造成功的工具 JSON 返回结果。
pub fn ok_json<T: Serialize>(value: &T) -> CallToolResult {
    match serde_json::to_string(value) {
        Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
        Err(err) => err_result("serialization_failed", format!("结果序列化失败：{err}")),
    }
}

/// 按 MCP 规范返回 `isError: true` 的结构化文本报错，避免返回顶层 JSON-RPC error 导致报错上下文丢失。
pub fn err_result(code: &str, message: impl AsRef<str>) -> CallToolResult {
    let payload = serde_json::json!({
        "ok": false,
        "code": code,
        "error": sanitize_error(message.as_ref()),
    });
    CallToolResult::error(vec![ContentBlock::text(payload.to_string())])
}

/// 脱敏并截断错误文本，防止凭据片段或超长控制字符进入模型上下文。
pub fn sanitize_error(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(2048));
    for ch in raw.chars() {
        if cleaned.len() >= 2000 {
            cleaned.push_str("...(truncated)");
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' || !ch.is_control() {
            cleaned.push(ch);
        }
    }
    redact_kv_secret(&cleaned)
}

fn redact_kv_secret(input: &str) -> String {
    let mut out = input.to_owned();
    for key in ["password=", "Password=", "PASSWORD=", "pwd=", "Pwd=", "PWD="] {
        while let Some(pos) = out.find(key) {
            let start = pos + key.len();
            let end = out[start..]
                .find([';', ' ', '\n', '\r', '&'])
                .map_or(out.len(), |offset| start + offset);
            if &out[start..end] == "***" {
                break;
            }
            out.replace_range(start..end, "***");
        }
    }
    out
}

/// 默认建立网络连接的短超时秒数（防止目标主机/端口不可达时傻等完整查询超时）。
pub const CONNECT_TIMEOUT_SECS: u64 = 8;

/// 统一限定异步操作超时，默认并钳制在 1..=240 秒之间，给 RemoteOps 的 300 秒调用上限留出缓冲。
pub fn clamp_timeout_secs(requested: Option<u64>, default_secs: u64) -> u64 {
    requested.unwrap_or(default_secs).clamp(1, 240)
}

/// 带独立短超时的连接建立包装器（固定不超过 `CONNECT_TIMEOUT_SECS` 秒，若外层要求更短则取更短值）。
pub async fn run_connect_with_timeout<F, T>(
    requested_timeout_secs: Option<u64>,
    fut: F,
) -> Result<T, (&'static str, String)>
where
    F: Future<Output = Result<T, (&'static str, String)>>,
{
    let secs = requested_timeout_secs
        .map_or(CONNECT_TIMEOUT_SECS, |t| t.clamp(1, CONNECT_TIMEOUT_SECS));
    match tokio::time::timeout(Duration::from_secs(secs), fut).await {
        Ok(res) => res,
        Err(_) => Err((
            "connect_timeout",
            format!("建立连接超时（已超过 {secs} 秒，目标主机或端口可能不可达）"),
        )),
    }
}

/// 带统一超时的异步执行包装器。
pub async fn run_with_timeout<F, T>(
    timeout_secs: u64,
    fut: F,
) -> Result<T, (&'static str, String)>
where
    F: Future<Output = Result<T, (&'static str, String)>>,
{
    let secs = timeout_secs.clamp(1, 240);
    match tokio::time::timeout(Duration::from_secs(secs), fut).await {
        Ok(res) => res,
        Err(_) => Err((
            "timeout",
            format!(
                "操作超时（已超过 {secs} 秒，任务已安全中止）；如确认该操作本身耗时较长，可调大 timeout_secs（最高 240 秒）后重试"
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_redacts_password_kv() {
        let raw = "connect failed: host=10.0.0.1 password=my_secret_pass; user=sa";
        let sanitized = sanitize_error(raw);
        assert!(!sanitized.contains("my_secret_pass"));
        assert!(sanitized.contains("password=***;"));
    }

    #[test]
    fn err_result_sets_is_error_true() {
        let res = err_result("auth_failed", "用户名或密码错误");
        assert_eq!(res.is_error, Some(true));
    }
}
