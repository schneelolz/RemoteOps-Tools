use regex::{Captures, Regex};
use rmcp::model::{CallToolResult, ContentBlock};
use serde::Serialize;
use std::future::Future;
use std::sync::OnceLock;
use std::time::Duration;

/// 错误文本默认最大字节数。
const MAX_ERROR_BYTES: usize = 2000;
/// 单行日志默认最大字节数（8 KiB）。
const MAX_LOG_LINE_BYTES: usize = 8 * 1024;
/// 命令行与服务路径默认最大字节数（4 KiB）。
const MAX_COMMAND_LINE_BYTES: usize = 4 * 1024;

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
    sanitize_with_limit(raw, MAX_ERROR_BYTES, true)
}

/// 脱敏并截断单行日志文本（上限 8 KiB），适用于日志尾部检索输出。
pub fn sanitize_log_line(raw: &str) -> String {
    sanitize_with_limit(raw, MAX_LOG_LINE_BYTES, false)
}

/// 脱敏并截断进程命令行或服务启动路径（上限 4 KiB），额外覆盖空格分隔的敏感 CLI 参数。
pub fn sanitize_command_line(raw: &str) -> String {
    sanitize_with_limit(raw, MAX_COMMAND_LINE_BYTES, false)
}

fn sanitize_with_limit(raw: &str, max_bytes: usize, keep_newlines: bool) -> String {
    // 预截断上限留出 2 倍缓冲，既避免对超长垃圾文本跑正则导致性能抖动，也保证边界处的敏感值能完整脱敏。
    let scan_cap = max_bytes.saturating_mul(2).max(16 * 1024);
    let mut cleaned = String::with_capacity(raw.len().min(max_bytes));
    let mut scan_truncated = false;
    for ch in raw.chars() {
        if cleaned.len() + ch.len_utf8() > scan_cap {
            scan_truncated = true;
            break;
        }
        let allow_ctrl = if keep_newlines {
            ch == '\n' || ch == '\r' || ch == '\t'
        } else {
            ch == '\t'
        };
        if allow_ctrl || !ch.is_control() {
            cleaned.push(ch);
        }
    }

    let redacted = redact_secrets(&cleaned);
    if redacted.len() > max_bytes || scan_truncated {
        truncate_utf8_with_suffix(&redacted, max_bytes, "...(truncated)")
    } else {
        redacted
    }
}

fn truncate_utf8_with_suffix(text: &str, max_bytes: usize, suffix: &str) -> String {
    if text.len() <= max_bytes {
        return format!("{text}{suffix}");
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &text[..end])
}

/// 对任意文本执行全量敏感信息脱敏（可重复调用且幂等）。
pub fn redact_secrets(input: &str) -> String {
    struct RedactRegexes {
        pem_private_key: Regex,
        uri_password: Regex,
        bearer_token: Regex,
        auth_basic: Regex,
        standalone_basic: Regex,
        jwt: Regex,
        json_kv: Regex,
        kv_secret: Regex,
        cli_flag: Regex,
    }

    static REGEXES: OnceLock<RedactRegexes> = OnceLock::new();
    let re = REGEXES.get_or_init(|| {
        const KEYS: &str = concat!(
            "client[_-]?secret|master[_-]?key|access[_-]?key|secret[_-]?key|",
            "private[_-]?key|api[_-]?key|auth[_-]?token|access[_-]?token|",
            "refresh[_-]?token|passphrase|password|passwd|secret|token|pwd"
        );
        RedactRegexes {
            // PEM 私钥头及后续内容（支持完整块与截断私钥）
            pem_private_key: Regex::new(
                r"(?is)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*)",
            )
            .expect("valid pem regex"),
            // URI 内联密码（含 scheme://user:pass@host 与 scheme://:pass@host）
            uri_password: Regex::new(
                r#"([a-zA-Z][a-zA-Z0-9+.-]{1,20}://)([^/\s"'@:?#]*):([^/\s"'@?#]+)@"#,
            )
            .expect("valid uri password regex"),
            // Bearer 令牌
            bearer_token: Regex::new(r#"(?i)\b(Bearer[ \t]+)([^\s"';,)}\]]+)"#)
                .expect("valid bearer regex"),
            // Authorization: Basic <cred>
            auth_basic: Regex::new(
                r#"(?i)(authorization[ \t]*[:=][ \t]*Basic[ \t]+)([^\s"';,)}\]]+)"#,
            )
            .expect("valid auth basic regex"),
            // 独立 Basic <base64>
            standalone_basic: Regex::new(r"(?i)\b(Basic[ \t]+)([A-Za-z0-9+/=_-]{4,})")
                .expect("valid standalone basic regex"),
            // JWT（3 段完整或 2 段截断）
            jwt: Regex::new(
                r"\beyJ[A-Za-z0-9_-]{4,}\.(?:eyJ[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?|[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+)",
            )
            .expect("valid jwt regex"),
            // JSON / 引号键值格式："password": "val" / 'api_key': 'val'
            json_kv: Regex::new(&format!(
                r#"(?i)(["'][A-Za-z0-9_.-]*(?:{KEYS})["'][ \t]*:[ \t]*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"#
            ))
            .expect("valid json kv regex"),
            // 通用 key=val 与 key: val（支持单/双引号包裹值及同段文本多次出现）
            kv_secret: Regex::new(&format!(
                r#"(?i)(^|[^A-Za-z0-9])((?:{KEYS})[ \t]*[:=][ \t]*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s;,&'"\r\n)}}\]]+)"#
            ))
            .expect("valid kv regex"),
            // CLI 空格分隔参数：--password val / --master-key val / --token "val"
            cli_flag: Regex::new(&format!(
                r#"(?i)(^|[\s"'])(--?(?:{KEYS})[ \t]+)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s"';&|]+)"#
            ))
            .expect("valid cli flag regex"),
        }
    });

    let s = re.pem_private_key.replace_all(input, "${1}[REDACTED]");
    let s = re.uri_password.replace_all(&s, "${1}${2}:***@");
    let s = re.bearer_token.replace_all(&s, "${1}***");
    let s = re.auth_basic.replace_all(&s, "${1}***");
    let s = re.standalone_basic.replace_all(&s, |caps: &Captures<'_>| {
        let token = &caps[2];
        if looks_like_base64_credential(token) {
            format!("{}***", &caps[1])
        } else {
            caps[0].to_owned()
        }
    });
    let s = re.jwt.replace_all(&s, "***");
    let s = re.json_kv.replace_all(&s, |caps: &Captures<'_>| {
        let val = &caps[2];
        let masked = mask_preserving_quotes(val);
        format!("{}{masked}", &caps[1])
    });
    let s = re.kv_secret.replace_all(&s, |caps: &Captures<'_>| {
        let val = &caps[3];
        let masked = mask_preserving_quotes(val);
        format!("{}{}{masked}", &caps[1], &caps[2])
    });
    let s = re.cli_flag.replace_all(&s, |caps: &Captures<'_>| {
        let val = &caps[3];
        let masked = mask_preserving_quotes(val);
        format!("{}{}{masked}", &caps[1], &caps[2])
    });
    s.into_owned()
}

fn mask_preserving_quotes(val: &str) -> &'static str {
    if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
        "\"***\""
    } else if val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2 {
        "'***'"
    } else {
        "***"
    }
}

fn looks_like_base64_credential(token: &str) -> bool {
    if token == "***" {
        return true;
    }
    let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit_or_sym = token
        .bytes()
        .any(|b| b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'='));
    has_digit_or_sym || (has_upper && has_lower) || token.len() >= 12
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
    let secs =
        requested_timeout_secs.map_or(CONNECT_TIMEOUT_SECS, |t| t.clamp(1, CONNECT_TIMEOUT_SECS));
    match tokio::time::timeout(Duration::from_secs(secs), fut).await {
        Ok(res) => res,
        Err(_) => Err((
            "connect_timeout",
            format!("建立连接超时（已超过 {secs} 秒，目标主机或端口可能不可达）"),
        )),
    }
}

/// 带统一超时的异步执行包装器。
pub async fn run_with_timeout<F, T>(timeout_secs: u64, fut: F) -> Result<T, (&'static str, String)>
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
    fn sanitize_redacts_multiple_occurrences_in_same_text() {
        let raw = "primary password=first_secret; replica password=second_secret; fallback pwd=third_secret&api_key=ak_999";
        let sanitized = sanitize_error(raw);
        assert!(!sanitized.contains("first_secret"));
        assert!(!sanitized.contains("second_secret"));
        assert!(!sanitized.contains("third_secret"));
        assert!(!sanitized.contains("ak_999"));
        assert_eq!(sanitized.matches("password=***").count(), 2);
        assert!(sanitized.contains("pwd=***"));
        assert!(sanitized.contains("api_key=***"));
    }

    #[test]
    fn sanitize_redacts_json_kv_colon_and_various_keys() {
        let raw = r#"{"password": "p1", "api-key": "k2", "client_secret": "cs3", "access_key": "ak4", "master_key": "mk5", "passphrase": "pp6", "token": "t7"}"#;
        let sanitized = sanitize_log_line(raw);
        for leak in ["p1", "k2", "cs3", "ak4", "mk5", "pp6", "t7"] {
            assert!(!sanitized.contains(leak), "未脱敏：{leak} -> {sanitized}");
        }
        assert!(sanitized.contains(r#""password": "***""#));
        assert!(sanitized.contains(r#""api-key": "***""#));

        let colon_raw = "Passwd: secret_a, API-KEY: sk_live_xyz, Secret: top_sec";
        let colon_san = sanitize_log_line(colon_raw);
        assert!(!colon_san.contains("secret_a"));
        assert!(!colon_san.contains("sk_live_xyz"));
        assert!(!colon_san.contains("top_sec"));
    }

    #[test]
    fn sanitize_redacts_bearer_basic_and_jwt() {
        let raw = "Authorization: Bearer tok_abc123; proxy Basic dXNlcjpwYXNz; jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let sanitized = sanitize_log_line(raw);
        assert!(!sanitized.contains("tok_abc123"));
        assert!(!sanitized.contains("dXNlcjpwYXNz"));
        assert!(!sanitized.contains("eyJhbGci"));
        assert!(sanitized.contains("Bearer ***"));
        assert!(sanitized.contains("Basic ***"));

        // 普通英文短语不应误伤
        assert_eq!(
            sanitize_log_line("Basic check passed"),
            "Basic check passed"
        );
    }

    #[test]
    fn sanitize_redacts_uri_passwords_with_and_without_user() {
        let raw = "pg=postgres://admin:pg_secret@10.0.0.1:5432/app redis=redis://:redis_secret@10.0.0.2:6379/0 safe=http://example.com:8080?email=a@b.com";
        let sanitized = sanitize_log_line(raw);
        assert!(!sanitized.contains("pg_secret"));
        assert!(!sanitized.contains("redis_secret"));
        assert!(sanitized.contains("postgres://admin:***@10.0.0.1:5432/app"));
        assert!(sanitized.contains("redis://:***@10.0.0.2:6379/0"));
        assert!(sanitized.contains("http://example.com:8080?email=a@b.com"));
    }

    #[test]
    fn sanitize_redacts_pem_private_key_full_and_truncated() {
        let full = "key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretbody\n-----END RSA PRIVATE KEY-----\nafter";
        let san_full = sanitize_error(full);
        assert!(!san_full.contains("MIIEowIBAAKCAQEAsecretbody"));
        assert!(san_full.contains("-----BEGIN RSA PRIVATE KEY-----[REDACTED]"));
        assert!(san_full.contains("after"));

        let truncated = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw";
        let san_trunc = sanitize_error(truncated);
        assert!(!san_trunc.contains("MIIEvQIBADAN"));
        assert_eq!(san_trunc, "-----BEGIN PRIVATE KEY-----[REDACTED]");
    }

    #[test]
    fn sanitize_command_line_redacts_cli_flags_and_bounds_length() {
        let cmd = r#"remoteops-transfer-node.exe --master-key super_mk --password "my secret pass" --token=tok_123 --listen 0.0.0.0:19443"#;
        let sanitized = sanitize_command_line(cmd);
        assert!(!sanitized.contains("super_mk"));
        assert!(!sanitized.contains("my secret pass"));
        assert!(!sanitized.contains("tok_123"));
        assert!(sanitized.contains("--master-key ***"));
        assert!(sanitized.contains("--password \"***\""));
        assert!(sanitized.contains("--token=***"));
        assert!(sanitized.contains("--listen 0.0.0.0:19443"));

        let long_line = "a".repeat(10_000);
        let bounded = sanitize_log_line(&long_line);
        assert!(bounded.ends_with("...(truncated)"));
        assert!(bounded.len() <= MAX_LOG_LINE_BYTES + "...(truncated)".len());
    }

    #[test]
    fn err_result_sets_is_error_true() {
        let res = err_result("auth_failed", "用户名或密码错误");
        assert_eq!(res.is_error, Some(true));
    }
}
