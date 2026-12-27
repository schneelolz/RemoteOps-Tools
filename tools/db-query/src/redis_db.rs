use crate::limits::{
    MAX_CELL_TEXT_BYTES, bytes_to_hex, estimate_json_bytes, format_blob_summary,
    truncate_cell_string, truncate_utf8_text,
};
use crate::models::{
    RedisConnectionInput, RedisExecInput, RedisGetValueInput, RedisScanKeysInput, TlsMode,
};
use redis::aio::MultiplexedConnection;
use redis::{
    Client, ConnectionAddr, ConnectionInfo, ProtocolVersion, RedisConnectionInfo,
    TlsMode as RedisTlsMode, Value as RedisVal,
};
use serde_json::{Map, Value, json};

/// `redis_get_value` 单 String 键直接读取上限（64 KiB），超过则仅 `GETRANGE 0 65535`。
const MAX_REDIS_STRING_BYTES: usize = 64 * 1024;
/// `redis_exec` 数组/集合/映射返回最大条数上限。
const MAX_REDIS_EXEC_ARRAY_ITEMS: usize = 500;
/// `redis_exec` 返回体总 JSON 字节软上限（256 KiB）。
const MAX_REDIS_EXEC_PAYLOAD_BYTES: usize = 256 * 1024;

fn build_connection_info(conn: &RedisConnectionInput, use_tls: bool) -> ConnectionInfo {
    let addr = if use_tls {
        ConnectionAddr::TcpTls {
            host: conn.host.trim().to_owned(),
            port: conn.resolved_port(),
            insecure: conn.trust_server_certificate,
            tls_params: None,
        }
    } else {
        ConnectionAddr::Tcp(conn.host.trim().to_owned(), conn.resolved_port())
    };

    let username = conn.username.trim();
    let password = if conn.password.is_empty() {
        None
    } else {
        Some(conn.password.clone())
    };

    ConnectionInfo {
        addr,
        redis: RedisConnectionInfo {
            db: conn.resolved_db(),
            username: if username.is_empty() {
                None
            } else {
                Some(username.to_owned())
            },
            password,
            protocol: ProtocolVersion::RESP2,
        },
    }
}

async fn connect_single(
    conn: &RedisConnectionInput,
    use_tls: bool,
) -> Result<MultiplexedConnection, (&'static str, String)> {
    let info = build_connection_info(conn, use_tls);
    let client = Client::open(info)
        .map_err(|e| ("connect_failed", format!("初始化 Redis 客户端失败：{e}")))?;
    let mut con = client
        .get_multiplexed_async_connection()
        .await
        .map_err(|e| ("connect_failed", format!("Redis 连接失败：{e}")))?;

    if matches!(conn.tls_mode, TlsMode::Require) && !use_tls {
        return Err(("connect_failed", "TLS 未启用".to_owned()));
    }
    let _: String = redis::cmd("PING")
        .query_async(&mut con)
        .await
        .map_err(|e| ("connect_failed", format!("Redis PING 失败：{e}")))?;
    Ok(con)
}

async fn connect_redis(
    conn: &RedisConnectionInput,
) -> Result<MultiplexedConnection, (&'static str, String)> {
    tool_common::run_connect_with_timeout(conn.timeout_secs, connect_redis_inner(conn)).await
}

async fn connect_redis_inner(
    conn: &RedisConnectionInput,
) -> Result<MultiplexedConnection, (&'static str, String)> {
    let _ = RedisTlsMode::Secure;
    match conn.tls_mode {
        TlsMode::Disable => connect_single(conn, false).await,
        TlsMode::Require => connect_single(conn, true).await,
        TlsMode::Prefer => match connect_single(conn, true).await {
            Ok(c) => Ok(c),
            Err(_) => connect_single(conn, false).await,
        },
    }
}

pub async fn ping(conn: &RedisConnectionInput) -> Result<Value, (&'static str, String)> {
    let mut con = connect_redis(conn).await?;
    let pong: String = redis::cmd("PING")
        .query_async(&mut con)
        .await
        .map_err(|e| ("query_failed", format!("Redis PING 失败：{e}")))?;
    let dbsize: i64 = redis::cmd("DBSIZE")
        .query_async(&mut con)
        .await
        .map_err(|e| ("query_failed", format!("Redis DBSIZE 失败：{e}")))?;
    let info_text: String = redis::cmd("INFO")
        .arg("server")
        .query_async(&mut con)
        .await
        .unwrap_or_default();
    let mem_text: String = redis::cmd("INFO")
        .arg("memory")
        .query_async(&mut con)
        .await
        .unwrap_or_default();

    Ok(json!({
        "ok": true,
        "db_type": "redis",
        "pong": pong,
        "db": conn.resolved_db(),
        "dbsize": dbsize,
        "redis_version": extract_info_field(&info_text, "redis_version"),
        "used_memory_human": extract_info_field(&mem_text, "used_memory_human"),
    }))
}

pub async fn scan_keys(input: &RedisScanKeysInput) -> Result<Value, (&'static str, String)> {
    let mut con = connect_redis(&input.conn).await?;
    let pattern = input
        .pattern
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("*");
    let mut cursor = input.cursor.unwrap_or(0);
    let max_keys = input.count.unwrap_or(100).clamp(1, 500);
    let mut collected: Vec<String> = Vec::new();

    for _ in 0..20 {
        let (next_cursor, batch): (u64, Vec<String>) = redis::cmd("SCAN")
            .arg(cursor)
            .arg("MATCH")
            .arg(pattern)
            .arg("COUNT")
            .arg(max_keys.min(200))
            .query_async(&mut con)
            .await
            .map_err(|e| ("query_failed", format!("Redis SCAN 失败：{e}")))?;

        for k in batch {
            if collected.len() >= max_keys {
                break;
            }
            collected.push(k);
        }
        cursor = next_cursor;
        if cursor == 0 || collected.len() >= max_keys {
            break;
        }
    }

    let mut keys_out = Vec::with_capacity(collected.len());
    if !collected.is_empty() {
        let mut pipe = redis::pipe();
        for k in &collected {
            pipe.cmd("TYPE").arg(k).cmd("TTL").arg(k);
        }
        let meta: Vec<RedisVal> = pipe
            .query_async(&mut con)
            .await
            .map_err(|e| ("query_failed", format!("读取 Redis Key 元信息失败：{e}")))?;

        for (idx, k) in collected.iter().enumerate() {
            let key_type = meta
                .get(idx * 2)
                .map(redis_value_to_lossy_string)
                .unwrap_or_else(|| "unknown".to_owned());
            let ttl = meta
                .get(idx * 2 + 1)
                .and_then(|v| match v {
                    RedisVal::Int(i) => Some(*i),
                    _ => None,
                })
                .unwrap_or(-2);
            keys_out.push(json!({
                "key": k,
                "type": key_type,
                "ttl": ttl,
            }));
        }
    }

    Ok(json!({
        "ok": true,
        "db_type": "redis",
        "db": input.conn.resolved_db(),
        "pattern": pattern,
        "next_cursor": cursor,
        "finished": cursor == 0,
        "count": keys_out.len(),
        "keys": keys_out,
    }))
}

pub async fn get_value(input: &RedisGetValueInput) -> Result<Value, (&'static str, String)> {
    let key = input.key.trim();
    if key.is_empty() {
        return Err(("invalid_input", "key 不能为空".to_owned()));
    }
    let mut con = connect_redis(&input.conn).await?;
    let max_items = input.max_items.unwrap_or(100).clamp(1, 500);

    let key_type: String = redis::cmd("TYPE")
        .arg(key)
        .query_async(&mut con)
        .await
        .map_err(|e| ("query_failed", format!("获取 Key 类型失败：{e}")))?;

    if key_type == "none" {
        return Err(("not_found", format!("Redis Key 不存在：{key}")));
    }

    let ttl: i64 = redis::cmd("TTL")
        .arg(key)
        .query_async(&mut con)
        .await
        .unwrap_or(-2);

    let mut budget = RedisBudget::new(MAX_REDIS_EXEC_ARRAY_ITEMS, MAX_REDIS_EXEC_PAYLOAD_BYTES);

    let (value, truncated) = match key_type.as_str() {
        "string" => {
            let total_len: usize = redis::cmd("STRLEN")
                .arg(key)
                .query_async(&mut con)
                .await
                .map_err(|e| ("query_failed", format!("获取 String 长度失败：{e}")))?;
            if total_len > MAX_REDIS_STRING_BYTES {
                let raw: RedisVal = redis::cmd("GETRANGE")
                    .arg(key)
                    .arg(0)
                    .arg((MAX_REDIS_STRING_BYTES - 1) as isize)
                    .query_async(&mut con)
                    .await
                    .map_err(|e| ("query_failed", format!("分片读取 String 值失败：{e}")))?;
                (format_redis_range_preview(&raw, total_len), true)
            } else {
                let raw: RedisVal = redis::cmd("GET")
                    .arg(key)
                    .query_async(&mut con)
                    .await
                    .map_err(|e| ("query_failed", format!("读取 String 值失败：{e}")))?;
                (format_redis_full_string(&raw), false)
            }
        }
        "list" => {
            let total: usize = redis::cmd("LLEN")
                .arg(key)
                .query_async(&mut con)
                .await
                .unwrap_or(0);
            let items: Vec<RedisVal> = redis::cmd("LRANGE")
                .arg(key)
                .arg(0)
                .arg((max_items - 1) as isize)
                .query_async(&mut con)
                .await
                .map_err(|e| ("query_failed", format!("读取 List 失败：{e}")))?;
            let arr = collect_bounded_list_items(&items, max_items, &mut budget);
            (
                json!({ "total_len": total, "items": arr }),
                total > arr.len() || budget.truncated,
            )
        }
        "set" => {
            let total: usize = redis::cmd("SCARD")
                .arg(key)
                .query_async(&mut con)
                .await
                .unwrap_or(0);
            let (_, items): (u64, Vec<RedisVal>) = redis::cmd("SSCAN")
                .arg(key)
                .arg(0)
                .arg("COUNT")
                .arg(max_items)
                .query_async(&mut con)
                .await
                .map_err(|e| ("query_failed", format!("读取 Set 失败：{e}")))?;
            let arr = collect_bounded_list_items(&items, max_items, &mut budget);
            let truncated = total > arr.len() || items.len() > arr.len() || budget.truncated;
            (json!({ "total_len": total, "items": arr }), truncated)
        }
        "zset" => {
            let total: usize = redis::cmd("ZCARD")
                .arg(key)
                .query_async(&mut con)
                .await
                .unwrap_or(0);
            let items: Vec<RedisVal> = redis::cmd("ZRANGE")
                .arg(key)
                .arg(0)
                .arg((max_items - 1) as isize)
                .arg("WITHSCORES")
                .query_async(&mut con)
                .await
                .map_err(|e| ("query_failed", format!("读取 ZSet 失败：{e}")))?;
            let pairs = collect_bounded_zset_items(&items, max_items, &mut budget);
            (
                json!({ "total_len": total, "items": pairs }),
                total > pairs.len() || budget.truncated,
            )
        }
        "hash" => {
            let total: usize = redis::cmd("HLEN")
                .arg(key)
                .query_async(&mut con)
                .await
                .unwrap_or(0);
            let (_, raw_pairs): (u64, Vec<RedisVal>) = redis::cmd("HSCAN")
                .arg(key)
                .arg(0)
                .arg("COUNT")
                .arg(max_items)
                .query_async(&mut con)
                .await
                .map_err(|e| ("query_failed", format!("读取 Hash 失败：{e}")))?;
            let obj = collect_bounded_hash_entries(&raw_pairs, max_items, &mut budget);
            let truncated = total > obj.len() || budget.truncated;
            (
                json!({ "total_len": total, "entries": Value::Object(obj) }),
                truncated,
            )
        }
        other => (
            json!({ "note": format!("暂未针对 {other} 类型做专用展开，可改用 redis_exec 执行对应命令") }),
            false,
        ),
    };

    Ok(json!({
        "ok": true,
        "db_type": "redis",
        "db": input.conn.resolved_db(),
        "key": key,
        "type": key_type,
        "ttl": ttl,
        "truncated": truncated,
        "value": value,
    }))
}

pub async fn exec_command(input: &RedisExecInput) -> Result<Value, (&'static str, String)> {
    let cmd_name = input.command.trim();
    if cmd_name.is_empty() {
        return Err(("invalid_input", "command 不能为空".to_owned()));
    }
    let mut con = connect_redis(&input.conn).await?;
    let mut cmd = redis::cmd(cmd_name);
    for arg in &input.args {
        cmd.arg(arg);
    }
    let raw: RedisVal = cmd
        .query_async(&mut con)
        .await
        .map_err(|e| ("execute_failed", format!("Redis 命令执行失败：{e}")))?;

    let mut budget = RedisBudget::new(MAX_REDIS_EXEC_ARRAY_ITEMS, MAX_REDIS_EXEC_PAYLOAD_BYTES);
    let result = redis_value_to_json_bounded(&raw, &mut budget);

    let mut out = Map::new();
    out.insert("ok".to_owned(), Value::Bool(true));
    out.insert("db_type".to_owned(), Value::String("redis".to_owned()));
    out.insert("db".to_owned(), json!(input.conn.resolved_db()));
    out.insert(
        "command".to_owned(),
        Value::String(cmd_name.to_ascii_uppercase()),
    );
    out.insert("truncated".to_owned(), Value::Bool(budget.truncated));
    if let Some(reason) = budget.truncated_reason {
        out.insert("truncated_reason".to_owned(), Value::String(reason));
    }
    out.insert("result".to_owned(), result);
    Ok(Value::Object(out))
}

fn extract_info_field(info: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}:");
    info.lines()
        .find_map(|line| line.trim().strip_prefix(&prefix).map(|v| v.to_owned()))
}

fn format_redis_full_string(val: &RedisVal) -> Value {
    match val {
        RedisVal::BulkString(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) => Value::String(s.to_owned()),
            Err(_) => format_blob_summary(bytes),
        },
        _ => Value::String(redis_value_to_lossy_string(val)),
    }
}

/// 将 `GETRANGE 0 65535` 取回的截断前缀安全转换为文本或二进制摘要（兼容多字节 UTF-8 被截断在末尾的情况）。
fn format_redis_range_preview(val: &RedisVal, total_len: usize) -> Value {
    match val {
        RedisVal::BulkString(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) => Value::String(format!("{s}...(truncated, total_bytes={total_len})")),
            Err(err) if err.error_len().is_none() => {
                // 仅末尾出现因字节范围切分导致的半个多字节 UTF-8 字符
                let valid = std::str::from_utf8(&bytes[..err.valid_up_to()]).unwrap_or_default();
                Value::String(format!("{valid}...(truncated, total_bytes={total_len})"))
            }
            Err(_) => {
                let prefix_len = 32.min(bytes.len());
                Value::String(format!(
                    "<blob len={total_len} hex_prefix=0x{}...>",
                    bytes_to_hex(&bytes[..prefix_len])
                ))
            }
        },
        _ => Value::String(format!(
            "{}...(truncated, total_bytes={total_len})",
            truncate_utf8_text(&redis_value_to_lossy_string(val), MAX_REDIS_STRING_BYTES)
        )),
    }
}

struct RedisBudget {
    max_items: usize,
    max_payload_bytes: usize,
    used_bytes: usize,
    truncated: bool,
    truncated_reason: Option<String>,
}

impl RedisBudget {
    fn new(max_items: usize, max_payload_bytes: usize) -> Self {
        Self {
            max_items,
            max_payload_bytes,
            used_bytes: 0,
            truncated: false,
            truncated_reason: None,
        }
    }

    fn mark_truncated(&mut self, reason: String) {
        self.truncated = true;
        if self.truncated_reason.is_none() {
            self.truncated_reason = Some(reason);
        }
    }

    fn consume_bytes(&mut self, sz: usize, allow_first_overflow: bool) -> bool {
        if !allow_first_overflow && self.used_bytes + sz > self.max_payload_bytes {
            self.mark_truncated(format!(
                "Redis 返回体积超过 {} KiB 上限，已截断",
                self.max_payload_bytes / 1024
            ));
            return false;
        }
        self.used_bytes += sz;
        true
    }

    fn consume_value(&mut self, val: &Value) -> bool {
        let sz = estimate_json_bytes(val) + 1;
        self.consume_bytes(sz, false)
    }
}

fn collect_bounded_list_items(
    items: &[RedisVal],
    max_items: usize,
    budget: &mut RedisBudget,
) -> Vec<Value> {
    let mut out = Vec::with_capacity(items.len().min(max_items));
    for item in items.iter().take(max_items) {
        let converted = redis_value_to_json_bounded(item, budget);
        let sz = estimate_json_bytes(&converted) + 1;
        if !budget.consume_bytes(sz, out.is_empty()) {
            break;
        }
        out.push(converted);
    }
    out
}

fn collect_bounded_zset_items(
    items: &[RedisVal],
    max_items: usize,
    budget: &mut RedisBudget,
) -> Vec<Value> {
    let mut pairs = Vec::with_capacity((items.len() / 2).min(max_items));
    for chunk in items.chunks(2).take(max_items) {
        if chunk.len() != 2 {
            continue;
        }
        let pair = json!({
            "member": redis_value_to_json_bounded(&chunk[0], budget),
            "score": redis_value_to_json_bounded(&chunk[1], budget),
        });
        let sz = estimate_json_bytes(&pair) + 1;
        if !budget.consume_bytes(sz, pairs.is_empty()) {
            break;
        }
        pairs.push(pair);
    }
    pairs
}

fn collect_bounded_hash_entries(
    raw_pairs: &[RedisVal],
    max_items: usize,
    budget: &mut RedisBudget,
) -> Map<String, Value> {
    let mut obj = Map::new();
    for chunk in raw_pairs.chunks(2) {
        if chunk.len() != 2 || obj.len() >= max_items {
            break;
        }
        let field =
            truncate_utf8_text(&redis_value_to_lossy_string(&chunk[0]), MAX_CELL_TEXT_BYTES);
        let value = redis_value_to_json_bounded(&chunk[1], budget);
        let entry_bytes = field.len() + 3 + estimate_json_bytes(&value) + 1;
        if !budget.consume_bytes(entry_bytes, obj.is_empty()) {
            break;
        }
        obj.insert(field, value);
    }
    obj
}

fn redis_value_to_lossy_string(val: &RedisVal) -> String {
    match val {
        RedisVal::Nil => String::new(),
        RedisVal::Int(i) => i.to_string(),
        RedisVal::Double(d) => d.to_string(),
        RedisVal::Boolean(b) => b.to_string(),
        RedisVal::SimpleString(s) | RedisVal::VerbatimString { text: s, .. } => s.clone(),
        RedisVal::Okay => "OK".to_owned(),
        RedisVal::BulkString(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) => s.to_owned(),
            Err(_) => format_blob_summary(bytes)
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        },
        other => format!("{other:?}"),
    }
}

fn redis_value_to_json_bounded(val: &RedisVal, budget: &mut RedisBudget) -> Value {
    match val {
        RedisVal::Nil => Value::Null,
        RedisVal::Int(i) => json!(i),
        RedisVal::Double(d) => json!(d),
        RedisVal::Boolean(b) => json!(b),
        RedisVal::Okay => Value::String("OK".to_owned()),
        RedisVal::SimpleString(s) | RedisVal::VerbatimString { text: s, .. } => {
            if s.len() > MAX_CELL_TEXT_BYTES {
                budget.mark_truncated("单值文本超过 8 KiB 上限，已截断".to_owned());
            }
            truncate_cell_string(s)
        }
        RedisVal::BulkString(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) => {
                if s.len() > MAX_CELL_TEXT_BYTES {
                    budget.mark_truncated("单值文本超过 8 KiB 上限，已截断".to_owned());
                }
                truncate_cell_string(s)
            }
            Err(_) => format_blob_summary(bytes),
        },
        RedisVal::Array(items) | RedisVal::Set(items) | RedisVal::Push { data: items, .. } => {
            let mut out = Vec::with_capacity(items.len().min(budget.max_items));
            for item in items {
                if out.len() >= budget.max_items {
                    budget.mark_truncated(format!(
                        "数组/集合元素数超过 {} 条上限，已截断",
                        budget.max_items
                    ));
                    break;
                }
                let converted = redis_value_to_json_bounded(item, budget);
                if !out.is_empty() && !budget.consume_value(&converted) {
                    break;
                }
                if out.is_empty() {
                    budget.used_bytes += estimate_json_bytes(&converted) + 1;
                }
                out.push(converted);
            }
            Value::Array(out)
        }
        RedisVal::Map(pairs) => {
            let mut obj = Map::new();
            for (k, v) in pairs {
                if obj.len() >= budget.max_items {
                    budget.mark_truncated(format!(
                        "映射条目数超过 {} 条上限，已截断",
                        budget.max_items
                    ));
                    break;
                }
                let key = truncate_utf8_text(&redis_value_to_lossy_string(k), MAX_CELL_TEXT_BYTES);
                let val_json = redis_value_to_json_bounded(v, budget);
                let entry_bytes = key.len() + 3 + estimate_json_bytes(&val_json) + 1;
                if !obj.is_empty() && budget.used_bytes + entry_bytes > budget.max_payload_bytes {
                    budget.mark_truncated(format!(
                        "Redis 返回体积超过 {} KiB 上限，已截断",
                        budget.max_payload_bytes / 1024
                    ));
                    break;
                }
                budget.used_bytes += entry_bytes;
                obj.insert(key, val_json);
            }
            Value::Object(obj)
        }
        RedisVal::Attribute { data, .. } => redis_value_to_json_bounded(data, budget),
        RedisVal::BigNumber(bn) => truncate_cell_string(&format!("{bn:?}")),
        RedisVal::ServerError(err) => json!({ "server_error": format!("{err:?}") }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::TlsMode;

    #[test]
    fn redis_input_defaults_and_validation() {
        let mut input = RedisConnectionInput {
            host: "127.0.0.1".to_owned(),
            port: None,
            db: None,
            username: String::new(),
            password: String::new(),
            tls_mode: TlsMode::Disable,
            trust_server_certificate: true,
            timeout_secs: None,
        };
        assert_eq!(input.resolved_port(), 6379);
        assert_eq!(input.resolved_db(), 0);
        assert!(input.validate().is_ok());

        input.host = "   ".to_owned();
        assert!(input.validate().is_err());
    }

    #[test]
    fn redis_range_preview_handles_mid_utf8_and_binary() {
        // 汉字 "中" 为 3 字节 (E4 B8 AD)，只取前 4 字节会在第二个字中间断开
        let mut sliced = "中文".as_bytes()[..4].to_vec();
        let val = format_redis_range_preview(&RedisVal::BulkString(sliced.clone()), 100_000);
        let text = val.as_str().unwrap();
        assert!(text.starts_with("中...(truncated, total_bytes=100000)"));

        // 纯二进制返回 blob 摘要
        sliced.extend_from_slice(&[0xff, 0xfe, 0x00, 0x01]);
        let bin = format_redis_range_preview(&RedisVal::BulkString(sliced), 200_000);
        assert!(
            bin.as_str()
                .unwrap()
                .starts_with("<blob len=200000 hex_prefix=0x")
        );
    }

    #[test]
    fn redis_exec_budget_caps_array_items_and_payload_bytes() {
        let items: Vec<RedisVal> = (0..600).map(RedisVal::Int).collect();
        let mut budget = RedisBudget::new(MAX_REDIS_EXEC_ARRAY_ITEMS, MAX_REDIS_EXEC_PAYLOAD_BYTES);
        let json_val = redis_value_to_json_bounded(&RedisVal::Array(items), &mut budget);
        assert!(budget.truncated);
        assert_eq!(json_val.as_array().unwrap().len(), 500);

        let huge_items: Vec<RedisVal> = (0..100)
            .map(|_| RedisVal::SimpleString("x".repeat(4000)))
            .collect();
        let mut small_budget = RedisBudget::new(500, 16 * 1024);
        let json_val2 =
            redis_value_to_json_bounded(&RedisVal::Array(huge_items), &mut small_budget);
        assert!(small_budget.truncated);
        assert!(json_val2.as_array().unwrap().len() < 10);
    }

    #[test]
    fn redis_get_value_composite_collectors_enforce_payload_budget() {
        let huge_bulk: Vec<RedisVal> = (0..100)
            .map(|_| RedisVal::BulkString(vec![b'a'; 4096]))
            .collect();
        let mut list_budget = RedisBudget::new(500, 16 * 1024);
        let list_out = collect_bounded_list_items(&huge_bulk, 500, &mut list_budget);
        assert!(list_budget.truncated);
        assert!(list_out.len() <= 4);

        let mut zset_raw = Vec::new();
        for idx in 0..50 {
            zset_raw.push(RedisVal::BulkString(vec![b'm'; 4096]));
            zset_raw.push(RedisVal::BulkString(format!("{idx}").into_bytes()));
        }
        let mut zset_budget = RedisBudget::new(500, 16 * 1024);
        let zset_out = collect_bounded_zset_items(&zset_raw, 500, &mut zset_budget);
        assert!(zset_budget.truncated);
        assert!(zset_out.len() <= 4);

        let mut hash_raw = Vec::new();
        for idx in 0..50 {
            hash_raw.push(RedisVal::BulkString(format!("k{idx}").into_bytes()));
            hash_raw.push(RedisVal::BulkString(vec![b'v'; 4096]));
        }
        let mut hash_budget = RedisBudget::new(500, 16 * 1024);
        let hash_out = collect_bounded_hash_entries(&hash_raw, 500, &mut hash_budget);
        assert!(hash_budget.truncated);
        assert!(hash_out.len() <= 4);
    }
}
