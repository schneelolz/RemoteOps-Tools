use crate::models::{
    RedisConnectionInput, RedisExecInput, RedisGetValueInput, RedisScanKeysInput, TlsMode,
};
use redis::aio::MultiplexedConnection;
use redis::{Client, ConnectionAddr, ConnectionInfo, ProtocolVersion, RedisConnectionInfo, TlsMode as RedisTlsMode, Value as RedisVal};
use serde_json::{Map, Value, json};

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

    let (value, truncated) = match key_type.as_str() {
        "string" => {
            let raw: RedisVal = redis::cmd("GET")
                .arg(key)
                .query_async(&mut con)
                .await
                .map_err(|e| ("query_failed", format!("读取 String 值失败：{e}")))?;
            let text = redis_value_to_lossy_string(&raw);
            if text.len() > 65_536 {
                let mut end = 65_536;
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                (Value::String(format!("{}...(truncated)", &text[..end])), true)
            } else {
                (Value::String(text), false)
            }
        }
        "list" => {
            let total: usize = redis::cmd("LLEN").arg(key).query_async(&mut con).await.unwrap_or(0);
            let items: Vec<RedisVal> = redis::cmd("LRANGE")
                .arg(key)
                .arg(0)
                .arg((max_items - 1) as isize)
                .query_async(&mut con)
                .await
                .map_err(|e| ("query_failed", format!("读取 List 失败：{e}")))?;
            let arr: Vec<Value> = items.iter().map(redis_value_to_json).collect();
            (json!({ "total_len": total, "items": arr }), total > max_items)
        }
        "set" => {
            let total: usize = redis::cmd("SCARD").arg(key).query_async(&mut con).await.unwrap_or(0);
            let (_, items): (u64, Vec<RedisVal>) = redis::cmd("SSCAN")
                .arg(key)
                .arg(0)
                .arg("COUNT")
                .arg(max_items)
                .query_async(&mut con)
                .await
                .map_err(|e| ("query_failed", format!("读取 Set 失败：{e}")))?;
            let truncated = total > items.len() || items.len() > max_items;
            let arr: Vec<Value> = items.into_iter().take(max_items).map(|v| redis_value_to_json(&v)).collect();
            (json!({ "total_len": total, "items": arr }), truncated)
        }
        "zset" => {
            let total: usize = redis::cmd("ZCARD").arg(key).query_async(&mut con).await.unwrap_or(0);
            let items: Vec<RedisVal> = redis::cmd("ZRANGE")
                .arg(key)
                .arg(0)
                .arg((max_items - 1) as isize)
                .arg("WITHSCORES")
                .query_async(&mut con)
                .await
                .map_err(|e| ("query_failed", format!("读取 ZSet 失败：{e}")))?;
            let mut pairs = Vec::new();
            for chunk in items.chunks(2) {
                if chunk.len() == 2 {
                    pairs.push(json!({
                        "member": redis_value_to_json(&chunk[0]),
                        "score": redis_value_to_json(&chunk[1]),
                    }));
                }
            }
            (json!({ "total_len": total, "items": pairs }), total > max_items)
        }
        "hash" => {
            let total: usize = redis::cmd("HLEN").arg(key).query_async(&mut con).await.unwrap_or(0);
            let (_, raw_pairs): (u64, Vec<RedisVal>) = redis::cmd("HSCAN")
                .arg(key)
                .arg(0)
                .arg("COUNT")
                .arg(max_items)
                .query_async(&mut con)
                .await
                .map_err(|e| ("query_failed", format!("读取 Hash 失败：{e}")))?;
            let mut obj = Map::new();
            for chunk in raw_pairs.chunks(2) {
                if chunk.len() == 2 && obj.len() < max_items {
                    obj.insert(
                        redis_value_to_lossy_string(&chunk[0]),
                        redis_value_to_json(&chunk[1]),
                    );
                }
            }
            let truncated = total > obj.len();
            (json!({ "total_len": total, "entries": Value::Object(obj) }), truncated)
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

    Ok(json!({
        "ok": true,
        "db_type": "redis",
        "db": input.conn.resolved_db(),
        "command": cmd_name.to_ascii_uppercase(),
        "result": redis_value_to_json(&raw),
    }))
}

fn extract_info_field(info: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}:");
    info.lines()
        .find_map(|line| line.trim().strip_prefix(&prefix).map(|v| v.to_owned()))
}

fn redis_value_to_lossy_string(val: &RedisVal) -> String {
    match val {
        RedisVal::Nil => String::new(),
        RedisVal::Int(i) => i.to_string(),
        RedisVal::Double(d) => d.to_string(),
        RedisVal::Boolean(b) => b.to_string(),
        RedisVal::SimpleString(s) | RedisVal::VerbatimString { text: s, .. } => s.clone(),
        RedisVal::Okay => "OK".to_owned(),
        RedisVal::BulkString(bytes) => match String::from_utf8(bytes.clone()) {
            Ok(s) => s,
            Err(_) => {
                let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                format!("0x{hex}")
            }
        },
        other => format!("{other:?}"),
    }
}

fn redis_value_to_json(val: &RedisVal) -> Value {
    match val {
        RedisVal::Nil => Value::Null,
        RedisVal::Int(i) => json!(i),
        RedisVal::Double(d) => json!(d),
        RedisVal::Boolean(b) => json!(b),
        RedisVal::Okay => Value::String("OK".to_owned()),
        RedisVal::SimpleString(s) | RedisVal::VerbatimString { text: s, .. } => {
            Value::String(s.clone())
        }
        RedisVal::BulkString(bytes) => match String::from_utf8(bytes.clone()) {
            Ok(s) => Value::String(s),
            Err(_) => {
                let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                Value::String(format!("0x{hex}"))
            }
        },
        RedisVal::Array(items) | RedisVal::Set(items) | RedisVal::Push { data: items, .. } => {
            Value::Array(items.iter().map(redis_value_to_json).collect())
        }
        RedisVal::Map(pairs) => {
            let mut obj = Map::new();
            for (k, v) in pairs {
                obj.insert(redis_value_to_lossy_string(k), redis_value_to_json(v));
            }
            Value::Object(obj)
        }
        RedisVal::Attribute { data, .. } => redis_value_to_json(data),
        RedisVal::BigNumber(bn) => Value::String(format!("{bn:?}")),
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
}
