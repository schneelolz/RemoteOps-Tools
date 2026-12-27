use crate::limits::{RowAccumulator, format_blob_summary, truncate_cell_string};
use crate::models::{
    DbConnectionInput, DbType, DescribeTableInput, ExecuteOutput, ListTablesInput, QueryOutput,
    QueryReadonlyInput, TlsMode,
};
use futures_util::TryStreamExt;
use mysql_async::prelude::*;
use mysql_async::{Conn, OptsBuilder, Row, SslOpts, Value as MyValue};
use serde_json::{Value, json};

fn build_opts(conn: &DbConnectionInput, use_tls: bool) -> OptsBuilder {
    let mut builder = OptsBuilder::default()
        .ip_or_hostname(conn.host.trim())
        .tcp_port(conn.resolved_port())
        .db_name(Some(conn.database.trim()))
        .user(Some(conn.username.trim()));

    if !conn.password.is_empty() {
        builder = builder.pass(Some(conn.password.as_str()));
    }

    if use_tls {
        let mut ssl = SslOpts::default();
        if conn.trust_server_certificate {
            ssl = ssl
                .with_danger_accept_invalid_certs(true)
                .with_danger_skip_domain_validation(true);
        }
        builder = builder.ssl_opts(Some(ssl));
    } else {
        builder = builder.ssl_opts(None::<SslOpts>);
    }

    builder
}

async fn connect_mysql(conn: &DbConnectionInput) -> Result<Conn, (&'static str, String)> {
    tool_common::run_connect_with_timeout(conn.timeout_secs, connect_mysql_inner(conn)).await
}

// 显式锁定 ring 加密后端，维持零外部 C 依赖静态编译，避免多 provider 共存时触发 panic。
#[allow(deprecated)]
fn ensure_rustls_ring_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn is_tcp_connection_refused(err: &mysql_async::Error) -> bool {
    matches!(
        err,
        mysql_async::Error::Io(mysql_async::IoError::Io(io_err))
            if io_err.kind() == std::io::ErrorKind::ConnectionRefused
    )
}

async fn connect_mysql_inner(conn: &DbConnectionInput) -> Result<Conn, (&'static str, String)> {
    match conn.tls_mode {
        TlsMode::Disable => Conn::new(build_opts(conn, false))
            .await
            .map_err(|e| ("connect_failed", format!("MySQL 连接失败：{e}"))),
        TlsMode::Require => {
            ensure_rustls_ring_provider();
            Conn::new(build_opts(conn, true))
                .await
                .map_err(|e| ("connect_failed", format!("MySQL TLS 连接失败：{e}")))
        }
        TlsMode::Prefer => {
            ensure_rustls_ring_provider();
            match Conn::new(build_opts(conn, true)).await {
                Ok(c) => Ok(c),
                Err(tls_err) if is_tcp_connection_refused(&tls_err) => Err((
                    "connect_failed",
                    format!("MySQL 连接失败（端口拒绝连接）：{tls_err}"),
                )),
                Err(_) => Conn::new(build_opts(conn, false)).await.map_err(|e| {
                    (
                        "connect_failed",
                        format!("MySQL 连接失败（已尝试 TLS 与明文）：{e}"),
                    )
                }),
            }
        }
    }
}

async fn apply_session_timeout(client: &mut Conn, timeout_secs: u64) {
    let secs = timeout_secs.clamp(1, 240);
    let ms = secs.saturating_mul(1000);
    // MySQL 5.7.8+ 支持 max_execution_time（毫秒）；若兼容库如 MariaDB 不支持则回退到 max_statement_time（秒）。
    if client
        .query_drop(format!("SET SESSION max_execution_time = {ms}"))
        .await
        .is_err()
    {
        let _ = client
            .query_drop(format!("SET SESSION max_statement_time = {secs}"))
            .await;
    }
}

pub async fn test_connection(
    conn: &DbConnectionInput,
    timeout_secs: u64,
) -> Result<Value, (&'static str, String)> {
    let mut client = connect_mysql(conn).await?;
    apply_session_timeout(&mut client, timeout_secs).await;
    let row: Option<(String, Option<String>, String)> = client
        .query_first("SELECT VERSION(), DATABASE(), CURRENT_USER()")
        .await
        .map_err(|e| ("query_failed", format!("MySQL 握手查询失败：{e}")))?;
    let _ = client.disconnect().await;

    let (ver, db, usr) =
        row.ok_or_else(|| ("query_failed", "MySQL 握手查询未返回结果".to_owned()))?;
    Ok(json!({
        "ok": true,
        "db_type": DbType::Mysql,
        "version": ver,
        "database": db.unwrap_or_else(|| conn.database.trim().to_owned()),
        "user": usr,
    }))
}

pub async fn list_tables(
    input: &ListTablesInput,
    timeout_secs: u64,
) -> Result<Value, (&'static str, String)> {
    let mut client = connect_mysql(&input.conn).await?;
    apply_session_timeout(&mut client, timeout_secs).await;
    let limit = input.limit.unwrap_or(200).clamp(1, 1000) as u64;

    let rows: Vec<(String, String, String)> = match input
        .schema
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(schema) => client
            .exec(
                "SELECT table_schema, table_name, table_type
                 FROM information_schema.tables
                 WHERE table_schema = ?
                 ORDER BY table_schema, table_name
                 LIMIT ?",
                (schema, limit),
            )
            .await
            .map_err(|e| ("query_failed", format!("查询 MySQL 表列表失败：{e}")))?,
        None => client
            .exec(
                "SELECT table_schema, table_name, table_type
                 FROM information_schema.tables
                 WHERE table_schema = DATABASE()
                 ORDER BY table_schema, table_name
                 LIMIT ?",
                (limit,),
            )
            .await
            .map_err(|e| ("query_failed", format!("查询 MySQL 表列表失败：{e}")))?,
    };
    let _ = client.disconnect().await;

    let tables: Vec<Value> = rows
        .into_iter()
        .map(|(schema, name, table_type)| {
            json!({
                "schema": schema,
                "name": name,
                "type": table_type,
            })
        })
        .collect();

    Ok(json!({
        "ok": true,
        "db_type": DbType::Mysql,
        "count": tables.len(),
        "tables": tables,
    }))
}

pub async fn describe_table(
    input: &DescribeTableInput,
    timeout_secs: u64,
) -> Result<Value, (&'static str, String)> {
    let mut client = connect_mysql(&input.conn).await?;
    apply_session_timeout(&mut client, timeout_secs).await;
    let (schema, table) = split_schema_table(
        input.schema.as_deref(),
        &input.table,
        input.conn.database.trim(),
    );

    let rows: Vec<(String, String, String, Option<String>)> = client
        .exec(
            "SELECT column_name, column_type, is_nullable, column_default
             FROM information_schema.columns
             WHERE table_schema = ? AND table_name = ?
             ORDER BY ordinal_position",
            (&schema, &table),
        )
        .await
        .map_err(|e| ("query_failed", format!("查询 MySQL 表结构失败：{e}")))?;
    let _ = client.disconnect().await;

    if rows.is_empty() {
        return Err((
            "not_found",
            format!("未找到表 {schema}.{table}（或当前账号无权限查看列定义）"),
        ));
    }

    let columns: Vec<Value> = rows
        .into_iter()
        .map(|(name, data_type, is_nullable, default_val)| {
            json!({
                "name": name,
                "data_type": data_type,
                "nullable": is_nullable.eq_ignore_ascii_case("YES"),
                "default": default_val,
            })
        })
        .collect();

    Ok(json!({
        "ok": true,
        "db_type": DbType::Mysql,
        "schema": schema,
        "table": table,
        "columns": columns,
    }))
}

pub async fn query_readonly(
    input: &QueryReadonlyInput,
    timeout_secs: u64,
) -> Result<QueryOutput, (&'static str, String)> {
    let mut client = connect_mysql(&input.conn).await?;
    apply_session_timeout(&mut client, timeout_secs).await;
    let max_rows = input.max_rows.unwrap_or(200).clamp(1, 1000);

    client
        .query_drop("SET SESSION TRANSACTION READ ONLY")
        .await
        .map_err(|e| ("query_failed", format!("设置 MySQL 只读会话失败：{e}")))?;

    let mut result = client
        .query_iter(input.sql.trim())
        .await
        .map_err(|e| ("query_failed", format!("MySQL 查询失败：{e}")))?;

    let columns: Vec<String> = result
        .columns_ref()
        .iter()
        .map(|c| c.name_str().into_owned())
        .collect();
    let mut acc = RowAccumulator::new(max_rows, &columns);

    if let Some(mut stream) = result
        .stream::<Row>()
        .await
        .map_err(|e| ("query_failed", format!("初始化 MySQL 结果流失败：{e}")))?
    {
        while let Some(row) = stream
            .try_next()
            .await
            .map_err(|e| ("query_failed", format!("读取 MySQL 行数据失败：{e}")))?
        {
            let row_vals: Vec<Value> = (0..row.len())
                .map(|idx| mysql_value_to_json(row.as_ref(idx)))
                .collect();
            if !acc.push_row(row_vals) {
                break;
            }
        }
    }

    if !acc.truncated {
        let _ = result.drop_result().await;
        let _ = client.disconnect().await;
    } else {
        // 提前截断时直接释放结果集与连接，避免 drop_result() 排空剩余大结果集导致卡顿。
        drop(result);
        drop(client);
    }

    Ok(QueryOutput {
        ok: true,
        db_type: DbType::Mysql,
        columns,
        row_count: acc.rows.len(),
        rows: acc.rows,
        truncated: acc.truncated,
        truncated_reason: acc.truncated_reason,
    })
}

pub async fn execute_sql(
    conn: &DbConnectionInput,
    sql: &str,
    timeout_secs: u64,
) -> Result<ExecuteOutput, (&'static str, String)> {
    let mut client = connect_mysql(conn).await?;
    apply_session_timeout(&mut client, timeout_secs).await;
    client
        .query_drop(sql.trim())
        .await
        .map_err(|e| ("execute_failed", format!("MySQL 执行失败：{e}")))?;
    let rows_affected = client.affected_rows();
    let _ = client.disconnect().await;

    Ok(ExecuteOutput {
        ok: true,
        db_type: DbType::Mysql,
        rows_affected,
    })
}

fn split_schema_table(
    explicit_schema: Option<&str>,
    raw_table: &str,
    default_schema: &str,
) -> (String, String) {
    let trimmed = raw_table.trim().trim_matches('`');
    if let Some(s) = explicit_schema.map(str::trim).filter(|s| !s.is_empty()) {
        return (s.trim_matches('`').to_owned(), trimmed.to_owned());
    }
    if let Some((s, t)) = trimmed.split_once('.') {
        return (
            s.trim().trim_matches('`').to_owned(),
            t.trim().trim_matches('`').to_owned(),
        );
    }
    (default_schema.to_owned(), trimmed.to_owned())
}

fn mysql_value_to_json(val: Option<&MyValue>) -> Value {
    let Some(v) = val else {
        return Value::Null;
    };
    match v {
        MyValue::NULL => Value::Null,
        MyValue::Int(i) => json!(i),
        MyValue::UInt(u) => json!(u),
        MyValue::Float(f) => json!(f),
        MyValue::Double(d) => json!(d),
        MyValue::Bytes(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) => truncate_cell_string(s),
            Err(_) => format_blob_summary(bytes),
        },
        MyValue::Date(y, m, d, h, min, s, us) => {
            if *h == 0 && *min == 0 && *s == 0 && *us == 0 {
                Value::String(format!("{y:04}-{m:02}-{d:02}"))
            } else if *us == 0 {
                Value::String(format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02}"))
            } else {
                Value::String(format!(
                    "{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02}.{us:06}"
                ))
            }
        }
        MyValue::Time(neg, d, h, m, s, us) => {
            let sign = if *neg { "-" } else { "" };
            let total_hours = (*d) * 24 + u32::from(*h);
            if *us == 0 {
                Value::String(format!("{sign}{total_hours:02}:{m:02}:{s:02}"))
            } else {
                Value::String(format!("{sign}{total_hours:02}:{m:02}:{s:02}.{us:06}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AuthMode;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// 构造一个最小合法的 MySQL Protocol v10 服务端初始握手包（可选开启 `CLIENT_SSL` 能力位）。
    fn build_mock_mysql_handshake_packet(enable_ssl: bool) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.push(10u8); // protocol_version = 10
        payload.extend_from_slice(b"8.0.36-mock\0"); // server_version
        payload.extend_from_slice(&1u32.to_le_bytes()); // connection_id
        payload.extend_from_slice(b"12345678"); // auth_plugin_data_part_1 (8 bytes)
        payload.push(0u8); // filler

        // capability_flags_lower: CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | (可选 CLIENT_SSL)
        let mut cap_lower: u16 = 0x0001 | 0x0200 | 0x8000;
        if enable_ssl {
            cap_lower |= 0x0800; // CLIENT_SSL
        }
        payload.extend_from_slice(&cap_lower.to_le_bytes());
        payload.push(33u8); // character_set (utf8_general_ci)
        payload.extend_from_slice(&0x0002u16.to_le_bytes()); // status_flags
        let cap_upper: u16 = 0x0008; // CLIENT_PLUGIN_AUTH
        payload.extend_from_slice(&cap_upper.to_le_bytes());
        payload.push(21u8); // auth_plugin_data_len
        payload.extend_from_slice(&[0u8; 10]); // reserved
        payload.extend_from_slice(b"901234567890\0"); // auth_plugin_data_part_2 (13 bytes)
        payload.extend_from_slice(b"mysql_native_password\0");

        let len = payload.len();
        let mut packet = Vec::with_capacity(4 + len);
        packet.push((len & 0xFF) as u8);
        packet.push(((len >> 8) & 0xFF) as u8);
        packet.push(((len >> 16) & 0xFF) as u8);
        packet.push(0u8); // sequence_id = 0
        packet.extend_from_slice(&payload);
        packet
    }

    /// 构造一个 MySQL ERR_Packet（拒绝登录），用于验证客户端成功降级到明文握手。
    fn build_mock_mysql_err_packet(seq_id: u8, message: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.push(0xFFu8); // ERR header
        payload.extend_from_slice(&1045u16.to_le_bytes()); // ER_ACCESS_DENIED_ERROR
        payload.push(b'#');
        payload.extend_from_slice(b"28000");
        payload.extend_from_slice(message.as_bytes());

        let len = payload.len();
        let mut packet = Vec::with_capacity(4 + len);
        packet.push((len & 0xFF) as u8);
        packet.push(((len >> 8) & 0xFF) as u8);
        packet.push(((len >> 16) & 0xFF) as u8);
        packet.push(seq_id);
        packet.extend_from_slice(&payload);
        packet
    }

    fn make_mysql_conn(port: u16, tls_mode: TlsMode) -> DbConnectionInput {
        DbConnectionInput {
            db_type: DbType::Mysql,
            host: "127.0.0.1".to_owned(),
            port: Some(port),
            database: "test_db".to_owned(),
            auth_mode: AuthMode::Password,
            username: "root".to_owned(),
            password: "secret".to_owned(),
            tls_mode,
            trust_server_certificate: true,
            timeout_secs: Some(8),
        }
    }

    #[test]
    fn build_opts_configures_ssl_according_to_flag() {
        let conn = make_mysql_conn(3306, TlsMode::Require);
        let tls_opts: mysql_async::Opts = build_opts(&conn, true).into();
        let ssl = tls_opts.ssl_opts().expect("use_tls=true 时应配置 ssl_opts");
        assert!(ssl.accept_invalid_certs());
        assert!(ssl.skip_domain_validation());

        let plain_opts: mysql_async::Opts = build_opts(&conn, false).into();
        assert!(plain_opts.ssl_opts().is_none());
    }

    #[tokio::test]
    async fn mysql_tls_require_hits_real_tls_path_without_panic() {
        // 模拟宣称支持 CLIENT_SSL 的 MySQL 服务端：收到 SSLRequest 后直接关闭连接，
        // 迫使 mysql_async 进入真实 rustls 握手路径，确认不会 panic 且优雅返回 connect_failed。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let handshake = build_mock_mysql_handshake_packet(true);
                let _ = stream.write_all(&handshake).await;
                let mut buf = [0u8; 64];
                // 读取客户端发来的 SSLRequest 后立刻断开（制造 TLS 握手失败）
                let _ = stream.read(&mut buf).await;
                let _ = stream.shutdown().await;
            }
        });

        let conn = make_mysql_conn(port, TlsMode::Require);
        let err = connect_mysql(&conn)
            .await
            .expect_err("伪 TLS 端口必须返回错误而不是成功");
        assert_eq!(err.0, "connect_failed");
        assert!(err.1.contains("MySQL TLS 连接失败"), "实际错误：{}", err.1);
        let _ = server.await;
    }

    #[tokio::test]
    async fn mysql_tls_prefer_falls_back_to_plaintext_without_panic() {
        // 模拟不支持 TLS 的 MySQL 服务端：
        // 第 1 次连接（TLS 尝试）返回不带 CLIENT_SSL 的握手包，驱动拒绝 TLS；
        // 第 2 次连接（明文降级）进入明文认证，服务端返回 ERR_Packet 证实确实发生了明文重试。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accept_count);

        let server = tokio::spawn(async move {
            for idx in 0..2 {
                if let Ok((mut stream, _)) = listener.accept().await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let handshake = build_mock_mysql_handshake_packet(false);
                    let _ = stream.write_all(&handshake).await;
                    if idx == 1 {
                        let mut buf = [0u8; 256];
                        let _ = stream.read(&mut buf).await;
                        let err_pkt = build_mock_mysql_err_packet(2, "mock plaintext reached");
                        let _ = stream.write_all(&err_pkt).await;
                    }
                    let _ = stream.shutdown().await;
                }
            }
        });

        let conn = make_mysql_conn(port, TlsMode::Prefer);
        let err = connect_mysql(&conn)
            .await
            .expect_err("mock 服务端拒绝登录后应返回 connect_failed");
        assert_eq!(err.0, "connect_failed");
        assert!(
            err.1.contains("mock plaintext reached"),
            "Prefer 应回退明文并收到服务端明文错误，实际：{}",
            err.1
        );
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            2,
            "Prefer 应先尝试 TLS 再回退明文共发起 2 次连接"
        );
        let _ = server.await;
    }

    #[tokio::test]
    async fn mysql_tls_modes_handle_connection_refused_gracefully() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let closed_port = listener.local_addr().expect("addr").port();
        drop(listener);

        for mode in [TlsMode::Disable, TlsMode::Prefer, TlsMode::Require] {
            let conn = make_mysql_conn(closed_port, mode);
            let err = connect_mysql(&conn)
                .await
                .expect_err("连接已关闭端口应返回错误");
            assert_eq!(err.0, "connect_failed");
        }
    }
}
