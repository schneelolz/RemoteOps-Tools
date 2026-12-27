use crate::limits::{RowAccumulator, format_blob_summary, truncate_cell_string};
use crate::models::{
    AuthMode, DbConnectionInput, DbType, DescribeTableInput, ExecuteOutput, ListTablesInput,
    QueryOutput, QueryReadonlyInput, TlsMode,
};
use crate::pg::split_schema_table;
use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime};
use futures_util::TryStreamExt;
use serde_json::{Value, json};
use tiberius::{
    AuthMethod, Client, ColumnData, Config, EncryptionLevel, QueryItem, Row, SqlBrowser,
};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

const DEFAULT_MSSQL_PORT: u16 = 1433;

/// 解析 SQL Server 的 `host` 与可选命名实例（例如 `127.0.0.1\SQLEXPRESS` 或 `SERVER\INST`）。
///
/// - 若 `raw_host` 不包含 `\`，按原样直连；
/// - 若包含 `\` 且未显式指定非默认端口（`explicit_port` 为 `None` 或 `Some(1433)`），拆出 `(host, Some(instance))` 走 SQL Browser；
/// - 若用户显式指定了非默认端口（例如 `port = Some(54321)`），则剥离 `\instance` 并直连该端口，避免把业务端口误当作 SQL Browser UDP 端口。
fn parse_host_and_instance(raw_host: &str, explicit_port: Option<u16>) -> (String, Option<String>) {
    let trimmed = raw_host.trim();
    let Some((raw_h, raw_inst)) = trimmed.split_once('\\') else {
        return (trimmed.to_owned(), None);
    };
    let host_part = raw_h.trim();
    let host =
        if host_part.is_empty() || host_part == "." || host_part.eq_ignore_ascii_case("(local)") {
            "localhost".to_owned()
        } else {
            host_part.to_owned()
        };
    let inst = raw_inst.trim();
    if inst.is_empty() {
        return (host, None);
    }
    let has_custom_port = explicit_port.is_some_and(|p| p != DEFAULT_MSSQL_PORT);
    if has_custom_port {
        (host, None)
    } else {
        (host, Some(inst.to_owned()))
    }
}

fn is_mssql_tls_error(err: &tiberius::error::Error, tls_mode: TlsMode) -> bool {
    if matches!(err, tiberius::error::Error::Tls(_)) {
        return true;
    }
    if tls_mode == TlsMode::Disable {
        return false;
    }
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("handshake")
        || lower.contains("protocol version")
        || lower.contains("certificate")
}

fn format_mssql_connect_error(err: &tiberius::error::Error, tls_mode: TlsMode) -> String {
    if is_mssql_tls_error(err, tls_mode) {
        format!(
            "SQL Server 认证/握手失败：{err}（若目标为仅支持 TLS 1.0/1.1 的老版 SQL Server，可设 tls_mode=disable 或回退 sqlcmd）"
        )
    } else {
        format!("SQL Server 认证/握手失败：{err}")
    }
}

async fn connect_mssql(
    conn: &DbConnectionInput,
) -> Result<Client<Compat<TcpStream>>, (&'static str, String)> {
    tool_common::run_connect_with_timeout(conn.timeout_secs, connect_mssql_inner(conn)).await
}

async fn connect_mssql_inner(
    conn: &DbConnectionInput,
) -> Result<Client<Compat<TcpStream>>, (&'static str, String)> {
    let (host, instance_name) = parse_host_and_instance(&conn.host, conn.port);
    let mut cfg = Config::new();
    cfg.host(&host);
    if let Some(inst) = &instance_name {
        // 命名实例由 SQL Browser（默认 UDP 1434）动态解析实际 TCP 端口，因此不覆盖为默认 1433。
        cfg.instance_name(inst);
    } else {
        cfg.port(conn.resolved_port());
    }
    cfg.database(conn.database.trim());
    match conn.auth_mode {
        AuthMode::Password => {
            cfg.authentication(AuthMethod::sql_server(conn.username.trim(), &conn.password));
        }
        AuthMode::WindowsIntegrated => {
            #[cfg(windows)]
            cfg.authentication(AuthMethod::Integrated);
            #[cfg(not(windows))]
            return Err((
                "unsupported_auth",
                "Windows 集成身份验证仅支持在 Windows 主机上运行".to_owned(),
            ));
        }
        AuthMode::Windows => {
            #[cfg(windows)]
            cfg.authentication(AuthMethod::windows(conn.username.trim(), &conn.password));
            #[cfg(not(windows))]
            return Err((
                "unsupported_auth",
                "Windows 身份验证仅支持在 Windows 主机上运行".to_owned(),
            ));
        }
    }

    match conn.tls_mode {
        TlsMode::Disable => {
            cfg.encryption(EncryptionLevel::NotSupported);
        }
        TlsMode::Prefer => {
            cfg.encryption(EncryptionLevel::On);
        }
        TlsMode::Require => {
            cfg.encryption(EncryptionLevel::Required);
        }
    }
    if conn.trust_server_certificate {
        cfg.trust_cert();
    }

    let tcp = if instance_name.is_some() {
        TcpStream::connect_named(&cfg).await.map_err(|e| {
            (
                "connect_failed",
                format!("SQL Server 命名实例连接失败（请确认 SQL Browser 服务已启动或显式指定实例端口）：{e}"),
            )
        })?
    } else {
        TcpStream::connect(cfg.get_addr())
            .await
            .map_err(|e| ("connect_failed", format!("SQL Server TCP 连接失败：{e}")))?
    };
    tcp.set_nodelay(true)
        .map_err(|e| ("connect_failed", format!("设置 TCP_NODELAY 失败：{e}")))?;

    Client::connect(cfg, tcp.compat_write()).await.map_err(|e| {
        (
            "connect_failed",
            format_mssql_connect_error(&e, conn.tls_mode),
        )
    })
}

async fn apply_lock_timeout(client: &mut Client<Compat<TcpStream>>, timeout_secs: u64) {
    let ms = timeout_secs.clamp(1, 240).saturating_mul(1000);
    let _ = client.execute(format!("SET LOCK_TIMEOUT {ms}"), &[]).await;
}

fn try_get_str(row: &Row, idx: usize) -> Result<Option<String>, (&'static str, String)> {
    row.try_get::<&str, _>(idx)
        .map(|opt| opt.map(str::to_owned))
        .map_err(|e| ("query_failed", format!("解析 SQL Server 列失败：{e}")))
}

pub async fn test_connection(
    conn: &DbConnectionInput,
    timeout_secs: u64,
) -> Result<Value, (&'static str, String)> {
    let mut client = connect_mssql(conn).await?;
    apply_lock_timeout(&mut client, timeout_secs).await;
    let row = client
        .query(
            "SELECT @@VERSION AS ver, DB_NAME() AS db, SUSER_SNAME() AS usr",
            &[],
        )
        .await
        .map_err(|e| ("query_failed", format!("SQL Server 握手查询失败：{e}")))?
        .into_row()
        .await
        .map_err(|e| ("query_failed", format!("读取 SQL Server 响应失败：{e}")))?
        .ok_or(("query_failed", "SQL Server 未返回版本信息".to_owned()))?;

    let version = try_get_str(&row, 0)?.unwrap_or_default();
    let database = try_get_str(&row, 1)?.unwrap_or_default();
    let user = try_get_str(&row, 2)?.unwrap_or_default();

    Ok(json!({
        "ok": true,
        "db_type": DbType::Sqlserver,
        "version": version,
        "database": database,
        "user": user,
    }))
}

pub async fn list_tables(
    input: &ListTablesInput,
    timeout_secs: u64,
) -> Result<Value, (&'static str, String)> {
    let mut client = connect_mssql(&input.conn).await?;
    apply_lock_timeout(&mut client, timeout_secs).await;
    let limit = input.limit.unwrap_or(200).clamp(1, 1000) as i32;
    let rows = match input
        .schema
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(schema) => {
            client
                .query(
                    "SELECT TOP (@P1) TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE
                     FROM INFORMATION_SCHEMA.TABLES
                     WHERE TABLE_SCHEMA = @P2
                     ORDER BY TABLE_SCHEMA, TABLE_NAME",
                    &[&limit, &schema],
                )
                .await
        }
        None => {
            client
                .query(
                    "SELECT TOP (@P1) TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE
                     FROM INFORMATION_SCHEMA.TABLES
                     ORDER BY TABLE_SCHEMA, TABLE_NAME",
                    &[&limit],
                )
                .await
        }
    }
    .map_err(|e| ("query_failed", format!("查询表列表失败：{e}")))?
    .into_first_result()
    .await
    .map_err(|e| ("query_failed", format!("读取表列表失败：{e}")))?;

    let mut tables = Vec::with_capacity(rows.len());
    for r in &rows {
        let schema = try_get_str(r, 0)?.unwrap_or_default();
        let name = try_get_str(r, 1)?.unwrap_or_default();
        let table_type = try_get_str(r, 2)?.unwrap_or_default();
        tables.push(json!({
            "schema": schema,
            "name": name,
            "type": table_type,
        }));
    }
    Ok(json!({
        "ok": true,
        "db_type": DbType::Sqlserver,
        "count": tables.len(),
        "tables": tables,
    }))
}

pub async fn describe_table(
    input: &DescribeTableInput,
    timeout_secs: u64,
) -> Result<Value, (&'static str, String)> {
    let mut client = connect_mssql(&input.conn).await?;
    apply_lock_timeout(&mut client, timeout_secs).await;
    let (schema, table) = split_schema_table(input.schema.as_deref(), &input.table, "dbo");
    let rows = client
        .query(
            "SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE, COLUMN_DEFAULT
             FROM INFORMATION_SCHEMA.COLUMNS
             WHERE TABLE_SCHEMA = @P1 AND TABLE_NAME = @P2
             ORDER BY ORDINAL_POSITION",
            &[&schema, &table],
        )
        .await
        .map_err(|e| ("query_failed", format!("查询表结构失败：{e}")))?
        .into_first_result()
        .await
        .map_err(|e| ("query_failed", format!("读取表结构失败：{e}")))?;

    if rows.is_empty() {
        return Err((
            "not_found",
            format!("未找到表 {schema}.{table}（或当前账号无权限查看列定义）"),
        ));
    }

    let mut columns = Vec::with_capacity(rows.len());
    for r in &rows {
        let name = try_get_str(r, 0)?.unwrap_or_default();
        let data_type = try_get_str(r, 1)?.unwrap_or_default();
        let nullable = try_get_str(r, 2)?.as_deref() == Some("YES");
        let default_val = try_get_str(r, 3)?;
        columns.push(json!({
            "name": name,
            "data_type": data_type,
            "nullable": nullable,
            "default": default_val,
        }));
    }

    Ok(json!({
        "ok": true,
        "db_type": DbType::Sqlserver,
        "schema": schema,
        "table": table,
        "columns": columns,
    }))
}

pub async fn query_readonly(
    input: &QueryReadonlyInput,
    timeout_secs: u64,
) -> Result<QueryOutput, (&'static str, String)> {
    let mut client = connect_mssql(&input.conn).await?;
    apply_lock_timeout(&mut client, timeout_secs).await;
    let max_rows = input.max_rows.unwrap_or(200).clamp(1, 1000);
    let mut stream = client
        .query(input.sql.trim(), &[])
        .await
        .map_err(|e| ("query_failed", format!("SQL Server 查询失败：{e}")))?;

    let mut columns: Vec<String> = Vec::new();
    let mut acc: Option<RowAccumulator> = None;

    while let Some(item) = stream
        .try_next()
        .await
        .map_err(|e| ("query_failed", format!("读取 SQL Server 结果集失败：{e}")))?
    {
        match item {
            QueryItem::Metadata(meta) if meta.result_index() == 0 => {
                columns = meta.columns().iter().map(|c| c.name().to_owned()).collect();
                acc = Some(RowAccumulator::new(max_rows, &columns));
            }
            QueryItem::Metadata(_) => {
                // 仅读取首个结果集
                break;
            }
            QueryItem::Row(row) if row.result_index() == 0 => {
                if acc.is_none() {
                    columns = row.columns().iter().map(|c| c.name().to_owned()).collect();
                    acc = Some(RowAccumulator::new(max_rows, &columns));
                }
                let row_vals = mssql_row_to_json(&row);
                if let Some(a) = acc.as_mut()
                    && !a.push_row(row_vals)
                {
                    break;
                }
            }
            QueryItem::Row(_) => {
                break;
            }
        }
    }

    let acc = acc.unwrap_or_else(|| RowAccumulator::new(max_rows, &columns));
    Ok(QueryOutput {
        ok: true,
        db_type: DbType::Sqlserver,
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
    let mut client = connect_mssql(conn).await?;
    apply_lock_timeout(&mut client, timeout_secs).await;
    let result = client
        .execute(sql.trim(), &[])
        .await
        .map_err(|e| ("execute_failed", format!("SQL Server 执行失败：{e}")))?;
    Ok(ExecuteOutput {
        ok: true,
        db_type: DbType::Sqlserver,
        rows_affected: result.total(),
    })
}

fn mssql_row_to_json(row: &Row) -> Vec<Value> {
    row.cells()
        .enumerate()
        .map(|(idx, (_, data))| mssql_data_to_json(row, idx, data))
        .collect()
}

fn mssql_data_to_json(row: &Row, idx: usize, data: &ColumnData<'_>) -> Value {
    match data {
        ColumnData::U8(v) => v.map_or(Value::Null, |n| json!(n)),
        ColumnData::I16(v) => v.map_or(Value::Null, |n| json!(n)),
        ColumnData::I32(v) => v.map_or(Value::Null, |n| json!(n)),
        ColumnData::I64(v) => v.map_or(Value::Null, |n| json!(n)),
        ColumnData::F32(v) => v.map_or(Value::Null, |n| json!(n)),
        ColumnData::F64(v) => v.map_or(Value::Null, |n| json!(n)),
        ColumnData::Bit(v) => v.map_or(Value::Null, Value::Bool),
        ColumnData::String(v) => v.as_ref().map_or(Value::Null, |s| truncate_cell_string(s)),
        ColumnData::Guid(v) => v.map_or(Value::Null, |g| Value::String(g.to_string())),
        ColumnData::Numeric(v) => v.map_or(Value::Null, |n| Value::String(n.to_string())),
        ColumnData::Binary(v) => v.as_ref().map_or(Value::Null, |b| format_blob_summary(b)),
        ColumnData::DateTime(_)
        | ColumnData::SmallDateTime(_)
        | ColumnData::DateTime2(_)
        | ColumnData::Date(_)
        | ColumnData::Time(_)
        | ColumnData::DateTimeOffset(_) => {
            if let Ok(Some(dt)) = row.try_get::<DateTime<FixedOffset>, _>(idx) {
                return Value::String(dt.to_rfc3339());
            }
            if let Ok(Some(dt)) = row.try_get::<NaiveDateTime, _>(idx) {
                return Value::String(dt.to_string());
            }
            if let Ok(Some(d)) = row.try_get::<NaiveDate, _>(idx) {
                return Value::String(d.to_string());
            }
            if let Ok(Some(t)) = row.try_get::<NaiveTime, _>(idx) {
                return Value::String(t.to_string());
            }
            Value::Null
        }
        ColumnData::Xml(v) => v
            .as_ref()
            .map_or(Value::Null, |x| truncate_cell_string(&x.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_named_instance_and_direct_hosts() {
        assert_eq!(
            parse_host_and_instance("127.0.0.1", None),
            ("127.0.0.1".to_owned(), None)
        );
        assert_eq!(
            parse_host_and_instance("127.0.0.1\\SQLEXPRESS", None),
            ("127.0.0.1".to_owned(), Some("SQLEXPRESS".to_owned()))
        );
        assert_eq!(
            parse_host_and_instance(" SERVER\\INST ", Some(1433)),
            ("SERVER".to_owned(), Some("INST".to_owned()))
        );
        assert_eq!(
            parse_host_and_instance(".\\SQLEXPRESS", None),
            ("localhost".to_owned(), Some("SQLEXPRESS".to_owned()))
        );
        assert_eq!(
            parse_host_and_instance("(local)\\SQL2019", None),
            ("localhost".to_owned(), Some("SQL2019".to_owned()))
        );
        // 显式指定非默认端口时按直连处理并剥离实例名
        assert_eq!(
            parse_host_and_instance("127.0.0.1\\SQLEXPRESS", Some(54321)),
            ("127.0.0.1".to_owned(), None)
        );
        // 实例名为空时回退直连
        assert_eq!(
            parse_host_and_instance("127.0.0.1\\", None),
            ("127.0.0.1".to_owned(), None)
        );
    }

    #[test]
    fn formats_tls_handshake_hint_on_tls_errors() {
        let tls_err = tiberius::error::Error::Tls("protocol version unsupported".to_owned());
        let msg = format_mssql_connect_error(&tls_err, TlsMode::Prefer);
        assert!(msg.contains("TLS 1.0/1.1"));
        assert!(msg.contains("tls_mode=disable"));
        assert!(msg.contains("sqlcmd"));

        let io_tls_err = tiberius::error::Error::Io {
            kind: std::io::ErrorKind::InvalidData,
            message: "TLS handshake failed".to_owned(),
        };
        assert!(format_mssql_connect_error(&io_tls_err, TlsMode::Require).contains("TLS 1.0/1.1"));
        assert!(!format_mssql_connect_error(&io_tls_err, TlsMode::Disable).contains("TLS 1.0/1.1"));

        let other_err = tiberius::error::Error::Protocol("login failed".into());
        assert!(!format_mssql_connect_error(&other_err, TlsMode::Prefer).contains("TLS 1.0/1.1"));
    }
}
