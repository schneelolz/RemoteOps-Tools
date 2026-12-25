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

async fn connect_mysql_inner(conn: &DbConnectionInput) -> Result<Conn, (&'static str, String)> {
    match conn.tls_mode {
        TlsMode::Disable => Conn::new(build_opts(conn, false))
            .await
            .map_err(|e| ("connect_failed", format!("MySQL 连接失败：{e}"))),
        TlsMode::Require => Conn::new(build_opts(conn, true))
            .await
            .map_err(|e| ("connect_failed", format!("MySQL TLS 连接失败：{e}"))),
        TlsMode::Prefer => match Conn::new(build_opts(conn, true)).await {
            Ok(c) => Ok(c),
            Err(_) => Conn::new(build_opts(conn, false)).await.map_err(|e| {
                (
                    "connect_failed",
                    format!("MySQL 连接失败（已尝试 TLS 与明文）：{e}"),
                )
            }),
        },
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
