use crate::models::{
    DbConnectionInput, DbType, DescribeTableInput, ExecuteOutput, ListTablesInput, QueryOutput,
    QueryReadonlyInput, TlsMode,
};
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
            Err(_) => Conn::new(build_opts(conn, false))
                .await
                .map_err(|e| ("connect_failed", format!("MySQL 连接失败（已尝试 TLS 与明文）：{e}"))),
        },
    }
}

pub async fn test_connection(conn: &DbConnectionInput) -> Result<Value, (&'static str, String)> {
    let mut client = connect_mysql(conn).await?;
    let row: Option<(String, Option<String>, String)> = client
        .query_first("SELECT VERSION(), DATABASE(), CURRENT_USER()")
        .await
        .map_err(|e| ("query_failed", format!("MySQL 握手查询失败：{e}")))?;
    let _ = client.disconnect().await;

    let (ver, db, usr) = row.ok_or_else(|| ("query_failed", "MySQL 握手查询未返回结果".to_owned()))?;
    Ok(json!({
        "ok": true,
        "db_type": DbType::Mysql,
        "version": ver,
        "database": db.unwrap_or_else(|| conn.database.trim().to_owned()),
        "user": usr,
    }))
}

pub async fn list_tables(input: &ListTablesInput) -> Result<Value, (&'static str, String)> {
    let mut client = connect_mysql(&input.conn).await?;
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

pub async fn describe_table(input: &DescribeTableInput) -> Result<Value, (&'static str, String)> {
    let mut client = connect_mysql(&input.conn).await?;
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

pub async fn query_readonly(input: &QueryReadonlyInput) -> Result<QueryOutput, (&'static str, String)> {
    let mut client = connect_mysql(&input.conn).await?;
    let max_rows = input.max_rows.unwrap_or(200).clamp(1, 1000);

    client
        .query_drop("SET SESSION TRANSACTION READ ONLY")
        .await
        .map_err(|e| ("query_failed", format!("设置 MySQL 只读会话失败：{e}")))?;

    let all_rows: Vec<Row> = client
        .query(input.sql.trim())
        .await
        .map_err(|e| ("query_failed", format!("MySQL 查询失败：{e}")))?;
    let _ = client.disconnect().await;

    let truncated = all_rows.len() > max_rows;
    let take_count = all_rows.len().min(max_rows);
    let columns: Vec<String> = all_rows
        .first()
        .map(|r| {
            r.columns_ref()
                .iter()
                .map(|c| c.name_str().into_owned())
                .collect()
        })
        .unwrap_or_default();

    let rows: Vec<Vec<Value>> = all_rows[..take_count]
        .iter()
        .map(|row| {
            (0..row.len())
                .map(|idx| mysql_value_to_json(row.as_ref(idx)))
                .collect()
        })
        .collect();

    Ok(QueryOutput {
        ok: true,
        db_type: DbType::Mysql,
        columns,
        row_count: rows.len(),
        rows,
        truncated,
    })
}

pub async fn execute_sql(
    conn: &DbConnectionInput,
    sql: &str,
) -> Result<ExecuteOutput, (&'static str, String)> {
    let mut client = connect_mysql(conn).await?;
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
        MyValue::Bytes(bytes) => match String::from_utf8(bytes.clone()) {
            Ok(s) => Value::String(s),
            Err(_) => {
                let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                Value::String(format!("0x{hex}"))
            }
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
