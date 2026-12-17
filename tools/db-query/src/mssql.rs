use crate::models::{
    AuthMode, DbConnectionInput, DbType, DescribeTableInput, ExecuteOutput, ListTablesInput,
    QueryOutput, QueryReadonlyInput, TlsMode,
};
use crate::pg::split_schema_table;
use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime};
use serde_json::{Value, json};
use tiberius::{AuthMethod, Client, ColumnData, Config, EncryptionLevel, Row};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

async fn connect_mssql(
    conn: &DbConnectionInput,
) -> Result<Client<Compat<TcpStream>>, (&'static str, String)> {
    tool_common::run_connect_with_timeout(conn.timeout_secs, connect_mssql_inner(conn)).await
}

async fn connect_mssql_inner(
    conn: &DbConnectionInput,
) -> Result<Client<Compat<TcpStream>>, (&'static str, String)> {
    let mut cfg = Config::new();
    cfg.host(conn.host.trim());
    cfg.port(conn.resolved_port());
    cfg.database(conn.database.trim());
    match conn.auth_mode {
        AuthMode::Password => {
            cfg.authentication(AuthMethod::sql_server(
                conn.username.trim(),
                &conn.password,
            ));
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

    let tcp = TcpStream::connect(cfg.get_addr())
        .await
        .map_err(|e| ("connect_failed", format!("SQL Server TCP 连接失败：{e}")))?;
    tcp.set_nodelay(true)
        .map_err(|e| ("connect_failed", format!("设置 TCP_NODELAY 失败：{e}")))?;

    Client::connect(cfg, tcp.compat_write())
        .await
        .map_err(|e| ("connect_failed", format!("SQL Server 认证/握手失败：{e}")))
}

pub async fn test_connection(conn: &DbConnectionInput) -> Result<Value, (&'static str, String)> {
    let mut client = connect_mssql(conn).await?;
    let row = client
        .query("SELECT @@VERSION AS ver, DB_NAME() AS db, SUSER_SNAME() AS usr", &[])
        .await
        .map_err(|e| ("query_failed", format!("SQL Server 握手查询失败：{e}")))?
        .into_row()
        .await
        .map_err(|e| ("query_failed", format!("读取 SQL Server 响应失败：{e}")))?
        .ok_or(("query_failed", "SQL Server 未返回版本信息".to_owned()))?;

    Ok(json!({
        "ok": true,
        "db_type": DbType::Sqlserver,
        "version": row.get::<&str, _>(0).unwrap_or_default(),
        "database": row.get::<&str, _>(1).unwrap_or_default(),
        "user": row.get::<&str, _>(2).unwrap_or_default(),
    }))
}

pub async fn list_tables(input: &ListTablesInput) -> Result<Value, (&'static str, String)> {
    let mut client = connect_mssql(&input.conn).await?;
    let limit = input.limit.unwrap_or(200).clamp(1, 1000) as i32;
    let rows = match input.schema.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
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

    let tables: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "schema": r.get::<&str, _>(0).unwrap_or_default(),
                "name": r.get::<&str, _>(1).unwrap_or_default(),
                "type": r.get::<&str, _>(2).unwrap_or_default(),
            })
        })
        .collect();
    Ok(json!({
        "ok": true,
        "db_type": DbType::Sqlserver,
        "count": tables.len(),
        "tables": tables,
    }))
}

pub async fn describe_table(input: &DescribeTableInput) -> Result<Value, (&'static str, String)> {
    let mut client = connect_mssql(&input.conn).await?;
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

    let columns: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "name": r.get::<&str, _>(0).unwrap_or_default(),
                "data_type": r.get::<&str, _>(1).unwrap_or_default(),
                "nullable": r.get::<&str, _>(2) == Some("YES"),
                "default": r.get::<&str, _>(3),
            })
        })
        .collect();

    Ok(json!({
        "ok": true,
        "db_type": DbType::Sqlserver,
        "schema": schema,
        "table": table,
        "columns": columns,
    }))
}

pub async fn query_readonly(input: &QueryReadonlyInput) -> Result<QueryOutput, (&'static str, String)> {
    let mut client = connect_mssql(&input.conn).await?;
    let max_rows = input.max_rows.unwrap_or(200).clamp(1, 1000);
    let stream = client
        .query(input.sql.trim(), &[])
        .await
        .map_err(|e| ("query_failed", format!("SQL Server 查询失败：{e}")))?;

    let all_rows = stream
        .into_first_result()
        .await
        .map_err(|e| ("query_failed", format!("读取 SQL Server 结果集失败：{e}")))?;

    let truncated = all_rows.len() > max_rows;
    let take_count = all_rows.len().min(max_rows);
    let columns: Vec<String> = all_rows
        .first()
        .map(|r| r.columns().iter().map(|c| c.name().to_owned()).collect())
        .unwrap_or_default();

    let rows: Vec<Vec<Value>> = all_rows[..take_count]
        .iter()
        .map(mssql_row_to_json)
        .collect();

    Ok(QueryOutput {
        ok: true,
        db_type: DbType::Sqlserver,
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
    let mut client = connect_mssql(conn).await?;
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
        ColumnData::String(v) => v
            .as_ref()
            .map_or(Value::Null, |s| Value::String(s.to_string())),
        ColumnData::Guid(v) => v.map_or(Value::Null, |g| Value::String(g.to_string())),
        ColumnData::Numeric(v) => v.map_or(Value::Null, |n| Value::String(n.to_string())),
        ColumnData::Binary(v) => v
            .as_ref()
            .map_or(Value::Null, |b| Value::String(format!("<binary len={}>", b.len()))),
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
            .map_or(Value::Null, |x| Value::String(x.to_string())),
    }
}
