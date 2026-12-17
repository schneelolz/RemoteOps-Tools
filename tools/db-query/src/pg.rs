use crate::models::{
    DbConnectionInput, DbType, DescribeTableInput, ExecuteOutput, ListTablesInput, QueryOutput,
    QueryReadonlyInput, TlsMode,
};
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use serde_json::{Value, json};
use std::error::Error as StdError;
use std::sync::Arc;
use tokio_postgres::{Client, Error as PgError, NoTls, Row, types::Type};
use tokio_postgres_rustls::MakeRustlsConnect;
use uuid::Uuid;

/// 不校验证书链的自签名信任器（仅在显式 `trust_server_certificate = true` 时启用）。
#[derive(Debug)]
struct NoVerifyCert;

impl ServerCertVerifier for NoVerifyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn build_rustls_config(trust_cert: bool) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    if trust_cert {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyCert))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth()
    }
}

fn format_pg_error(prefix: &str, err: &PgError) -> String {
    if let Some(db) = err.as_db_error() {
        let mut msg = format!("{prefix}：[{}] {}", db.code().code(), db.message());
        if let Some(detail) = db.detail().filter(|d| !d.is_empty()) {
            msg.push_str(&format!(" | detail={detail}"));
        }
        if let Some(hint) = db.hint().filter(|h| !h.is_empty()) {
            msg.push_str(&format!(" | hint={hint}"));
        }
        return msg;
    }
    if let Some(source) = err.source() {
        return format!("{prefix}：{err} ({source})");
    }
    format!("{prefix}：{err}")
}

async fn connect_pg(conn: &DbConnectionInput) -> Result<Client, (&'static str, String)> {
    tool_common::run_connect_with_timeout(conn.timeout_secs, connect_pg_inner(conn)).await
}

async fn connect_pg_inner(conn: &DbConnectionInput) -> Result<Client, (&'static str, String)> {
    let mut cfg = tokio_postgres::Config::new();
    cfg.host(conn.host.trim())
        .port(conn.resolved_port())
        .dbname(conn.database.trim())
        .user(conn.username.trim());
    if !conn.password.is_empty() {
        cfg.password(&conn.password);
    }

    match conn.tls_mode {
        TlsMode::Disable => {
            let (client, connection) = cfg
                .connect(NoTls)
                .await
                .map_err(|e| ("connect_failed", format_pg_error("PostgreSQL 连接失败", &e)))?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(client)
        }
        TlsMode::Require => {
            let tls = MakeRustlsConnect::new(build_rustls_config(conn.trust_server_certificate));
            let (client, connection) = cfg
                .connect(tls)
                .await
                .map_err(|e| ("connect_failed", format_pg_error("PostgreSQL TLS 连接失败", &e)))?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(client)
        }
        TlsMode::Prefer => {
            let tls = MakeRustlsConnect::new(build_rustls_config(conn.trust_server_certificate));
            match cfg.connect(tls).await {
                Ok((client, connection)) => {
                    tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    Ok(client)
                }
                Err(_) => {
                    let (client, connection) = cfg
                        .connect(NoTls)
                        .await
                        .map_err(|e| ("connect_failed", format_pg_error("PostgreSQL 连接失败", &e)))?;
                    tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    Ok(client)
                }
            }
        }
    }
}

pub async fn test_connection(conn: &DbConnectionInput) -> Result<Value, (&'static str, String)> {
    let client = connect_pg(conn).await?;
    let row = client
        .query_one(
            "SELECT version() AS ver, current_database() AS db, current_user AS usr",
            &[],
        )
        .await
        .map_err(|e| ("query_failed", format_pg_error("PostgreSQL 握手查询失败", &e)))?;
    Ok(json!({
        "ok": true,
        "db_type": DbType::Postgres,
        "version": row.get::<_, String>(0),
        "database": row.get::<_, String>(1),
        "user": row.get::<_, String>(2),
    }))
}

pub async fn list_tables(input: &ListTablesInput) -> Result<Value, (&'static str, String)> {
    let client = connect_pg(&input.conn).await?;
    let limit = input.limit.unwrap_or(200).clamp(1, 1000) as i64;
    let rows = match input.schema.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(schema) => {
            client
                .query(
                    "SELECT table_schema, table_name, table_type
                     FROM information_schema.tables
                     WHERE table_schema = $1
                     ORDER BY table_schema, table_name
                     LIMIT $2",
                    &[&schema, &limit],
                )
                .await
        }
        None => {
            client
                .query(
                    "SELECT table_schema, table_name, table_type
                     FROM information_schema.tables
                     WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
                     ORDER BY table_schema, table_name
                     LIMIT $1",
                    &[&limit],
                )
                .await
        }
    }
    .map_err(|e| ("query_failed", format_pg_error("查询表列表失败", &e)))?;

    let tables: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "schema": r.get::<_, String>(0),
                "name": r.get::<_, String>(1),
                "type": r.get::<_, String>(2),
            })
        })
        .collect();
    Ok(json!({
        "ok": true,
        "db_type": DbType::Postgres,
        "count": tables.len(),
        "tables": tables,
    }))
}

pub async fn describe_table(input: &DescribeTableInput) -> Result<Value, (&'static str, String)> {
    let client = connect_pg(&input.conn).await?;
    let (schema, table) = split_schema_table(input.schema.as_deref(), &input.table, "public");
    let rows = client
        .query(
            "SELECT column_name, data_type, is_nullable, column_default
             FROM information_schema.columns
             WHERE table_schema = $1 AND table_name = $2
             ORDER BY ordinal_position",
            &[&schema, &table],
        )
        .await
        .map_err(|e| ("query_failed", format_pg_error("查询表结构失败", &e)))?;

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
                "name": r.get::<_, String>(0),
                "data_type": r.get::<_, String>(1),
                "nullable": r.get::<_, String>(2) == "YES",
                "default": r.get::<_, Option<String>>(3),
            })
        })
        .collect();

    Ok(json!({
        "ok": true,
        "db_type": DbType::Postgres,
        "schema": schema,
        "table": table,
        "columns": columns,
    }))
}

pub async fn query_readonly(
    input: &QueryReadonlyInput,
    timeout_secs: u64,
) -> Result<QueryOutput, (&'static str, String)> {
    let mut client = connect_pg(&input.conn).await?;
    let max_rows = input.max_rows.unwrap_or(200).clamp(1, 1000);
    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(|e| ("query_failed", format_pg_error("开启只读事务失败", &e)))?;

    let timeout_ms = timeout_secs.saturating_mul(1000);
    tx.batch_execute(&format!("SET LOCAL statement_timeout = {timeout_ms}"))
        .await
        .map_err(|e| ("query_failed", format_pg_error("设置查询超时失败", &e)))?;

    let all_rows = tx
        .query(input.sql.trim(), &[])
        .await
        .map_err(|e| ("query_failed", format_pg_error("PostgreSQL 查询失败", &e)))?;

    let truncated = all_rows.len() > max_rows;
    let take_count = all_rows.len().min(max_rows);
    let columns: Vec<String> = all_rows
        .first()
        .map(|r| r.columns().iter().map(|c| c.name().to_owned()).collect())
        .unwrap_or_default();

    let rows: Vec<Vec<Value>> = all_rows[..take_count]
        .iter()
        .map(|row| {
            (0..row.len())
                .map(|idx| pg_value_to_json(row, idx))
                .collect()
        })
        .collect();

    let _ = tx.commit().await;

    Ok(QueryOutput {
        ok: true,
        db_type: DbType::Postgres,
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
    let client = connect_pg(conn).await?;
    let rows_affected = client
        .execute(sql.trim(), &[])
        .await
        .map_err(|e| ("execute_failed", format_pg_error("PostgreSQL 执行失败", &e)))?;
    Ok(ExecuteOutput {
        ok: true,
        db_type: DbType::Postgres,
        rows_affected,
    })
}

pub(crate) fn split_schema_table<'a>(
    explicit_schema: Option<&'a str>,
    raw_table: &'a str,
    default_schema: &'a str,
) -> (&'a str, &'a str) {
    let trimmed_table = raw_table.trim();
    if let Some(schema) = explicit_schema.map(str::trim).filter(|s| !s.is_empty()) {
        return (schema, trimmed_table);
    }
    if let Some((s, t)) = trimmed_table.split_once('.') {
        let s = s.trim();
        let t = t.trim();
        if !s.is_empty() && !t.is_empty() {
            return (s, t);
        }
    }
    (default_schema, trimmed_table)
}

fn pg_value_to_json(row: &Row, idx: usize) -> Value {
    let ty = row.columns()[idx].type_();
    match *ty {
        Type::BOOL => row
            .try_get::<_, Option<bool>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, Value::Bool),
        Type::INT2 => row
            .try_get::<_, Option<i16>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |v| json!(v)),
        Type::INT4 => row
            .try_get::<_, Option<i32>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |v| json!(v)),
        Type::INT8 => row
            .try_get::<_, Option<i64>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |v| json!(v)),
        Type::FLOAT4 => row
            .try_get::<_, Option<f32>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |v| json!(v)),
        Type::FLOAT8 => row
            .try_get::<_, Option<f64>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |v| json!(v)),
        Type::UUID => row
            .try_get::<_, Option<Uuid>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |v| Value::String(v.to_string())),
        Type::DATE => row
            .try_get::<_, Option<NaiveDate>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |v| Value::String(v.to_string())),
        Type::TIME => row
            .try_get::<_, Option<NaiveTime>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |v| Value::String(v.to_string())),
        Type::TIMESTAMP => row
            .try_get::<_, Option<NaiveDateTime>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |v| Value::String(v.to_string())),
        Type::TIMESTAMPTZ => row
            .try_get::<_, Option<DateTime<Utc>>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |v| Value::String(v.to_rfc3339())),
        Type::JSON | Type::JSONB => row
            .try_get::<_, Option<Value>>(idx)
            .ok()
            .flatten()
            .unwrap_or(Value::Null),
        Type::BYTEA => row
            .try_get::<_, Option<Vec<u8>>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |bytes| {
                Value::String(format!("<bytea len={}>", bytes.len()))
            }),
        _ => row
            .try_get::<_, Option<String>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, Value::String),
    }
}
