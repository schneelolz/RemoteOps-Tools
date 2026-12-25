use crate::limits::{
    RowAccumulator, bound_json_cell, format_blob_summary, truncate_cell_string, truncate_utf8_text,
};
use crate::models::{
    DbConnectionInput, DbType, DescribeTableInput, ExecuteOutput, ListTablesInput, QueryOutput,
    QueryReadonlyInput, TlsMode,
};
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use futures_util::TryStreamExt;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use serde_json::{Value, json};
use std::error::Error as StdError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::types::{FromSql, ToSql, Type};
use tokio_postgres::{CancelToken, Client, Error as PgError, NoTls, Row};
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

    // 显式锁定 ring 加密后端，维持零外部 C 依赖静态编译。
    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// 显式锁定 ring 加密后端，维持零外部 C 依赖静态编译。
#[allow(deprecated)]
fn build_rustls_config(trust_cert: bool) -> Result<ClientConfig, (&'static str, String)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            (
                "tls_error",
                format!("初始化 PostgreSQL TLS 协议版本失败：{e}"),
            )
        })?;
    if trust_cert {
        Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyCert))
            .with_no_client_auth())
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Ok(builder.with_root_certificates(roots).with_no_client_auth())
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

/// 当异步任务因外层超时或提前截断被丢弃时，在后台尝试向 PostgreSQL 发送 `CancelRequest`。
struct PgCancelOnDrop {
    token: CancelToken,
    use_tls: bool,
    trust_cert: bool,
    armed: bool,
}

impl PgCancelOnDrop {
    fn new(client: &Client, use_tls: bool, trust_cert: bool) -> Self {
        Self {
            token: client.cancel_token(),
            use_tls,
            trust_cert,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PgCancelOnDrop {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let token = self.token.clone();
        let use_tls = self.use_tls;
        let trust_cert = self.trust_cert;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let fut = async move {
                    if use_tls {
                        if let Ok(cfg) = build_rustls_config(trust_cert) {
                            let _ = token.cancel_query(MakeRustlsConnect::new(cfg)).await;
                        }
                    } else {
                        let _ = token.cancel_query(NoTls).await;
                    }
                };
                let _ = tokio::time::timeout(Duration::from_secs(3), fut).await;
            });
        }
    }
}

async fn connect_pg(conn: &DbConnectionInput) -> Result<(Client, bool), (&'static str, String)> {
    tool_common::run_connect_with_timeout(conn.timeout_secs, connect_pg_inner(conn)).await
}

async fn connect_pg_inner(
    conn: &DbConnectionInput,
) -> Result<(Client, bool), (&'static str, String)> {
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
            Ok((client, false))
        }
        TlsMode::Require => {
            let tls_cfg = build_rustls_config(conn.trust_server_certificate)?;
            let tls = MakeRustlsConnect::new(tls_cfg);
            let (client, connection) = cfg.connect(tls).await.map_err(|e| {
                (
                    "connect_failed",
                    format_pg_error("PostgreSQL TLS 连接失败", &e),
                )
            })?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok((client, true))
        }
        TlsMode::Prefer => {
            let tls_cfg = build_rustls_config(conn.trust_server_certificate)?;
            let tls = MakeRustlsConnect::new(tls_cfg);
            match cfg.connect(tls).await {
                Ok((client, connection)) => {
                    tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    Ok((client, true))
                }
                Err(_) => {
                    let (client, connection) = cfg.connect(NoTls).await.map_err(|e| {
                        ("connect_failed", format_pg_error("PostgreSQL 连接失败", &e))
                    })?;
                    tokio::spawn(async move {
                        let _ = connection.await;
                    });
                    Ok((client, false))
                }
            }
        }
    }
}

async fn apply_session_statement_timeout(
    client: &Client,
    timeout_secs: u64,
) -> Result<(), (&'static str, String)> {
    let timeout_ms = timeout_secs.clamp(1, 240).saturating_mul(1000);
    client
        .batch_execute(&format!("SET statement_timeout = {timeout_ms}"))
        .await
        .map_err(|e| ("query_failed", format_pg_error("设置语句超时失败", &e)))
}

fn try_get_col<'a, T: FromSql<'a>>(row: &'a Row, idx: usize) -> Result<T, (&'static str, String)> {
    row.try_get::<_, T>(idx).map_err(|e| {
        (
            "query_failed",
            format_pg_error("解析 PostgreSQL 列失败", &e),
        )
    })
}

pub async fn test_connection(
    conn: &DbConnectionInput,
    timeout_secs: u64,
) -> Result<Value, (&'static str, String)> {
    let (client, used_tls) = connect_pg(conn).await?;
    let mut cancel_guard = PgCancelOnDrop::new(&client, used_tls, conn.trust_server_certificate);
    apply_session_statement_timeout(&client, timeout_secs).await?;

    let row = client
        .query_one(
            "SELECT version() AS ver, current_database() AS db, current_user AS usr",
            &[],
        )
        .await
        .map_err(|e| {
            (
                "query_failed",
                format_pg_error("PostgreSQL 握手查询失败", &e),
            )
        })?;
    cancel_guard.disarm();

    let version: String = try_get_col(&row, 0)?;
    let database: String = try_get_col(&row, 1)?;
    let user: String = try_get_col(&row, 2)?;
    Ok(json!({
        "ok": true,
        "db_type": DbType::Postgres,
        "version": version,
        "database": database,
        "user": user,
    }))
}

pub async fn list_tables(
    input: &ListTablesInput,
    timeout_secs: u64,
) -> Result<Value, (&'static str, String)> {
    let (client, used_tls) = connect_pg(&input.conn).await?;
    let mut cancel_guard =
        PgCancelOnDrop::new(&client, used_tls, input.conn.trust_server_certificate);
    apply_session_statement_timeout(&client, timeout_secs).await?;

    let limit = input.limit.unwrap_or(200).clamp(1, 1000) as i64;
    let rows = match input
        .schema
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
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
    cancel_guard.disarm();

    let mut tables = Vec::with_capacity(rows.len());
    for r in &rows {
        let schema: String = try_get_col(r, 0)?;
        let name: String = try_get_col(r, 1)?;
        let table_type: String = try_get_col(r, 2)?;
        tables.push(json!({
            "schema": schema,
            "name": name,
            "type": table_type,
        }));
    }
    Ok(json!({
        "ok": true,
        "db_type": DbType::Postgres,
        "count": tables.len(),
        "tables": tables,
    }))
}

pub async fn describe_table(
    input: &DescribeTableInput,
    timeout_secs: u64,
) -> Result<Value, (&'static str, String)> {
    let (client, used_tls) = connect_pg(&input.conn).await?;
    let mut cancel_guard =
        PgCancelOnDrop::new(&client, used_tls, input.conn.trust_server_certificate);
    apply_session_statement_timeout(&client, timeout_secs).await?;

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
    cancel_guard.disarm();

    if rows.is_empty() {
        return Err((
            "not_found",
            format!("未找到表 {schema}.{table}（或当前账号无权限查看列定义）"),
        ));
    }

    let mut columns = Vec::with_capacity(rows.len());
    for r in &rows {
        let name: String = try_get_col(r, 0)?;
        let data_type: String = try_get_col(r, 1)?;
        let nullable_str: String = try_get_col(r, 2)?;
        let default_val: Option<String> = try_get_col(r, 3)?;
        columns.push(json!({
            "name": name,
            "data_type": data_type,
            "nullable": nullable_str == "YES",
            "default": default_val,
        }));
    }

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
    let (mut client, used_tls) = connect_pg(&input.conn).await?;
    let mut cancel_guard =
        PgCancelOnDrop::new(&client, used_tls, input.conn.trust_server_certificate);
    let max_rows = input.max_rows.unwrap_or(200).clamp(1, 1000);
    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(|e| ("query_failed", format_pg_error("开启只读事务失败", &e)))?;

    let timeout_ms = timeout_secs.clamp(1, 240).saturating_mul(1000);
    tx.batch_execute(&format!("SET LOCAL statement_timeout = {timeout_ms}"))
        .await
        .map_err(|e| ("query_failed", format_pg_error("设置查询超时失败", &e)))?;

    let stmt = tx
        .prepare(input.sql.trim())
        .await
        .map_err(|e| ("query_failed", format_pg_error("PostgreSQL 查询失败", &e)))?;
    let columns: Vec<String> = stmt.columns().iter().map(|c| c.name().to_owned()).collect();
    let mut acc = RowAccumulator::new(max_rows, &columns);

    {
        let stream = tx
            .query_raw(&stmt, std::iter::empty::<&(dyn ToSql + Sync)>())
            .await
            .map_err(|e| ("query_failed", format_pg_error("PostgreSQL 查询失败", &e)))?;
        tokio::pin!(stream);

        while let Some(row) = stream.try_next().await.map_err(|e| {
            (
                "query_failed",
                format_pg_error("读取 PostgreSQL 行失败", &e),
            )
        })? {
            let row_vals: Vec<Value> = (0..row.len())
                .map(|idx| pg_value_to_json(&row, idx))
                .collect();
            if !acc.push_row(row_vals) {
                break;
            }
        }
    }

    if !acc.truncated {
        cancel_guard.disarm();
        let _ = tx.commit().await;
    } else {
        // 提前截断时保留 cancel_guard 以便在后台取消服务端剩余流，不阻塞等待 tx.commit() 排空。
        drop(tx);
    }

    Ok(QueryOutput {
        ok: true,
        db_type: DbType::Postgres,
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
    let (client, used_tls) = connect_pg(conn).await?;
    let mut cancel_guard = PgCancelOnDrop::new(&client, used_tls, conn.trust_server_certificate);
    apply_session_statement_timeout(&client, timeout_secs).await?;

    let rows_affected = client
        .execute(sql.trim(), &[])
        .await
        .map_err(|e| ("execute_failed", format_pg_error("PostgreSQL 执行失败", &e)))?;
    cancel_guard.disarm();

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

/// 轻量 PostgreSQL `NUMERIC` 二进制协议解码器（无额外外部依赖）。
struct PgNumericText(String);

impl<'a> FromSql<'a> for PgNumericText {
    fn from_sql(_ty: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn StdError + Sync + Send>> {
        decode_pg_numeric_wire(raw)
            .map(Self)
            .map_err(|msg| -> Box<dyn StdError + Sync + Send> { msg.into() })
    }

    fn accepts(ty: &Type) -> bool {
        matches!(*ty, Type::NUMERIC)
    }
}

/// 按 PostgreSQL `numeric_send` 大端二进制线格式精准解码为十进制字符串。
fn decode_pg_numeric_wire(raw: &[u8]) -> Result<String, String> {
    const NUMERIC_POS: u16 = 0x0000;
    const NUMERIC_NEG: u16 = 0x4000;
    const NUMERIC_NAN: u16 = 0xC000;
    const NUMERIC_PINF: u16 = 0xD000;
    const NUMERIC_NINF: u16 = 0xF000;
    const MAX_DISPLAY_CHARS: usize = 8 * 1024;

    if raw.len() < 8 {
        return Err("PG NUMERIC 二进制头部长度不足 8 字节".to_owned());
    }
    let ndigits = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    let weight = i16::from_be_bytes([raw[2], raw[3]]);
    let sign = u16::from_be_bytes([raw[4], raw[5]]);
    let dscale = u16::from_be_bytes([raw[6], raw[7]]) as usize;

    match sign {
        NUMERIC_NAN => return Ok("NaN".to_owned()),
        NUMERIC_PINF => return Ok("Infinity".to_owned()),
        NUMERIC_NINF => return Ok("-Infinity".to_owned()),
        NUMERIC_POS | NUMERIC_NEG => {}
        other => return Err(format!("PG NUMERIC 未知符号位：0x{other:04x}")),
    }

    let expected_len = 8 + ndigits.saturating_mul(2);
    if raw.len() != expected_len {
        return Err(format!(
            "PG NUMERIC 数据长度不匹配：期望 {expected_len}，实际 {}",
            raw.len()
        ));
    }

    let mut digits = Vec::with_capacity(ndigits);
    for chunk in raw[8..].as_chunks::<2>().0 {
        let d = u16::from_be_bytes([chunk[0], chunk[1]]);
        if d >= 10_000 {
            return Err(format!("PG NUMERIC 非法万进制位：{d}"));
        }
        digits.push(d);
    }

    let mut out = String::new();
    if ndigits == 0 {
        out.push('0');
        if dscale > 0 {
            out.push('.');
            let frac_len = dscale.min(MAX_DISPLAY_CHARS);
            for _ in 0..frac_len {
                out.push('0');
            }
            if dscale > MAX_DISPLAY_CHARS {
                out.push_str("...(truncated)");
            }
        }
        return Ok(out);
    }

    if sign == NUMERIC_NEG {
        out.push('-');
    }

    // 整数部分：万进制权重 weight..=0
    if weight < 0 {
        out.push('0');
    } else {
        let int_groups = (weight as usize) + 1;
        for i in 0..int_groups {
            if out.len() > MAX_DISPLAY_CHARS {
                return Ok(truncate_utf8_text(&out, MAX_DISPLAY_CHARS));
            }
            let d = digits.get(i).copied().unwrap_or(0);
            if i == 0 {
                out.push_str(&d.to_string());
            } else {
                out.push_str(&format!("{d:04}"));
            }
        }
    }

    // 小数部分：精确输出 dscale 位十进制数字
    if dscale > 0 {
        out.push('.');
        let mut remaining = dscale;
        let mut pos: i32 = -1;
        while remaining > 0 {
            if out.len() > MAX_DISPLAY_CHARS {
                return Ok(truncate_utf8_text(&out, MAX_DISPLAY_CHARS));
            }
            let idx = i32::from(weight) - pos;
            let d = if idx >= 0 && (idx as usize) < digits.len() {
                digits[idx as usize]
            } else {
                0
            };
            let group = format!("{d:04}");
            let take = remaining.min(4);
            out.push_str(&group[..take]);
            remaining -= take;
            pos -= 1;
        }
    }

    Ok(out)
}

/// 轻量 PostgreSQL `INET` / `CIDR` 二进制协议解码器。
struct PgInetText(String);

impl<'a> FromSql<'a> for PgInetText {
    fn from_sql(_ty: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn StdError + Sync + Send>> {
        decode_pg_inet_wire(raw)
            .map(Self)
            .map_err(|msg| -> Box<dyn StdError + Sync + Send> { msg.into() })
    }

    fn accepts(ty: &Type) -> bool {
        matches!(*ty, Type::INET | Type::CIDR)
    }
}

fn decode_pg_inet_wire(raw: &[u8]) -> Result<String, String> {
    if raw.len() < 4 {
        return Err("PG INET/CIDR 头部长度不足".to_owned());
    }
    let family = raw[0];
    let bits = raw[1];
    let is_cidr = raw[2] != 0;
    let addr_len = raw[3] as usize;
    if raw.len() != 4 + addr_len {
        return Err("PG INET/CIDR 地址字节长度不匹配".to_owned());
    }
    let (ip, max_bits) = match (family, addr_len) {
        (2, 4) => {
            let octets: [u8; 4] = raw[4..8].try_into().map_err(|_| "IPv4 字节转换失败")?;
            (IpAddr::V4(Ipv4Addr::from(octets)), 32u8)
        }
        (3, 16) => {
            let octets: [u8; 16] = raw[4..20].try_into().map_err(|_| "IPv6 字节转换失败")?;
            (IpAddr::V6(Ipv6Addr::from(octets)), 128u8)
        }
        _ => {
            return Err(format!(
                "PG INET/CIDR 未知地址族 family={family} len={addr_len}"
            ));
        }
    };
    if is_cidr || bits != max_bits {
        Ok(format!("{ip}/{bits}"))
    } else {
        Ok(ip.to_string())
    }
}

/// 兜底探测未知类型是否非 NULL，防止未支持二进制类型被静默显示为 `null`。
struct PgAnyFallback(usize);

impl<'a> FromSql<'a> for PgAnyFallback {
    fn from_sql(_ty: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn StdError + Sync + Send>> {
        Ok(Self(raw.len()))
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }
}

fn pg_array_to_json<T, F>(row: &Row, idx: usize, map_fn: F) -> Value
where
    T: for<'a> FromSql<'a>,
    F: Fn(T) -> Value,
{
    match row.try_get::<_, Option<Vec<Option<T>>>>(idx) {
        Ok(Some(items)) => {
            let arr: Vec<Value> = items
                .into_iter()
                .map(|item| item.map_or(Value::Null, &map_fn))
                .collect();
            bound_json_cell(Value::Array(arr))
        }
        Ok(None) => Value::Null,
        Err(_) => Value::String(format!(
            "<unsupported type: {}>",
            row.columns()[idx].type_().name()
        )),
    }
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
        Type::OID => row
            .try_get::<_, Option<u32>>(idx)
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
        Type::NUMERIC => match row.try_get::<_, Option<PgNumericText>>(idx) {
            Ok(Some(v)) => truncate_cell_string(&v.0),
            Ok(None) => Value::Null,
            Err(_) => Value::String("<unsupported type: numeric>".to_owned()),
        },
        Type::UUID => row
            .try_get::<_, Option<Uuid>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |v| Value::String(v.to_string())),
        Type::INET | Type::CIDR => match row.try_get::<_, Option<PgInetText>>(idx) {
            Ok(Some(v)) => Value::String(v.0),
            Ok(None) => Value::Null,
            Err(_) => Value::String(format!("<unsupported type: {}>", ty.name())),
        },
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
            .map_or(Value::Null, bound_json_cell),
        Type::BYTEA => row
            .try_get::<_, Option<Vec<u8>>>(idx)
            .ok()
            .flatten()
            .map_or(Value::Null, |bytes| format_blob_summary(&bytes)),
        Type::TEXT_ARRAY | Type::VARCHAR_ARRAY | Type::BPCHAR_ARRAY | Type::NAME_ARRAY => {
            pg_array_to_json::<String, _>(row, idx, |s| truncate_cell_string(&s))
        }
        Type::BOOL_ARRAY => pg_array_to_json::<bool, _>(row, idx, Value::Bool),
        Type::INT2_ARRAY => pg_array_to_json::<i16, _>(row, idx, |v| json!(v)),
        Type::INT4_ARRAY => pg_array_to_json::<i32, _>(row, idx, |v| json!(v)),
        Type::INT8_ARRAY => pg_array_to_json::<i64, _>(row, idx, |v| json!(v)),
        Type::FLOAT4_ARRAY => pg_array_to_json::<f32, _>(row, idx, |v| json!(v)),
        Type::FLOAT8_ARRAY => pg_array_to_json::<f64, _>(row, idx, |v| json!(v)),
        Type::UUID_ARRAY => pg_array_to_json::<Uuid, _>(row, idx, |v| Value::String(v.to_string())),
        _ => match row.try_get::<_, Option<String>>(idx) {
            Ok(Some(s)) => truncate_cell_string(&s),
            Ok(None) => Value::Null,
            Err(_) => match row.try_get::<_, Option<PgAnyFallback>>(idx) {
                Ok(None) => Value::Null,
                Ok(Some(PgAnyFallback(len))) => {
                    Value::String(format!("<unsupported type: {} ({len} bytes)>", ty.name()))
                }
                Err(_) => Value::String(format!("<unsupported type: {}>", ty.name())),
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_pg_numeric(weight: i16, sign: u16, dscale: u16, digits: &[u16]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8 + digits.len() * 2);
        buf.extend_from_slice(&(digits.len() as u16).to_be_bytes());
        buf.extend_from_slice(&weight.to_be_bytes());
        buf.extend_from_slice(&sign.to_be_bytes());
        buf.extend_from_slice(&dscale.to_be_bytes());
        for &d in digits {
            buf.extend_from_slice(&d.to_be_bytes());
        }
        buf
    }

    #[test]
    fn decodes_pg_numeric_wire_format_accurately() {
        // 123456.78
        assert_eq!(
            decode_pg_numeric_wire(&encode_pg_numeric(1, 0x0000, 2, &[12, 3456, 7800])).unwrap(),
            "123456.78"
        );
        // -0.05
        assert_eq!(
            decode_pg_numeric_wire(&encode_pg_numeric(-1, 0x4000, 2, &[500])).unwrap(),
            "-0.05"
        );
        // 0.000005
        assert_eq!(
            decode_pg_numeric_wire(&encode_pg_numeric(-2, 0x0000, 6, &[500])).unwrap(),
            "0.000005"
        );
        // 100000000
        assert_eq!(
            decode_pg_numeric_wire(&encode_pg_numeric(2, 0x0000, 0, &[1])).unwrap(),
            "100000000"
        );
        // 1.50000
        assert_eq!(
            decode_pg_numeric_wire(&encode_pg_numeric(0, 0x0000, 5, &[1, 5000])).unwrap(),
            "1.50000"
        );
        // 0 and 0.00
        assert_eq!(
            decode_pg_numeric_wire(&encode_pg_numeric(0, 0x0000, 0, &[])).unwrap(),
            "0"
        );
        assert_eq!(
            decode_pg_numeric_wire(&encode_pg_numeric(0, 0x0000, 2, &[])).unwrap(),
            "0.00"
        );
        // Special values
        assert_eq!(
            decode_pg_numeric_wire(&encode_pg_numeric(0, 0xC000, 0, &[])).unwrap(),
            "NaN"
        );
        assert_eq!(
            decode_pg_numeric_wire(&encode_pg_numeric(0, 0xD000, 0, &[])).unwrap(),
            "Infinity"
        );
        assert_eq!(
            decode_pg_numeric_wire(&encode_pg_numeric(0, 0xF000, 0, &[])).unwrap(),
            "-Infinity"
        );
        // Invalid digit >= 10000
        assert!(decode_pg_numeric_wire(&encode_pg_numeric(0, 0x0000, 0, &[10000])).is_err());
    }

    #[test]
    fn decodes_pg_inet_wire_format() {
        assert_eq!(
            decode_pg_inet_wire(&[2, 32, 0, 4, 198, 51, 100, 1]).unwrap(),
            "198.51.100.1"
        );
        assert_eq!(
            decode_pg_inet_wire(&[2, 24, 1, 4, 192, 0, 2, 0]).unwrap(),
            "192.0.2.0/24"
        );
        let mut v6 = vec![3, 128, 0, 16];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        assert_eq!(decode_pg_inet_wire(&v6).unwrap(), "::1");
    }
}
