use crate::models::{
    DbConnectionInput, DbType, DescribeTableInput, ExecuteOutput, ListTablesInput, QueryOutput,
    QueryReadonlyInput,
};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

const SQLITE3_HEADER: &[u8] = b"SQLite format 3\0";
const SQLITE2_PREFIX: &[u8] = b"** This file contains an SQLite 2";

fn validate_sqlite_file_header(path: &Path) -> Result<(), (&'static str, String)> {
    let meta = std::fs::metadata(path).map_err(|e| {
        (
            "not_found",
            format!("无法读取 SQLite 文件 {}：{e}", path.display()),
        )
    })?;
    if meta.is_dir() {
        return Err((
            "invalid_input",
            format!("指定路径是目录而非数据库文件：{}", path.display()),
        ));
    }
    if meta.len() == 0 {
        return Ok(());
    }

    let mut file = File::open(path).map_err(|e| {
        (
            "connect_failed",
            format!("打开 SQLite 文件失败 {}：{e}", path.display()),
        )
    })?;
    let mut header = [0u8; 48];
    let n = file.read(&mut header).map_err(|e| {
        (
            "connect_failed",
            format!("读取 SQLite 文件头失败 {}：{e}", path.display()),
        )
    })?;
    let slice = &header[..n];

    if slice.starts_with(SQLITE2_PREFIX) {
        return Err((
            "unsupported_version",
            "检测到 SQLite 2.x 极早期格式文件，当前工具仅支持 SQLite 3.x；请先转换格式后再排查"
                .to_owned(),
        ));
    }
    if n >= SQLITE3_HEADER.len() && !slice.starts_with(SQLITE3_HEADER) {
        return Err((
            "invalid_database",
            "文件头不是标准 SQLite 3 格式（可能为 SQLCipher 等加密库或非 SQLite 文件）".to_owned(),
        ));
    }
    Ok(())
}

fn open_sqlite_readonly(path_str: &str) -> Result<Connection, (&'static str, String)> {
    let trimmed = path_str.trim();
    let path = Path::new(trimmed);
    if !path.exists() {
        return Err((
            "not_found",
            format!("SQLite 数据库文件不存在：{trimmed}"),
        ));
    }
    validate_sqlite_file_header(path)?;

    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| ("connect_failed", format!("打开 SQLite 只读连接失败：{e}")))?;

    let _ = conn.busy_timeout(Duration::from_secs(5));
    let _ = conn.pragma_update(None, "query_only", true);
    Ok(conn)
}

fn open_sqlite_readwrite(path_str: &str) -> Result<Connection, (&'static str, String)> {
    let trimmed = path_str.trim();
    let path = Path::new(trimmed);
    if path.exists() {
        validate_sqlite_file_header(path)?;
    }

    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| ("connect_failed", format!("打开 SQLite 读写连接失败：{e}")))?;

    let _ = conn.busy_timeout(Duration::from_secs(5));
    Ok(conn)
}

async fn run_blocking<F, T>(f: F) -> Result<T, (&'static str, String)>
where
    F: FnOnce() -> Result<T, (&'static str, String)> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ("internal_error", format!("SQLite 工作线程异常退出：{e}")))?
}

pub async fn test_connection(conn_input: &DbConnectionInput) -> Result<Value, (&'static str, String)> {
    let db_path = conn_input.database.trim().to_owned();
    run_blocking(move || {
        let conn = open_sqlite_readonly(&db_path)?;
        let version: String = conn
            .query_row("SELECT sqlite_version()", [], |r| r.get(0))
            .map_err(|e| ("query_failed", format!("SQLite 握手查询失败：{e}")))?;
        Ok(json!({
            "ok": true,
            "db_type": DbType::Sqlite,
            "version": format!("SQLite {version}"),
            "database": db_path,
            "user": "local_file",
        }))
    })
    .await
}

pub async fn list_tables(input: &ListTablesInput) -> Result<Value, (&'static str, String)> {
    let db_path = input.conn.database.trim().to_owned();
    let limit = input.limit.unwrap_or(200).clamp(1, 1000) as i64;
    let schema_filter = input
        .schema
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    run_blocking(move || {
        if let Some(s) = &schema_filter
            && !s.eq_ignore_ascii_case("main")
        {
            return Ok(json!({
                "ok": true,
                "db_type": DbType::Sqlite,
                "count": 0,
                "tables": [],
            }));
        }

        let conn = open_sqlite_readonly(&db_path)?;
        let mut stmt = conn
            .prepare(
                "SELECT type, name
                 FROM sqlite_master
                 WHERE type IN ('table', 'view')
                   AND name NOT LIKE 'sqlite_%'
                 ORDER BY name
                 LIMIT ?1",
            )
            .map_err(|e| ("query_failed", format!("准备 SQLite 表列表查询失败：{e}")))?;

        let rows = stmt
            .query_map([limit], |r| {
                let typ: String = r.get(0)?;
                let name: String = r.get(1)?;
                Ok((typ, name))
            })
            .map_err(|e| ("query_failed", format!("查询 SQLite 表列表失败：{e}")))?;

        let mut tables = Vec::new();
        for item in rows {
            let (typ, name) =
                item.map_err(|e| ("query_failed", format!("读取 SQLite 表记录失败：{e}")))?;
            let mapped_type = if typ.eq_ignore_ascii_case("view") {
                "VIEW"
            } else {
                "BASE TABLE"
            };
            tables.push(json!({
                "schema": "main",
                "name": name,
                "type": mapped_type,
            }));
        }

        Ok(json!({
            "ok": true,
            "db_type": DbType::Sqlite,
            "count": tables.len(),
            "tables": tables,
        }))
    })
    .await
}

pub async fn describe_table(input: &DescribeTableInput) -> Result<Value, (&'static str, String)> {
    let db_path = input.conn.database.trim().to_owned();
    let table = strip_main_prefix(&input.table);

    run_blocking(move || {
        let conn = open_sqlite_readonly(&db_path)?;
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?1",
                [&table],
                |r| r.get(0),
            )
            .map_err(|e| ("query_failed", format!("校验 SQLite 表存在性失败：{e}")))?;

        if exists == 0 {
            return Err(("not_found", format!("未找到表 main.{table}")));
        }

        let escaped = table.replace('"', "\"\"");
        let pragma_sql = format!("PRAGMA table_info(\"{escaped}\")");
        let mut stmt = conn
            .prepare(&pragma_sql)
            .map_err(|e| ("query_failed", format!("查询 SQLite 表结构失败：{e}")))?;

        let rows = stmt
            .query_map([], |r| {
                let name: String = r.get(1)?;
                let data_type: String = r.get(2)?;
                let notnull: i64 = r.get(3)?;
                let default_val: Option<String> = r.get(4)?;
                Ok((name, data_type, notnull, default_val))
            })
            .map_err(|e| ("query_failed", format!("读取 SQLite 列定义失败：{e}")))?;

        let mut columns = Vec::new();
        for item in rows {
            let (name, data_type, notnull, default_val) =
                item.map_err(|e| ("query_failed", format!("解析 SQLite 列定义失败：{e}")))?;
            columns.push(json!({
                "name": name,
                "data_type": if data_type.is_empty() { "ANY" } else { data_type.as_str() },
                "nullable": notnull == 0,
                "default": default_val,
            }));
        }

        Ok(json!({
            "ok": true,
            "db_type": DbType::Sqlite,
            "schema": "main",
            "table": table,
            "columns": columns,
        }))
    })
    .await
}

pub async fn query_readonly(input: &QueryReadonlyInput) -> Result<QueryOutput, (&'static str, String)> {
    let db_path = input.conn.database.trim().to_owned();
    let sql = input.sql.trim().to_owned();
    let max_rows = input.max_rows.unwrap_or(200).clamp(1, 1000);

    run_blocking(move || {
        let conn = open_sqlite_readonly(&db_path)?;
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| ("query_failed", format!("SQLite SQL 编译失败：{e}")))?;

        let columns: Vec<String> = stmt
            .column_names()
            .into_iter()
            .map(|c| c.to_owned())
            .collect();
        let col_count = columns.len();

        let mut rows_iter = stmt
            .query([])
            .map_err(|e| ("query_failed", format!("SQLite 查询执行失败：{e}")))?;

        let mut rows = Vec::new();
        let mut truncated = false;
        while let Some(row) = rows_iter
            .next()
            .map_err(|e| ("query_failed", format!("读取 SQLite 行数据失败：{e}")))?
        {
            if rows.len() >= max_rows {
                truncated = true;
                break;
            }
            let mut row_vals = Vec::with_capacity(col_count);
            for idx in 0..col_count {
                let vref = row
                    .get_ref(idx)
                    .map_err(|e| ("query_failed", format!("读取 SQLite 字段值失败：{e}")))?;
                row_vals.push(sqlite_value_to_json(vref));
            }
            rows.push(row_vals);
        }

        Ok(QueryOutput {
            ok: true,
            db_type: DbType::Sqlite,
            columns,
            row_count: rows.len(),
            rows,
            truncated,
        })
    })
    .await
}

pub async fn execute_sql(
    conn_input: &DbConnectionInput,
    sql: &str,
) -> Result<ExecuteOutput, (&'static str, String)> {
    let db_path = conn_input.database.trim().to_owned();
    let sql_owned = sql.trim().to_owned();

    run_blocking(move || {
        let conn = open_sqlite_readwrite(&db_path)?;
        conn.execute_batch(&sql_owned)
            .map_err(|e| ("execute_failed", format!("SQLite 执行失败：{e}")))?;
        let rows_affected = conn.changes();

        Ok(ExecuteOutput {
            ok: true,
            db_type: DbType::Sqlite,
            rows_affected,
        })
    })
    .await
}

fn strip_main_prefix(raw_table: &str) -> String {
    let trimmed = raw_table.trim().trim_matches('"').trim_matches('`');
    if let Some((s, t)) = trimmed.split_once('.')
        && s.trim().trim_matches('"').eq_ignore_ascii_case("main")
    {
        return t.trim().trim_matches('"').trim_matches('`').to_owned();
    }
    trimmed.to_owned()
}

fn sqlite_value_to_json(val: ValueRef<'_>) -> Value {
    match val {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(bytes) => match std::str::from_utf8(bytes) {
            Ok(s) => Value::String(s.to_owned()),
            Err(_) => {
                let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                Value::String(format!("0x{hex}"))
            }
        },
        ValueRef::Blob(bytes) => {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            Value::String(format!("0x{hex}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AuthMode, TlsMode};
    use std::path::PathBuf;

    fn temp_db_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        p.push(format!("remoteops_db_tool_{name}_{nanos}.db"));
        p
    }

    fn sqlite_conn(path: &Path) -> DbConnectionInput {
        DbConnectionInput {
            db_type: DbType::Sqlite,
            host: String::new(),
            port: None,
            database: path.to_string_lossy().into_owned(),
            auth_mode: AuthMode::Password,
            username: String::new(),
            password: String::new(),
            tls_mode: TlsMode::Disable,
            trust_server_certificate: true,
            timeout_secs: None,
        }
    }

    #[tokio::test]
    async fn sqlite_full_lifecycle_and_readonly_protection() {
        let db_path = temp_db_path("lifecycle");
        let conn = sqlite_conn(&db_path);

        // 1. 写入建表与数据
        let exec_res = execute_sql(
            &conn,
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, score REAL);
             INSERT INTO users (name, score) VALUES ('alice', 95.5), ('bob', 88.0);",
        )
        .await
        .expect("execute_sql should succeed");
        assert_eq!(exec_res.rows_affected, 2);

        // 2. test_connection
        let test_res = test_connection(&conn).await.expect("test_connection should succeed");
        assert_eq!(test_res["ok"], true);
        assert!(test_res["version"].as_str().unwrap_or("").starts_with("SQLite "));

        // 3. list_tables
        let tables_res = list_tables(&ListTablesInput {
            conn: conn.clone(),
            schema: None,
            limit: None,
        })
        .await
        .expect("list_tables should succeed");
        assert_eq!(tables_res["count"], 1);
        assert_eq!(tables_res["tables"][0]["name"], "users");

        // 4. describe_table
        let desc_res = describe_table(&DescribeTableInput {
            conn: conn.clone(),
            table: "users".to_owned(),
            schema: None,
        })
        .await
        .expect("describe_table should succeed");
        assert_eq!(desc_res["columns"].as_array().map(|a| a.len()), Some(3));

        // 5. query_readonly（含截断测试）
        let query_res = query_readonly(&QueryReadonlyInput {
            conn: conn.clone(),
            sql: "SELECT id, name, score FROM users ORDER BY id".to_owned(),
            max_rows: Some(1),
        })
        .await
        .expect("query_readonly should succeed");
        assert_eq!(query_res.row_count, 1);
        assert!(query_res.truncated);
        assert_eq!(query_res.rows[0][1], json!("alice"));

        let _ = std::fs::remove_file(&db_path);
    }

    #[tokio::test]
    async fn sqlite_rejects_sqlite2_and_missing_file() {
        let missing = temp_db_path("missing");
        let err = test_connection(&sqlite_conn(&missing)).await.unwrap_err();
        assert_eq!(err.0, "not_found");

        let v2_path = temp_db_path("sqlite2");
        std::fs::write(&v2_path, b"** This file contains an SQLite 2.1 database **\0")
            .expect("write mock v2 file");
        let err = test_connection(&sqlite_conn(&v2_path)).await.unwrap_err();
        assert_eq!(err.0, "unsupported_version");

        let _ = std::fs::remove_file(&v2_path);
    }
}
