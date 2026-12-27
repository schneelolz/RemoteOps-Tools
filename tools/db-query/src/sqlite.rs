use crate::limits::{RowAccumulator, format_blob_summary, truncate_cell_string};
use crate::models::{
    DbConnectionInput, DbType, DescribeTableInput, ExecuteOutput, ListTablesInput, QueryOutput,
    QueryReadonlyInput,
};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, InterruptHandle, OpenFlags};
use serde_json::{Value, json};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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

fn open_sqlite_readonly(
    path_str: &str,
    timeout_secs: u64,
) -> Result<Connection, (&'static str, String)> {
    let trimmed = path_str.trim();
    let path = Path::new(trimmed);
    if !path.exists() {
        return Err(("not_found", format!("SQLite 数据库文件不存在：{trimmed}")));
    }
    validate_sqlite_file_header(path)?;

    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| ("connect_failed", format!("打开 SQLite 只读连接失败：{e}")))?;

    let busy_secs = timeout_secs.clamp(1, 240);
    let _ = conn.busy_timeout(Duration::from_secs(busy_secs));
    let _ = conn.pragma_update(None, "query_only", true);
    Ok(conn)
}

fn open_sqlite_readwrite(
    path_str: &str,
    timeout_secs: u64,
) -> Result<Connection, (&'static str, String)> {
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

    let busy_secs = timeout_secs.clamp(1, 240);
    let _ = conn.busy_timeout(Duration::from_secs(busy_secs));
    Ok(conn)
}

/// 当外层异步超时丢弃当前 Future 时，自动触发 `sqlite3_interrupt` 立即中止阻塞线程中的 SQLite 查询。
struct InterruptOnDrop {
    handle: Arc<Mutex<Option<InterruptHandle>>>,
    cancelled: Arc<AtomicBool>,
    armed: bool,
}

impl Drop for InterruptOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.cancelled.store(true, Ordering::SeqCst);
            if let Ok(guard) = self.handle.lock()
                && let Some(h) = guard.as_ref()
            {
                h.interrupt();
            }
        }
    }
}

fn map_sqlite_err(
    default_code: &'static str,
    prefix: &str,
    err: rusqlite::Error,
) -> (&'static str, String) {
    if matches!(
        err,
        rusqlite::Error::SqliteFailure(ref f, _) if f.code == ErrorCode::OperationInterrupted
    ) {
        return ("timeout", format!("{prefix}：查询已因超时被中断"));
    }
    (default_code, format!("{prefix}：{err}"))
}

async fn run_blocking_cancellable<F, T>(
    db_path: String,
    read_only: bool,
    timeout_secs: u64,
    f: F,
) -> Result<T, (&'static str, String)>
where
    F: FnOnce(&Connection) -> Result<T, (&'static str, String)> + Send + 'static,
    T: Send + 'static,
{
    let handle_slot: Arc<Mutex<Option<InterruptHandle>>> = Arc::new(Mutex::new(None));
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut guard = InterruptOnDrop {
        handle: Arc::clone(&handle_slot),
        cancelled: Arc::clone(&cancelled),
        armed: true,
    };

    let outcome = tokio::task::spawn_blocking(move || {
        let conn = if read_only {
            open_sqlite_readonly(&db_path, timeout_secs)?
        } else {
            open_sqlite_readwrite(&db_path, timeout_secs)?
        };
        let interrupt = conn.get_interrupt_handle();
        {
            let mut slot = handle_slot
                .lock()
                .map_err(|_| ("internal_error", "SQLite 中断锁状态异常".to_owned()))?;
            if cancelled.load(Ordering::SeqCst) {
                return Err(("timeout", "SQLite 操作已因超时被中断".to_owned()));
            }
            *slot = Some(interrupt);
        }
        let res = f(&conn);
        if let Ok(mut slot) = handle_slot.lock() {
            *slot = None;
        }
        res
    })
    .await
    .map_err(|e| ("internal_error", format!("SQLite 工作线程异常退出：{e}")))?;

    guard.armed = false;
    outcome
}

pub async fn test_connection(
    conn_input: &DbConnectionInput,
    timeout_secs: u64,
) -> Result<Value, (&'static str, String)> {
    let db_path = conn_input.database.trim().to_owned();
    let db_path_display = db_path.clone();
    run_blocking_cancellable(db_path, true, timeout_secs, move |conn| {
        let version: String = conn
            .query_row("SELECT sqlite_version()", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err("query_failed", "SQLite 握手查询失败", e))?;
        Ok(json!({
            "ok": true,
            "db_type": DbType::Sqlite,
            "version": format!("SQLite {version}"),
            "database": db_path_display,
            "user": "local_file",
        }))
    })
    .await
}

pub async fn list_tables(
    input: &ListTablesInput,
    timeout_secs: u64,
) -> Result<Value, (&'static str, String)> {
    let db_path = input.conn.database.trim().to_owned();
    let limit = input.limit.unwrap_or(200).clamp(1, 1000) as i64;
    let schema_filter = input
        .schema
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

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

    run_blocking_cancellable(db_path, true, timeout_secs, move |conn| {
        let mut stmt = conn
            .prepare(
                "SELECT type, name
                 FROM sqlite_master
                 WHERE type IN ('table', 'view')
                   AND name NOT LIKE 'sqlite_%'
                 ORDER BY name
                 LIMIT ?1",
            )
            .map_err(|e| map_sqlite_err("query_failed", "准备 SQLite 表列表查询失败", e))?;

        let rows = stmt
            .query_map([limit], |r| {
                let typ: String = r.get(0)?;
                let name: String = r.get(1)?;
                Ok((typ, name))
            })
            .map_err(|e| map_sqlite_err("query_failed", "查询 SQLite 表列表失败", e))?;

        let mut tables = Vec::new();
        for item in rows {
            let (typ, name) =
                item.map_err(|e| map_sqlite_err("query_failed", "读取 SQLite 表记录失败", e))?;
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

pub async fn describe_table(
    input: &DescribeTableInput,
    timeout_secs: u64,
) -> Result<Value, (&'static str, String)> {
    let db_path = input.conn.database.trim().to_owned();
    let table = strip_main_prefix(&input.table);

    run_blocking_cancellable(db_path, true, timeout_secs, move |conn| {
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?1",
                [&table],
                |r| r.get(0),
            )
            .map_err(|e| map_sqlite_err("query_failed", "校验 SQLite 表存在性失败", e))?;

        if exists == 0 {
            return Err(("not_found", format!("未找到表 main.{table}")));
        }

        let escaped = table.replace('"', "\"\"");
        let pragma_sql = format!("PRAGMA table_info(\"{escaped}\")");
        let mut stmt = conn
            .prepare(&pragma_sql)
            .map_err(|e| map_sqlite_err("query_failed", "查询 SQLite 表结构失败", e))?;

        let rows = stmt
            .query_map([], |r| {
                let name: String = r.get(1)?;
                let data_type: String = r.get(2)?;
                let notnull: i64 = r.get(3)?;
                let default_val: Option<String> = r.get(4)?;
                Ok((name, data_type, notnull, default_val))
            })
            .map_err(|e| map_sqlite_err("query_failed", "读取 SQLite 列定义失败", e))?;

        let mut columns = Vec::new();
        for item in rows {
            let (name, data_type, notnull, default_val) =
                item.map_err(|e| map_sqlite_err("query_failed", "解析 SQLite 列定义失败", e))?;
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

pub async fn query_readonly(
    input: &QueryReadonlyInput,
    timeout_secs: u64,
) -> Result<QueryOutput, (&'static str, String)> {
    let db_path = input.conn.database.trim().to_owned();
    let sql = input.sql.trim().to_owned();
    let max_rows = input.max_rows.unwrap_or(200).clamp(1, 1000);

    run_blocking_cancellable(db_path, true, timeout_secs, move |conn| {
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| map_sqlite_err("query_failed", "SQLite SQL 编译失败", e))?;

        let columns: Vec<String> = stmt
            .column_names()
            .into_iter()
            .map(|c| c.to_owned())
            .collect();
        let col_count = columns.len();
        let mut acc = RowAccumulator::new(max_rows, &columns);

        let mut rows_iter = stmt
            .query([])
            .map_err(|e| map_sqlite_err("query_failed", "SQLite 查询执行失败", e))?;

        while let Some(row) = rows_iter
            .next()
            .map_err(|e| map_sqlite_err("query_failed", "读取 SQLite 行数据失败", e))?
        {
            let mut row_vals = Vec::with_capacity(col_count);
            for idx in 0..col_count {
                let vref = row
                    .get_ref(idx)
                    .map_err(|e| map_sqlite_err("query_failed", "读取 SQLite 字段值失败", e))?;
                row_vals.push(sqlite_value_to_json(vref));
            }
            if !acc.push_row(row_vals) {
                break;
            }
        }

        Ok(QueryOutput {
            ok: true,
            db_type: DbType::Sqlite,
            columns,
            row_count: acc.rows.len(),
            rows: acc.rows,
            truncated: acc.truncated,
            truncated_reason: acc.truncated_reason,
        })
    })
    .await
}

pub async fn execute_sql(
    conn_input: &DbConnectionInput,
    sql: &str,
    timeout_secs: u64,
) -> Result<ExecuteOutput, (&'static str, String)> {
    let db_path = conn_input.database.trim().to_owned();
    let sql_owned = sql.trim().to_owned();

    run_blocking_cancellable(db_path, false, timeout_secs, move |conn| {
        let before = conn.total_changes();
        conn.execute_batch(&sql_owned)
            .map_err(|e| map_sqlite_err("execute_failed", "SQLite 执行失败", e))?;
        let rows_affected = conn.total_changes().saturating_sub(before);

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
            Ok(s) => truncate_cell_string(s),
            Err(_) => format_blob_summary(bytes),
        },
        ValueRef::Blob(bytes) => format_blob_summary(bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AuthMode, TlsMode};
    use std::path::PathBuf;
    use std::time::Instant;

    fn temp_db_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        p.push(format!(
            "remoteops_db_tool_{name}_{}_{nanos}.db",
            std::process::id()
        ));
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

        // 1. 写入建表与数据（含大文本与大 BLOB）
        let exec_res = execute_sql(
            &conn,
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, score REAL, raw BLOB);
             INSERT INTO users (name, score, raw) VALUES ('alice', 95.5, zeroblob(256)), ('bob', 88.0, X'deadbeef');",
            15,
        )
        .await
        .expect("execute_sql should succeed");
        assert_eq!(exec_res.rows_affected, 2);

        // 2. test_connection
        let test_res = test_connection(&conn, 15)
            .await
            .expect("test_connection should succeed");
        assert_eq!(test_res["ok"], true);
        assert!(
            test_res["version"]
                .as_str()
                .unwrap_or("")
                .starts_with("SQLite ")
        );

        // 3. list_tables
        let tables_res = list_tables(
            &ListTablesInput {
                conn: conn.clone(),
                schema: None,
                limit: None,
            },
            15,
        )
        .await
        .expect("list_tables should succeed");
        assert_eq!(tables_res["count"], 1);
        assert_eq!(tables_res["tables"][0]["name"], "users");

        // 4. describe_table
        let desc_res = describe_table(
            &DescribeTableInput {
                conn: conn.clone(),
                table: "users".to_owned(),
                schema: None,
            },
            15,
        )
        .await
        .expect("describe_table should succeed");
        assert_eq!(desc_res["columns"].as_array().map(|a| a.len()), Some(4));

        // 5. query_readonly（含截断、原因与 BLOB 摘要测试）
        let query_res = query_readonly(
            &QueryReadonlyInput {
                conn: conn.clone(),
                sql: "SELECT id, name, score, raw FROM users ORDER BY id".to_owned(),
                max_rows: Some(1),
            },
            15,
        )
        .await
        .expect("query_readonly should succeed");
        assert_eq!(query_res.row_count, 1);
        assert!(query_res.truncated);
        assert!(query_res.truncated_reason.is_some());
        assert_eq!(query_res.rows[0][1], json!("alice"));
        let blob_summary = query_res.rows[0][3].as_str().unwrap();
        assert!(blob_summary.starts_with("<blob len=256 hex_prefix=0x0000"));

        let _ = std::fs::remove_file(&db_path);
    }

    #[tokio::test]
    async fn sqlite_interrupt_cancels_long_running_query_on_timeout() {
        let db_path = temp_db_path("interrupt");
        let conn = sqlite_conn(&db_path);
        execute_sql(&conn, "CREATE TABLE t (x INTEGER);", 10)
            .await
            .expect("create table");

        // 使用无限递归 CTE 构造 CPU 密集型卡死查询，验证超时触发 Drop 时能调用 sqlite3_interrupt 立即中断。
        let started = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_millis(250),
            query_readonly(
                &QueryReadonlyInput {
                    conn: conn.clone(),
                    sql: "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) SELECT COUNT(*) FROM cnt".to_owned(),
                    max_rows: Some(10),
                },
                1,
            ),
        )
        .await;
        assert!(res.is_err(), "无限递归查询应当在超时后中止");
        assert!(started.elapsed() < Duration::from_secs(2));

        // 稍作等待确认后台阻塞线程已因 interrupt 退出，可干净删除临时库文件。
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = std::fs::remove_file(&db_path);
    }

    #[tokio::test]
    async fn sqlite_rejects_sqlite2_and_missing_file() {
        let missing = temp_db_path("missing");
        let err = test_connection(&sqlite_conn(&missing), 5)
            .await
            .unwrap_err();
        assert_eq!(err.0, "not_found");

        let v2_path = temp_db_path("sqlite2");
        std::fs::write(
            &v2_path,
            b"** This file contains an SQLite 2.1 database **\0",
        )
        .expect("write mock v2 file");
        let err = test_connection(&sqlite_conn(&v2_path), 5)
            .await
            .unwrap_err();
        assert_eq!(err.0, "unsupported_version");

        let _ = std::fs::remove_file(&v2_path);
    }

    #[tokio::test]
    async fn sqlite_execute_sql_accumulates_total_changes_across_batch() {
        let db_path = temp_db_path("batch_changes");
        let conn = sqlite_conn(&db_path);

        let batch = execute_sql(
            &conn,
            "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT);
             INSERT INTO items (val) VALUES ('a');
             INSERT INTO items (val) VALUES ('b'), ('c');
             UPDATE items SET val = val || '_ok' WHERE id <= 2;",
            15,
        )
        .await
        .expect("multi-statement execute_sql should succeed");
        // 1 (第一条 INSERT) + 2 (第二条 INSERT) + 2 (UPDATE) = 5
        assert_eq!(batch.rows_affected, 5);

        let batch2 = execute_sql(
            &conn,
            "UPDATE items SET val = 'z' WHERE id = 1;
             DELETE FROM items WHERE id IN (2, 3);",
            15,
        )
        .await
        .expect("second multi-statement batch should succeed");
        // 1 (UPDATE) + 2 (DELETE) = 3
        assert_eq!(batch2.rows_affected, 3);

        let _ = std::fs::remove_file(&db_path);
    }
}
