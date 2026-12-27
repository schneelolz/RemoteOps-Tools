use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use zeroize::Zeroize;

/// Database engine type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DbType {
    /// PostgreSQL
    Postgres,
    /// Microsoft SQL Server
    Sqlserver,
    /// MySQL / MariaDB
    Mysql,
    /// SQLite (local database file)
    Sqlite,
}

/// TLS connection mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    /// Disable TLS (default; suitable for local or trusted LAN plaintext ports)
    #[default]
    Disable,
    /// Prefer TLS and fall back to plaintext if unsupported by server
    Prefer,
    /// Require TLS encryption
    Require,
}

/// Authentication mode (mainly for SQL Server; PostgreSQL/MySQL use password auth).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// Username/password authentication (default)
    #[default]
    Password,
    /// Windows Integrated Authentication using current process identity (Windows SQL Server only)
    WindowsIntegrated,
    /// Explicit Windows domain/local credentials (Windows SQL Server only)
    Windows,
}

/// Shared database connection parameters (held in memory only and zeroized on drop).
#[derive(Clone, Deserialize, JsonSchema)]
pub struct DbConnectionInput {
    /// Database type: `postgres`, `sqlserver`, `mysql`, or `sqlite`
    pub db_type: DbType,
    /// Hostname or IP address (optional for `sqlite`; SQL Server supports `HOST\INSTANCE`, `.\INSTANCE`, and `(local)\INSTANCE`)
    #[serde(default)]
    pub host: String,
    /// Port number (defaults: postgres 5432, sqlserver 1433, mysql 3306; ignored for `sqlite`)
    pub port: Option<u16>,
    /// Target database name (or local file path in `sqlite` mode)
    pub database: String,
    /// Authentication mode: `password` (default), `windows_integrated`, or `windows`
    #[serde(default)]
    pub auth_mode: AuthMode,
    /// Login username (optional for `windows_integrated` or `sqlite`)
    #[serde(default)]
    pub username: String,
    /// Login password (optional for passwordless local instances, `windows_integrated`, or `sqlite`)
    #[serde(default)]
    pub password: String,
    /// TLS mode: `disable` (default), `prefer`, or `require` (ignored for `sqlite`)
    #[serde(default)]
    pub tls_mode: TlsMode,
    /// Trust self-signed or internal certificates when TLS is enabled (default true)
    #[serde(default = "default_true")]
    pub trust_server_certificate: bool,
    /// Timeout in seconds (defaults to 15-30s, clamped to 240s max)
    pub timeout_secs: Option<u64>,
}

impl Drop for DbConnectionInput {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl fmt::Debug for DbConnectionInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbConnectionInput")
            .field("db_type", &self.db_type)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("auth_mode", &self.auth_mode)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("tls_mode", &self.tls_mode)
            .field("trust_server_certificate", &self.trust_server_certificate)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

fn default_true() -> bool {
    true
}

impl DbConnectionInput {
    /// 返回规范化端口。
    pub fn resolved_port(&self) -> u16 {
        self.port.unwrap_or(match self.db_type {
            DbType::Postgres => 5432,
            DbType::Sqlserver => 1433,
            DbType::Mysql => 3306,
            DbType::Sqlite => 0,
        })
    }

    /// 校验基础连接参数非空且合法。
    pub fn validate(&self) -> Result<(), (&'static str, String)> {
        if self.database.trim().is_empty() {
            let msg = if self.db_type == DbType::Sqlite {
                "SQLite 模式下 database（数据库文件路径）不能为空"
            } else {
                "database 不能为空"
            };
            return Err(("invalid_input", msg.to_owned()));
        }
        if self.db_type == DbType::Sqlite {
            if self.auth_mode != AuthMode::Password {
                return Err(("invalid_input", "SQLite 不支持 Windows 认证模式".to_owned()));
            }
            return Ok(());
        }
        if self.host.trim().is_empty() {
            return Err(("invalid_input", "host 不能为空".to_owned()));
        }
        if self.auth_mode != AuthMode::Password && self.db_type != DbType::Sqlserver {
            return Err((
                "invalid_input",
                "仅 SQL Server 支持 Windows 认证模式".to_owned(),
            ));
        }
        if self.auth_mode != AuthMode::WindowsIntegrated && self.username.trim().is_empty() {
            return Err((
                "invalid_input",
                "非 Windows 集成认证模式下 username 不能为空".to_owned(),
            ));
        }
        if self.resolved_port() == 0 {
            return Err(("invalid_input", "port 不能为 0".to_owned()));
        }
        Ok(())
    }
}

/// Parameters for `list_tables`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ListTablesInput {
    #[serde(flatten)]
    pub conn: DbConnectionInput,
    /// Optional schema filter (e.g. `public` or `dbo`); omit to list all non-system tables
    pub schema: Option<String>,
    /// Maximum tables to return (default 200, max 1000)
    pub limit: Option<usize>,
}

/// Parameters for `describe_table`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct DescribeTableInput {
    #[serde(flatten)]
    pub conn: DbConnectionInput,
    /// Table name (e.g. `users` or `schema.table`)
    pub table: String,
    /// Optional schema name (defaults to `public` for postgres, `dbo` for sqlserver)
    pub schema: Option<String>,
}

/// Parameters for `query_readonly`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct QueryReadonlyInput {
    #[serde(flatten)]
    pub conn: DbConnectionInput,
    /// Single read-only SQL statement (SELECT / WITH / SHOW / EXPLAIN / VALUES only)
    pub sql: String,
    /// Maximum rows to return (default 200, max 1000)
    pub max_rows: Option<usize>,
}

/// Parameters for `execute_sql` (explicit mutating SQL).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ExecuteSqlInput {
    #[serde(flatten)]
    pub conn: DbConnectionInput,
    /// SQL statement to execute (INSERT / UPDATE / DELETE / DDL, etc.)
    pub sql: String,
}

/// 查询结果集标准输出结构。
#[derive(Debug, Clone, Serialize)]
pub struct QueryOutput {
    pub ok: bool,
    pub db_type: DbType,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub row_count: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated_reason: Option<String>,
}

/// 写操作标准输出结构。
#[derive(Debug, Clone, Serialize)]
pub struct ExecuteOutput {
    pub ok: bool,
    pub db_type: DbType,
    pub rows_affected: u64,
}

/// Shared Redis connection parameters (held in memory only and zeroized on drop).
#[derive(Clone, Deserialize, JsonSchema)]
pub struct RedisConnectionInput {
    /// Redis hostname or IP address
    pub host: String,
    /// Port number (default 6379)
    pub port: Option<u16>,
    /// Logical database index (default 0)
    pub db: Option<i64>,
    /// Optional ACL username (Redis 6+)
    #[serde(default)]
    pub username: String,
    /// Optional password
    #[serde(default)]
    pub password: String,
    /// TLS mode: `disable` (default), `prefer`, or `require`
    #[serde(default)]
    pub tls_mode: TlsMode,
    /// Trust self-signed or internal certificates when TLS is enabled (default true)
    #[serde(default = "default_true")]
    pub trust_server_certificate: bool,
    /// Timeout in seconds (default 15s, clamped to 240s max)
    pub timeout_secs: Option<u64>,
}

impl Drop for RedisConnectionInput {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl fmt::Debug for RedisConnectionInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisConnectionInput")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("db", &self.db)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("tls_mode", &self.tls_mode)
            .field("trust_server_certificate", &self.trust_server_certificate)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl RedisConnectionInput {
    pub fn resolved_port(&self) -> u16 {
        self.port.unwrap_or(6379)
    }

    pub fn resolved_db(&self) -> i64 {
        self.db.unwrap_or(0).max(0)
    }

    pub fn validate(&self) -> Result<(), (&'static str, String)> {
        if self.host.trim().is_empty() {
            return Err(("invalid_input", "Redis host 不能为空".to_owned()));
        }
        if self.resolved_port() == 0 {
            return Err(("invalid_input", "port 不能为 0".to_owned()));
        }
        Ok(())
    }
}

/// Parameters for `redis_scan_keys`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RedisScanKeysInput {
    #[serde(flatten)]
    pub conn: RedisConnectionInput,
    /// Key glob pattern (default `*`)
    pub pattern: Option<String>,
    /// SCAN cursor start (default `0`)
    pub cursor: Option<u64>,
    /// Maximum keys to return (default 100, max 500)
    pub count: Option<usize>,
}

/// Parameters for `redis_get_value`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RedisGetValueInput {
    #[serde(flatten)]
    pub conn: RedisConnectionInput,
    /// Target Redis key name
    pub key: String,
    /// Maximum items for composite structures (default 100, max 500)
    pub max_items: Option<usize>,
}

/// Parameters for `redis_exec` (explicit Redis command execution).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RedisExecInput {
    #[serde(flatten)]
    pub conn: RedisConnectionInput,
    /// Redis command name (e.g. `SET`, `DEL`, `EXPIRE`, `TTL`, `HSET`)
    pub command: String,
    /// Ordered command arguments (structured array, zero shell escaping)
    #[serde(default)]
    pub args: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_allows_empty_host_and_username() {
        let input = DbConnectionInput {
            db_type: DbType::Sqlite,
            host: String::new(),
            port: None,
            database: "C:\\data\\test.db".to_owned(),
            auth_mode: AuthMode::Password,
            username: String::new(),
            password: String::new(),
            tls_mode: TlsMode::Disable,
            trust_server_certificate: true,
            timeout_secs: None,
        };
        assert!(input.validate().is_ok());
    }

    #[test]
    fn mysql_resolves_default_port_and_rejects_windows_auth() {
        let mut input = DbConnectionInput {
            db_type: DbType::Mysql,
            host: "127.0.0.1".to_owned(),
            port: None,
            database: "app".to_owned(),
            auth_mode: AuthMode::Password,
            username: "root".to_owned(),
            password: String::new(),
            tls_mode: TlsMode::Disable,
            trust_server_certificate: true,
            timeout_secs: None,
        };
        assert_eq!(input.resolved_port(), 3306);
        assert!(input.validate().is_ok());

        input.auth_mode = AuthMode::WindowsIntegrated;
        assert!(input.validate().is_err());
    }

    #[test]
    fn debug_redacts_passwords_and_json_deserializes() {
        let db: DbConnectionInput = serde_json::from_str(
            r#"{"db_type":"postgres","host":"127.0.0.1","database":"app","username":"u","password":"super_secret_db_pwd"}"#,
        )
        .expect("deserialize DbConnectionInput");
        let dbg = format!("{db:?}");
        assert!(!dbg.contains("super_secret_db_pwd"));
        assert!(dbg.contains("[REDACTED]"));

        let redis: RedisConnectionInput =
            serde_json::from_str(r#"{"host":"127.0.0.1","password":"super_secret_redis_pwd"}"#)
                .expect("deserialize RedisConnectionInput");
        let rdbg = format!("{redis:?}");
        assert!(!rdbg.contains("super_secret_redis_pwd"));
        assert!(rdbg.contains("[REDACTED]"));
    }
}
