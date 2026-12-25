use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use zeroize::Zeroize;

/// 数据库类型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DbType {
    /// PostgreSQL
    Postgres,
    /// Microsoft SQL Server
    Sqlserver,
    /// MySQL / MariaDB
    Mysql,
    /// SQLite（本地文件数据库）
    Sqlite,
}

/// TLS 连接模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    /// 禁用 TLS（默认，适合本地或内网明文端口）
    #[default]
    Disable,
    /// 优先尝试 TLS，失败时退回非加密（仅部分驱动支持；SQL Server 对应 EncryptionLevel::On/Off）
    Prefer,
    /// 强制 TLS 加密连接
    Require,
}

/// 认证模式（主要针对 SQL Server；PostgreSQL 默认使用账号密码）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// 账号密码认证（默认，对应 SQL Server 身份验证 / PostgreSQL 密码认证）
    #[default]
    Password,
    /// Windows 集成身份验证（使用当前运行进程所在的 Windows 登录凭据，仅 Windows SQL Server 支持）
    WindowsIntegrated,
    /// 指定 Windows 域/本地账号密码认证（仅 Windows SQL Server 支持）
    Windows,
}

/// 数据库连接公共参数（全部保存在内存，不写入磁盘或日志，释放时自动清零密码缓冲）。
#[derive(Clone, Deserialize, JsonSchema)]
pub struct DbConnectionInput {
    /// 数据库类型：`postgres`、`sqlserver`、`mysql` 或 `sqlite`
    pub db_type: DbType,
    /// 数据库主机名或 IP 地址（`sqlite` 模式可省略）
    #[serde(default)]
    pub host: String,
    /// 端口号；省略时 postgres 默认 5432，sqlserver 默认 1433，mysql 默认 3306（`sqlite` 忽略）
    pub port: Option<u16>,
    /// 目标数据库名称（`sqlite` 模式下传本地数据库文件路径，如 `D:\data\app.db`）
    pub database: String,
    /// 认证模式：`password`（默认）、`windows_integrated`（当前 Windows 登录用户免密）、`windows`（指定 Windows 账号）
    #[serde(default)]
    pub auth_mode: AuthMode,
    /// 登录用户名（`auth_mode = "windows_integrated"` 或 `sqlite` 模式可省略）
    #[serde(default)]
    pub username: String,
    /// 登录密码（可选；部分本地测试环境允许空密码，`windows_integrated` 或 `sqlite` 模式可省略）
    #[serde(default)]
    pub password: String,
    /// TLS 模式：`disable`（默认）、`prefer`、`require`（`sqlite` 忽略）
    #[serde(default)]
    pub tls_mode: TlsMode,
    /// 启用 TLS 时是否信任自签名或内网证书（默认 true，便于内网排查）
    #[serde(default = "default_true")]
    pub trust_server_certificate: bool,
    /// 超时秒数（默认 15～30 秒，最高钳制到 240 秒）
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

/// `list_tables` 请求参数。
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ListTablesInput {
    #[serde(flatten)]
    pub conn: DbConnectionInput,
    /// 可选 Schema 过滤（例如 `public` 或 `dbo`）；不传则列出所有非系统表
    pub schema: Option<String>,
    /// 返回表数量上限（默认 200，最高 1000）
    pub limit: Option<usize>,
}

/// `describe_table` 请求参数。
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct DescribeTableInput {
    #[serde(flatten)]
    pub conn: DbConnectionInput,
    /// 表名（例如 `users`；也可传 `schema.table`）
    pub table: String,
    /// Schema 名称（可选；不传时 postgres 默认 `public`，sqlserver 默认 `dbo`）
    pub schema: Option<String>,
}

/// `query_readonly` 请求参数。
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct QueryReadonlyInput {
    #[serde(flatten)]
    pub conn: DbConnectionInput,
    /// 只读 SQL 语句（仅允许单条 SELECT / WITH / SHOW / EXPLAIN / VALUES 查询）
    pub sql: String,
    /// 最大返回行数（默认 200，最高 1000）
    pub max_rows: Option<usize>,
}

/// `execute_sql` 请求参数（显式写操作）。
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ExecuteSqlInput {
    #[serde(flatten)]
    pub conn: DbConnectionInput,
    /// 要执行的 SQL 语句（如 INSERT / UPDATE / DELETE / DDL 等）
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

/// Redis 连接公共参数（全部保存在内存，不写入磁盘或日志，释放时自动清零密码缓冲）。
#[derive(Clone, Deserialize, JsonSchema)]
pub struct RedisConnectionInput {
    /// Redis 主机名或 IP 地址
    pub host: String,
    /// 端口号（默认 6379）
    pub port: Option<u16>,
    /// 逻辑库索引（默认 0）
    pub db: Option<i64>,
    /// ACL 用户名（Redis 6+ 可选）
    #[serde(default)]
    pub username: String,
    /// 登录密码（无密码时可省略）
    #[serde(default)]
    pub password: String,
    /// TLS 模式：`disable`（默认）、`prefer`、`require`
    #[serde(default)]
    pub tls_mode: TlsMode,
    /// 启用 TLS 时是否信任自签名或内网证书（默认 true）
    #[serde(default = "default_true")]
    pub trust_server_certificate: bool,
    /// 超时秒数（默认 15 秒，最高钳制到 240 秒）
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

/// `redis_scan_keys` 请求参数。
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RedisScanKeysInput {
    #[serde(flatten)]
    pub conn: RedisConnectionInput,
    /// 键匹配模式（默认 `*`）
    pub pattern: Option<String>,
    /// 游标起点（默认 `0`）
    pub cursor: Option<u64>,
    /// 最多返回键数量（默认 100，最高 500）
    pub count: Option<usize>,
}

/// `redis_get_value` 请求参数。
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RedisGetValueInput {
    #[serde(flatten)]
    pub conn: RedisConnectionInput,
    /// 目标 Key 名称
    pub key: String,
    /// 集合/列表/哈希等复合结构最多返回元素数（默认 100，最高 500）
    pub max_items: Option<usize>,
}

/// `redis_exec` 请求参数（显式执行 Redis 命令）。
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RedisExecInput {
    #[serde(flatten)]
    pub conn: RedisConnectionInput,
    /// Redis 命令名（如 `SET`、`DEL`、`EXPIRE`、`TTL`、`HSET` 等）
    pub command: String,
    /// 命令参数列表（按顺序传入，无需 Shell 转义）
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
