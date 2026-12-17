/// 校验是否为单条只读 SQL 查询语句，拒绝多语句拼接与常见写/过程关键字。
pub fn validate_readonly_sql(sql: &str) -> Result<(), String> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err("SQL 不能为空".to_owned());
    }

    let tokens = tokenize_sql_outside_literals(trimmed)?;
    if tokens.is_empty() {
        return Err("SQL 仅包含注释或空白，缺少有效语句".to_owned());
    }

    let first = tokens[0].to_ascii_uppercase();
    if !matches!(
        first.as_str(),
        "SELECT" | "WITH" | "SHOW" | "EXPLAIN" | "VALUES"
    ) {
        return Err(format!(
            "只读查询仅允许 SELECT / WITH / SHOW / EXPLAIN / VALUES，当前首关键字为 {first}"
        ));
    }

    // 检查是否包含顶层写操作/过程调用/外导关键字，防止 `WITH t AS (DELETE ...) SELECT ...` 或 `SELECT ... INTO` 绕过。
    const FORBIDDEN_KEYWORDS: &[&str] = &[
        "INSERT", "UPDATE", "DELETE", "MERGE", "DROP", "ALTER", "CREATE", "TRUNCATE",
        "GRANT", "REVOKE", "EXEC", "EXECUTE", "CALL", "COPY", "VACUUM", "REINDEX",
        "COMMENT", "LOCK", "INTO",
    ];
    for token in &tokens {
        let upper = token.to_ascii_uppercase();
        if FORBIDDEN_KEYWORDS.contains(&upper.as_str()) {
            return Err(format!(
                "只读查询禁止包含关键字 {upper}；如需执行写入或变更，请改用 execute_sql"
            ));
        }
    }

    Ok(())
}

/// 提取注释与字符串字面量之外的词法单元，同时拦截多语句分号。
fn tokenize_sql_outside_literals(sql: &str) -> Result<Vec<String>, String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut tokens = Vec::new();
    let mut saw_semicolon = false;

    while i < len {
        let b = bytes[i];
        // 跳过空白
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // 跳过单行注释 --
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // 跳过块注释 /* ... */
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("SQL 存在未闭合的 /* ... */ 块注释".to_owned());
            }
            continue;
        }
        if saw_semicolon {
            return Err("只读查询一次仅允许执行单条 SQL 语句，禁止分号拼接多条语句".to_owned());
        }
        if b == b';' {
            saw_semicolon = true;
            i += 1;
            continue;
        }
        // 跳过单引号字符串 '...'（含 '' 转义）
        if b == b'\'' {
            i += 1;
            while i < len {
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push("'STR'".to_owned());
            continue;
        }
        // 跳过双引号、反引号或方括号标识符 "..." / `...` / [...]
        if b == b'"' || b == b'`' || b == b'[' {
            let end_char = if b == b'[' { b']' } else { b };
            i += 1;
            while i < len && bytes[i] != end_char {
                i += 1;
            }
            if i < len {
                i += 1;
            }
            tokens.push("IDENT".to_owned());
            continue;
        }
        // 标识符或关键字
        if b.is_ascii_alphanumeric() || b == b'_' {
            let start = i;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(sql[start..i].to_owned());
            continue;
        }
        i += 1;
    }

    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_standard_select_and_cte() {
        assert!(validate_readonly_sql("SELECT id, name FROM users WHERE active = true;").is_ok());
        assert!(
            validate_readonly_sql("-- comment\nWITH t AS (SELECT 1 AS a) SELECT * FROM t").is_ok()
        );
        assert!(validate_readonly_sql("SELECT 'delete from users; drop table x;' AS txt").is_ok());
        assert!(validate_readonly_sql("SELECT `delete`, `update` FROM `users` LIMIT 10").is_ok());
    }

    #[test]
    fn rejects_mutations_and_multi_statements() {
        assert!(validate_readonly_sql("DELETE FROM users").is_err());
        assert!(validate_readonly_sql("SELECT 1; DROP TABLE users").is_err());
        assert!(validate_readonly_sql("WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d").is_err());
        assert!(validate_readonly_sql("SELECT * INTO backup_users FROM users").is_err());
    }
}
