/// 校验是否为单条只读 SQL 查询语句，拒绝多语句拼接、词法逃逸与常见写/管理/过程关键字。
pub fn validate_readonly_sql(sql: &str) -> Result<(), String> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err("SQL 不能为空".to_owned());
    }

    // 同时按标准 SQL / MySQL 反斜杠转义（\' / \\）及 `#` 单行注释（MySQL）全组合校验，
    // 彻底堵死利用跨方言引号或注释解析差异构造的词法绕过攻击。
    for (backslash_escapes, hash_comments) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let tokens = tokenize_sql_outside_literals(trimmed, backslash_escapes, hash_comments)?;
        validate_token_stream(&tokens)?;
    }
    Ok(())
}

fn validate_token_stream(tokens: &[String]) -> Result<(), String> {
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

    // 禁止任何写操作、管理命令、过程调用、文件外导/读取及建表子句关键字。
    const FORBIDDEN_KEYWORDS: &[&str] = &[
        "INSERT",
        "UPDATE",
        "DELETE",
        "MERGE",
        "DROP",
        "ALTER",
        "CREATE",
        "TRUNCATE",
        "GRANT",
        "REVOKE",
        "DENY",
        "EXEC",
        "EXECUTE",
        "CALL",
        "COPY",
        "VACUUM",
        "REINDEX",
        "COMMENT",
        "LOCK",
        "INTO",
        "KILL",
        "SHUTDOWN",
        "DBCC",
        "BACKUP",
        "RESTORE",
        "RECONFIGURE",
        "WAITFOR",
        "SET",
        "USE",
        "CHECKPOINT",
        "OPENROWSET",
        "OPENDATASOURCE",
        "OPENQUERY",
        "BULK",
        "OUTFILE",
        "DUMPFILE",
        "LOAD_FILE",
        "ATTACH",
        "DETACH",
        "PRAGMA",
    ];
    for token in tokens {
        let upper = token.to_ascii_uppercase();
        if FORBIDDEN_KEYWORDS.contains(&upper.as_str()) {
            return Err(format!(
                "只读查询禁止包含关键字 {upper}；如需执行写入或变更，请改用 execute_sql"
            ));
        }
    }

    Ok(())
}

/// 尝试在 `bytes[start..]` 处识别 PostgreSQL 美元引号分隔符（`$$` 或 `$tag$`）。
/// 成功时返回分隔符总字节长度（含首尾 `$`）。
fn match_dollar_quote_tag(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let len = bytes.len();
    if start + 1 < len && bytes[start + 1] == b'$' {
        return Some(2);
    }
    let mut j = start + 1;
    if j >= len {
        return None;
    }
    // PG 美元标签首字符不能是 ASCII 数字，避免与位置参数 $1 混淆。
    let first = bytes[j];
    if !(first.is_ascii_alphabetic() || first == b'_' || !first.is_ascii()) {
        return None;
    }
    j += 1;
    while j < len {
        let b = bytes[j];
        if b == b'$' {
            return Some(j - start + 1);
        }
        if b.is_ascii_alphanumeric() || b == b'_' || !b.is_ascii() {
            j += 1;
        } else {
            return None;
        }
    }
    None
}

/// 提取注释与字符串字面量之外的词法单元，同时拦截多语句分号、MySQL 条件注释、嵌套块注释与未闭合字面量/注释。
fn tokenize_sql_outside_literals(
    sql: &str,
    backslash_escapes: bool,
    hash_comments: bool,
) -> Result<Vec<String>, String> {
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
        // MySQL 单行注释 #（双通道校验中按开启/关闭分别解析，阻断 `# '` 吞引号绕过）
        if hash_comments && b == b'#' {
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // 块注释 /* ... */（直接拒绝 MySQL 条件注释 /*!...*/ 及跨方言存在解析歧义的嵌套 /*）
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            if i + 2 < len && bytes[i + 2] == b'!' {
                return Err("只读查询禁止包含 MySQL 条件注释 /*!...*/".to_owned());
            }
            i += 2;
            let mut closed = false;
            while i < len {
                if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    if i + 2 < len && bytes[i + 2] == b'!' {
                        return Err("只读查询禁止包含 MySQL 条件注释 /*!...*/".to_owned());
                    }
                    return Err("只读查询禁止包含嵌套块注释 /* ... /* ... */".to_owned());
                } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                } else {
                    i += 1;
                }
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
        // 单引号字符串 '...'（支持 '' 及可选反斜杠转义 \' / \\，拒绝未闭合字符串）
        if b == b'\'' {
            i += 1;
            let mut closed = false;
            while i < len {
                if backslash_escapes && bytes[i] == b'\\' {
                    if i + 1 >= len {
                        return Err("SQL 存在未闭合的单引号字符串".to_owned());
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("SQL 存在未闭合的单引号字符串".to_owned());
            }
            tokens.push("'STR'".to_owned());
            continue;
        }
        // PostgreSQL 美元引号字符串 $$...$$ 或 $tag$...$tag$
        if b == b'$'
            && let Some(tag_len) = match_dollar_quote_tag(bytes, i)
        {
            let tag = &bytes[i..i + tag_len];
            i += tag_len;
            let mut closed = false;
            while i + tag_len <= len {
                if &bytes[i..i + tag_len] == tag {
                    i += tag_len;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("SQL 存在未闭合的 PostgreSQL 美元引号字符串".to_owned());
            }
            tokens.push("'STR'".to_owned());
            continue;
        }
        // 双引号标识符或 MySQL 双引号字符串 "..."
        if b == b'"' {
            i += 1;
            let mut closed = false;
            while i < len {
                if backslash_escapes && bytes[i] == b'\\' {
                    if i + 1 >= len {
                        return Err("SQL 存在未闭合的双引号标识符/字符串".to_owned());
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    if i + 1 < len && bytes[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("SQL 存在未闭合的双引号标识符/字符串".to_owned());
            }
            tokens.push("IDENT".to_owned());
            continue;
        }
        // 反引号标识符 `...`（支持 `` 转义）
        if b == b'`' {
            i += 1;
            let mut closed = false;
            while i < len {
                if bytes[i] == b'`' {
                    if i + 1 < len && bytes[i + 1] == b'`' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("SQL 存在未闭合的反引号标识符".to_owned());
            }
            tokens.push("IDENT".to_owned());
            continue;
        }
        // SQL Server 方括号标识符 [...]（支持 ]] 转义）
        if b == b'[' {
            i += 1;
            let mut closed = false;
            while i < len {
                if bytes[i] == b']' {
                    if i + 1 < len && bytes[i + 1] == b']' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("SQL 存在未闭合的方括号标识符".to_owned());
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
    fn allows_standard_select_cte_dollar_quote_and_single_level_comments() {
        assert!(validate_readonly_sql("SELECT id, name FROM users WHERE active = true;").is_ok());
        assert!(
            validate_readonly_sql("-- comment\nWITH t AS (SELECT 1 AS a) SELECT * FROM t").is_ok()
        );
        assert!(validate_readonly_sql("SELECT 'delete from users; drop table x;' AS txt").is_ok());
        assert!(validate_readonly_sql("SELECT `delete`, `update` FROM `users` LIMIT 10").is_ok());
        assert!(validate_readonly_sql("SELECT [delete], [kill] FROM [dbo].[users]").is_ok());
        assert!(validate_readonly_sql("SELECT $$delete from users; drop table x$$ AS s").is_ok());
        assert!(validate_readonly_sql("SELECT $tag$KILL 55; SHUTDOWN$tag$ AS s").is_ok());
        assert!(validate_readonly_sql("SELECT /* single comment */ 1").is_ok());
        assert!(validate_readonly_sql("SELECT 'it''s ok' AS txt").is_ok());
        assert!(validate_readonly_sql("SELECT data #> '{a}' FROM docs").is_ok());
    }

    #[test]
    fn rejects_mutations_and_multi_statements() {
        assert!(validate_readonly_sql("DELETE FROM users").is_err());
        assert!(validate_readonly_sql("SELECT 1; DROP TABLE users").is_err());
        assert!(
            validate_readonly_sql("WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d").is_err()
        );
        assert!(validate_readonly_sql("SELECT * INTO backup_users FROM users").is_err());
    }

    #[test]
    fn rejects_mssql_and_file_dangerous_keywords() {
        for bad in [
            "KILL 55",
            "SHUTDOWN WITH NOWAIT",
            "DBCC CHECKDB",
            "SELECT 1 UNION ALL SELECT * FROM OPENROWSET('SQLNCLI', 'x', 'y')",
            "SELECT * FROM OPENDATASOURCE('x', 'y')",
            "SELECT * FROM OPENQUERY(srv, 'DELETE FROM t')",
            "SELECT 'abc' INTO OUTFILE '/tmp/x'",
            "SELECT 'abc' INTO DUMPFILE '/tmp/x'",
            "SELECT LOAD_FILE('/etc/passwd')",
            "SELECT 1; WAITFOR DELAY '0:0:10'",
            "BACKUP DATABASE app TO DISK = 'a.bak'",
            "RESTORE DATABASE app FROM DISK = 'a.bak'",
            "RECONFIGURE",
            "DENY SELECT ON users TO guest",
            "SET TRANSACTION READ WRITE",
            "USE master",
            "CHECKPOINT",
            "BULK INSERT t FROM 'f'",
        ] {
            assert!(
                validate_readonly_sql(bad).is_err(),
                "应当拦截危险语句：{bad}"
            );
        }
    }

    #[test]
    fn rejects_mysql_backslash_bypass_and_conditional_comments() {
        // MySQL 条件注释
        assert!(validate_readonly_sql("SELECT 1 /*!50000 ; DROP TABLE users */").is_err());
        assert!(validate_readonly_sql("/*!DELETE FROM users*/").is_err());
        assert!(validate_readonly_sql("SELECT /* outer /*!50000 DROP */ */ 1").is_err());

        // MySQL 反斜杠转义绕过
        assert!(validate_readonly_sql(r"SELECT 'abc\''; DROP TABLE users").is_err());
        assert!(validate_readonly_sql(r"SELECT 'abc\\'; DROP TABLE users --").is_err());
        assert!(validate_readonly_sql(r"SELECT '\'; DROP TABLE users --'").is_err());

        // MySQL `#` 单行注释吞引号绕过
        assert!(validate_readonly_sql("SELECT 1 # '\n, LOAD_FILE('/etc/passwd') -- '").is_err());
        assert!(validate_readonly_sql("SELECT 'x' # '\nINTO OUTFILE '/tmp/pwn' -- '").is_err());
        assert!(validate_readonly_sql("SELECT 1 # '\n; DROP TABLE users -- '").is_err());

        // 跨方言嵌套块注释绕过（MySQL 不支持嵌套 /* /* */ */）
        assert!(
            validate_readonly_sql("SELECT 1 /* /* */ , LOAD_FILE('/etc/passwd') -- */").is_err()
        );
        assert!(validate_readonly_sql("SELECT /* outer /* inner */ still comment */ 1").is_err());
    }

    #[test]
    fn rejects_unclosed_quotes_and_comments() {
        assert!(validate_readonly_sql("SELECT 'unclosed").is_err());
        assert!(validate_readonly_sql("SELECT \"unclosed").is_err());
        assert!(validate_readonly_sql("SELECT `unclosed").is_err());
        assert!(validate_readonly_sql("SELECT [unclosed").is_err());
        assert!(validate_readonly_sql("SELECT $$unclosed").is_err());
        assert!(validate_readonly_sql("SELECT $tag$unclosed").is_err());
        assert!(validate_readonly_sql("SELECT /* unclosed /* nested */").is_err());
    }
}
