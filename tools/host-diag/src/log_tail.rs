use crate::models::TailLogInput;
use encoding_rs::{GB18030, UTF_16BE, UTF_16LE};
use regex::RegexBuilder;
use serde_json::{Value, json};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use tool_common::sanitize_log_line;

const MAX_TAIL_SCAN_BYTES: u64 = 4 * 1024 * 1024; // 最多从文件末尾扫描 4 MiB，避免超大或高速写入日志 OOM

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileBom {
    Utf8,
    Utf16Le,
    Utf16Be,
}

fn detect_bom(prefix: &[u8]) -> Option<FileBom> {
    if prefix.starts_with(&[0xEF, 0xBB, 0xBF]) {
        Some(FileBom::Utf8)
    } else if prefix.starts_with(&[0xFF, 0xFE]) {
        Some(FileBom::Utf16Le)
    } else if prefix.starts_with(&[0xFE, 0xFF]) {
        Some(FileBom::Utf16Be)
    } else {
        None
    }
}

pub async fn tail_log(input: TailLogInput) -> Result<Value, (&'static str, String)> {
    let path_str = input.path.trim().to_owned();
    if path_str.is_empty() {
        return Err(("invalid_input", "path 不能为空".to_owned()));
    }
    tokio::task::spawn_blocking(move || tail_log_sync(&input, &path_str))
        .await
        .map_err(|e| ("internal_error", format!("日志读取线程异常：{e}")))?
}

fn tail_log_sync(input: &TailLogInput, path_str: &str) -> Result<Value, (&'static str, String)> {
    let path = Path::new(path_str);
    if !path.exists() {
        return Err(("not_found", format!("日志文件不存在：{path_str}")));
    }
    if path.is_dir() {
        return Err((
            "invalid_input",
            format!("指定路径是目录而非文件：{path_str}"),
        ));
    }

    let max_lines = input.lines.unwrap_or(100).clamp(1, 500);
    let context_lines = input.context_lines.unwrap_or(1).min(10);
    let enc_mode = input
        .encoding
        .as_deref()
        .map(str::trim)
        .unwrap_or("auto")
        .to_ascii_lowercase();

    let mut file = File::open(path).map_err(|e| ("io_error", format!("打开日志文件失败：{e}")))?;
    let file_size = file
        .metadata()
        .map_err(|e| ("io_error", format!("读取日志文件元信息失败：{e}")))?
        .len();

    // 先探测文件头 BOM，以便大文件从尾部偏移读取时仍能正确识别 UTF-16 LE / BE。
    let mut head_probe = [0u8; 3];
    let head_len = file.read(&mut head_probe).unwrap_or(0);
    let file_bom = detect_bom(&head_probe[..head_len]);

    let mut read_start = file_size.saturating_sub(MAX_TAIL_SCAN_BYTES);
    if read_start > 0 && matches!(file_bom, Some(FileBom::Utf16Le | FileBom::Utf16Be)) {
        // UTF-16 偏移必须按 2 字节对齐，防止半码元错位乱码。
        read_start = (read_start + 1) & !1;
    }
    file.seek(SeekFrom::Start(read_start))
        .map_err(|e| ("io_error", format!("定位日志文件失败：{e}")))?;

    // 严格限制最多读取 MAX_TAIL_SCAN_BYTES，防止活跃高速写入日志导致 OOM。
    let mut raw = Vec::new();
    file.by_ref()
        .take(MAX_TAIL_SCAN_BYTES)
        .read_to_end(&mut raw)
        .map_err(|e| ("io_error", format!("读取日志文件失败：{e}")))?;

    // 若从文件中间截断读取，跳过首个不完整行，避免首行残缺或首字节半截字符乱码。
    let slice = if read_start > 0 {
        skip_partial_first_line(&raw, file_bom)
    } else {
        &raw[..]
    };

    let effective_mode = if enc_mode == "auto" {
        match file_bom {
            Some(FileBom::Utf16Le) => "utf16le",
            Some(FileBom::Utf16Be) => "utf16be",
            Some(FileBom::Utf8) => "utf8",
            None => "auto",
        }
    } else {
        enc_mode.as_str()
    };

    let (decoded, detected_encoding) = decode_bytes(slice, effective_mode);
    let all_lines: Vec<&str> = decoded.lines().collect();

    let pattern = input
        .pattern
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (selected_lines, matched_count) = match pattern {
        None => {
            let start = all_lines.len().saturating_sub(max_lines);
            let out: Vec<Value> = all_lines[start..]
                .iter()
                .enumerate()
                .map(|(i, line)| {
                    json!({
                        "tail_index": start + i + 1,
                        "text": sanitize_log_line(line),
                    })
                })
                .collect();
            (out, 0usize)
        }
        Some(pat) => {
            let matcher: Box<dyn Fn(&str) -> bool> = if input.regex {
                let re = RegexBuilder::new(pat)
                    .case_insensitive(!input.case_sensitive)
                    .build()
                    .map_err(|e| ("invalid_input", format!("正则表达式无效：{e}")))?;
                Box::new(move |line: &str| re.is_match(line))
            } else if input.case_sensitive {
                let p = pat.to_owned();
                Box::new(move |line: &str| line.contains(&p))
            } else {
                let p = pat.to_ascii_lowercase();
                Box::new(move |line: &str| line.to_ascii_lowercase().contains(&p))
            };

            let mut match_indices = Vec::new();
            for (idx, line) in all_lines.iter().enumerate() {
                if matcher(line) {
                    match_indices.push(idx);
                }
            }
            let total_matches = match_indices.len();

            // 从最新命中行倒序构建窗口：先锁定命中行本身，再由近及远展开上下文，
            // 确保即使 context_lines > max_lines 也绝不会裁掉命中行本身。
            let mut include_flags = vec![false; all_lines.len()];
            let mut collected = 0usize;
            for &m_idx in match_indices.iter().rev() {
                if collected >= max_lines {
                    break;
                }
                if !include_flags[m_idx] {
                    include_flags[m_idx] = true;
                    collected += 1;
                }
                for dist in 1..=context_lines {
                    if collected >= max_lines {
                        break;
                    }
                    if let Some(before) = m_idx.checked_sub(dist)
                        && !include_flags[before]
                    {
                        include_flags[before] = true;
                        collected += 1;
                    }
                    if collected >= max_lines {
                        break;
                    }
                    let after = m_idx + dist;
                    if after < all_lines.len() && !include_flags[after] {
                        include_flags[after] = true;
                        collected += 1;
                    }
                }
            }

            let mut out = Vec::with_capacity(collected);
            for (idx, line) in all_lines.iter().enumerate() {
                if include_flags[idx] {
                    out.push(json!({
                        "tail_index": idx + 1,
                        "matched": match_indices.binary_search(&idx).is_ok(),
                        "text": sanitize_log_line(line),
                    }));
                }
            }
            (out, total_matches)
        }
    };

    Ok(json!({
        "ok": true,
        "path": path_str,
        "file_size_bytes": file_size,
        "scanned_from_tail_bytes": slice.len(),
        "encoding": detected_encoding,
        "matched_count": matched_count,
        "returned_lines": selected_lines.len(),
        "lines": selected_lines,
    }))
}

fn skip_partial_first_line(raw: &[u8], bom: Option<FileBom>) -> &[u8] {
    match bom {
        Some(FileBom::Utf16Le) => {
            for idx in (0..raw.len().saturating_sub(1)).step_by(2) {
                if raw[idx] == b'\n' && raw[idx + 1] == 0 {
                    return &raw[idx + 2..];
                }
            }
            raw
        }
        Some(FileBom::Utf16Be) => {
            for idx in (0..raw.len().saturating_sub(1)).step_by(2) {
                if raw[idx] == 0 && raw[idx + 1] == b'\n' {
                    return &raw[idx + 2..];
                }
            }
            raw
        }
        _ => match raw.iter().position(|&b| b == b'\n') {
            Some(pos) => &raw[pos + 1..],
            None => raw,
        },
    }
}

fn decode_bytes(bytes: &[u8], mode: &str) -> (String, &'static str) {
    match mode {
        "gbk" | "gb18030" => {
            let (cow, _, _) = GB18030.decode(bytes);
            (cow.into_owned(), "gb18030")
        }
        "utf16le" | "utf-16le" => {
            let stripped = bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes);
            let (cow, _, _) = UTF_16LE.decode(stripped);
            (
                cow.strip_prefix('\u{FEFF}').unwrap_or(&cow).to_owned(),
                "utf-16le",
            )
        }
        "utf16be" | "utf-16be" => {
            let stripped = bytes.strip_prefix(&[0xFE, 0xFF]).unwrap_or(bytes);
            let (cow, _, _) = UTF_16BE.decode(stripped);
            (
                cow.strip_prefix('\u{FEFF}').unwrap_or(&cow).to_owned(),
                "utf-16be",
            )
        }
        "utf8" | "utf-8" => {
            let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
            let decoded = String::from_utf8_lossy(stripped);
            (
                decoded
                    .strip_prefix('\u{FEFF}')
                    .unwrap_or(&decoded)
                    .to_owned(),
                "utf-8",
            )
        }
        _ => decode_auto(bytes),
    }
}

/// 智能自动编码识别：先检查 BOM，再统计合法 UTF-8 多字节序列与损坏字节比例，
/// 避免整段 4 MiB UTF-8 日志因偶发 1~2 处损坏字节被整块误判为 GB18030 变成乱码。
fn decode_auto(bytes: &[u8]) -> (String, &'static str) {
    if let Some(stripped) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let (cow, _, _) = UTF_16LE.decode(stripped);
        return (
            cow.strip_prefix('\u{FEFF}').unwrap_or(&cow).to_owned(),
            "utf-16le",
        );
    }
    if let Some(stripped) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let (cow, _, _) = UTF_16BE.decode(stripped);
        return (
            cow.strip_prefix('\u{FEFF}').unwrap_or(&cow).to_owned(),
            "utf-16be",
        );
    }
    if let Some(stripped) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        let decoded = String::from_utf8_lossy(stripped);
        return (
            decoded
                .strip_prefix('\u{FEFF}')
                .unwrap_or(&decoded)
                .to_owned(),
            "utf-8",
        );
    }

    if let Ok(valid) = std::str::from_utf8(bytes) {
        return (
            valid.strip_prefix('\u{FEFF}').unwrap_or(valid).to_owned(),
            "utf-8",
        );
    }

    let mut valid_non_ascii_bytes = 0usize;
    let mut invalid_bytes = 0usize;
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            if !ch.is_ascii() {
                valid_non_ascii_bytes += ch.len_utf8();
            }
        }
        invalid_bytes += chunk.invalid().len();
    }

    if valid_non_ascii_bytes > 0 && valid_non_ascii_bytes >= invalid_bytes.saturating_mul(3) {
        let decoded = String::from_utf8_lossy(bytes);
        (
            decoded
                .strip_prefix('\u{FEFF}')
                .unwrap_or(&decoded)
                .to_owned(),
            "utf-8",
        )
    } else {
        let (cow, _, _) = GB18030.decode(bytes);
        (cow.into_owned(), "gb18030")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_log_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "remoteops_host_log_{tag}_{}.log",
            std::process::id()
        ));
        p
    }

    #[tokio::test]
    async fn tail_log_filters_and_detects_gbk() {
        let p = temp_log_path("gbk");

        let content = "2026-12-17 01:00:00 INFO 服务启动完成\n\
                       2026-12-17 01:00:01 ERROR 数据库连接失败 password=secret123; token=tok456\n\
                       2026-12-17 01:00:02 INFO 重试中\n";
        let (gbk_bytes, _, _) = GB18030.encode(content);
        std::fs::write(&p, gbk_bytes).expect("write test log");

        let res = tail_log(TailLogInput {
            path: p.to_string_lossy().into_owned(),
            lines: Some(50),
            pattern: Some("ERROR".to_owned()),
            regex: false,
            case_sensitive: false,
            context_lines: Some(0),
            encoding: None,
            timeout_secs: None,
        })
        .await
        .expect("tail_log should succeed");

        assert_eq!(res["encoding"], "gb18030");
        assert_eq!(res["matched_count"], 1);
        let line_text = res["lines"][0]["text"].as_str().unwrap_or("");
        assert!(line_text.contains("数据库连接失败"));
        assert!(!line_text.contains("secret123"));
        assert!(!line_text.contains("tok456"));

        let _ = std::fs::remove_file(&p);
    }

    #[tokio::test]
    async fn tail_log_utf8_with_corrupt_byte_stays_utf8_and_strips_bom() {
        let p = temp_log_path("utf8_corrupt");
        let mut bytes = Vec::new();
        bytes.extend_from_slice("2026-12-25 INFO 服务正常启动，中文日志完整可读\n".as_bytes());
        bytes.extend_from_slice("2026-12-25 WARN 偶发坏字节 ".as_bytes());
        bytes.push(0xFF);
        bytes.extend_from_slice(" 继续记录正常中文内容\n".as_bytes());
        std::fs::write(&p, &bytes).expect("write corrupt utf8");

        let res = tail_log(TailLogInput {
            path: p.to_string_lossy().into_owned(),
            lines: Some(20),
            pattern: None,
            regex: false,
            case_sensitive: false,
            context_lines: None,
            encoding: Some("auto".to_owned()),
            timeout_secs: None,
        })
        .await
        .expect("tail_log should keep utf-8");

        assert_eq!(res["encoding"], "utf-8");
        assert!(
            res["lines"][0]["text"]
                .as_str()
                .unwrap()
                .contains("服务正常启动")
        );
        let _ = std::fs::remove_file(&p);

        // UTF-8 BOM & UTF-16 LE BOM
        let (utf8_bom_text, utf8_enc) = decode_auto(b"\xEF\xBB\xBFhello");
        assert_eq!(utf8_enc, "utf-8");
        assert_eq!(utf8_bom_text, "hello");

        let mut utf16le = vec![0xFF, 0xFE];
        for unit in "日志OK".encode_utf16() {
            utf16le.extend_from_slice(&unit.to_le_bytes());
        }
        let (u16_text, u16_enc) = decode_auto(&utf16le);
        assert_eq!(u16_enc, "utf-16le");
        assert_eq!(u16_text, "日志OK");

        let mut utf16be = vec![0xFE, 0xFF];
        for unit in "日志BE".encode_utf16() {
            utf16be.extend_from_slice(&unit.to_be_bytes());
        }
        let (u16b_text, u16b_enc) = decode_auto(&utf16be);
        assert_eq!(u16b_enc, "utf-16be");
        assert_eq!(u16b_text, "日志BE");
    }

    #[tokio::test]
    async fn tail_log_preserves_matched_line_when_context_exceeds_max_lines() {
        let p = temp_log_path("ctx_exceeds_max");
        let mut lines = Vec::new();
        for i in 1..=30 {
            if i == 15 {
                lines.push(format!("line {i}: CRITICAL_MATCH_HERE"));
            } else {
                lines.push(format!("line {i}: normal info"));
            }
        }
        std::fs::write(&p, lines.join("\n")).expect("write context test log");

        let res = tail_log(TailLogInput {
            path: p.to_string_lossy().into_owned(),
            lines: Some(3),
            pattern: Some("CRITICAL_MATCH_HERE".to_owned()),
            regex: false,
            case_sensitive: false,
            context_lines: Some(10),
            encoding: None,
            timeout_secs: None,
        })
        .await
        .expect("tail_log context test");

        assert_eq!(res["matched_count"], 1);
        let returned = res["lines"].as_array().unwrap();
        assert_eq!(returned.len(), 3);
        assert!(
            returned.iter().any(|item| item["matched"] == true
                && item["text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("CRITICAL_MATCH_HERE")),
            "当 context_lines > max_lines 时仍必须保留命中行本身：{returned:?}"
        );

        // max_lines = 1 时也必须返回命中行本身
        let res_one = tail_log(TailLogInput {
            path: p.to_string_lossy().into_owned(),
            lines: Some(1),
            pattern: Some("CRITICAL_MATCH_HERE".to_owned()),
            regex: false,
            case_sensitive: false,
            context_lines: Some(10),
            encoding: None,
            timeout_secs: None,
        })
        .await
        .expect("tail_log max_lines=1");
        assert_eq!(res_one["lines"].as_array().unwrap().len(), 1);
        assert_eq!(res_one["lines"][0]["matched"], true);

        let _ = std::fs::remove_file(&p);
    }
}
