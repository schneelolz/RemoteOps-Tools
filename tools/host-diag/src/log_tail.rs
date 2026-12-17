use crate::models::TailLogInput;
use encoding_rs::GB18030;
use regex::RegexBuilder;
use serde_json::{Value, json};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use tool_common::sanitize_error;

const MAX_TAIL_SCAN_BYTES: u64 = 4 * 1024 * 1024; // 最多从文件末尾扫描 4 MB，避免超大日志卡死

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
        return Err(("invalid_input", format!("指定路径是目录而非文件：{path_str}")));
    }

    let max_lines = input.lines.unwrap_or(100).clamp(1, 500);
    let context_lines = input.context_lines.unwrap_or(1).min(10);
    let enc_mode = input
        .encoding
        .as_deref()
        .map(str::trim)
        .unwrap_or("auto")
        .to_ascii_lowercase();

    let mut file = File::open(path)
        .map_err(|e| ("io_error", format!("打开日志文件失败：{e}")))?;
    let file_size = file
        .metadata()
        .map_err(|e| ("io_error", format!("读取日志文件元信息失败：{e}")))?
        .len();

    let read_start = file_size.saturating_sub(MAX_TAIL_SCAN_BYTES);
    file.seek(SeekFrom::Start(read_start))
        .map_err(|e| ("io_error", format!("定位日志文件失败：{e}")))?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)
        .map_err(|e| ("io_error", format!("读取日志文件失败：{e}")))?;

    // 如果是从文件中间截断读取，跳过首个不完整行，避免首行残缺或 UTF-8 截断乱码
    let slice = if read_start > 0 {
        match raw.iter().position(|&b| b == b'\n') {
            Some(pos) => &raw[pos + 1..],
            None => &raw[..],
        }
    } else {
        &raw[..]
    };

    let (decoded, detected_encoding) = decode_bytes(slice, &enc_mode);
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
                        "text": sanitize_error(line),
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

            // 取最后一批命中并展开上下文窗口
            let mut include_flags = vec![false; all_lines.len()];
            let mut collected = 0usize;
            for &m_idx in match_indices.iter().rev() {
                let lo = m_idx.saturating_sub(context_lines);
                let hi = (m_idx + context_lines).min(all_lines.len().saturating_sub(1));
                for flag in include_flags.iter_mut().take(hi + 1).skip(lo) {
                    if !*flag {
                        *flag = true;
                        collected += 1;
                    }
                }
                if collected >= max_lines {
                    break;
                }
            }

            let mut out = Vec::new();
            for (idx, line) in all_lines.iter().enumerate() {
                if include_flags[idx] {
                    out.push(json!({
                        "tail_index": idx + 1,
                        "matched": match_indices.binary_search(&idx).is_ok(),
                        "text": sanitize_error(line),
                    }));
                }
            }
            if out.len() > max_lines {
                let drain_count = out.len() - max_lines;
                out.drain(..drain_count);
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

fn decode_bytes(bytes: &[u8], mode: &str) -> (String, &'static str) {
    match mode {
        "gbk" | "gb18030" => {
            let (cow, _, _) = GB18030.decode(bytes);
            (cow.into_owned(), "gb18030")
        }
        "utf8" | "utf-8" => (String::from_utf8_lossy(bytes).into_owned(), "utf-8"),
        _ => match std::str::from_utf8(bytes) {
            Ok(s) => (s.to_owned(), "utf-8"),
            Err(_) => {
                let (cow, _, _) = GB18030.decode(bytes);
                (cow.into_owned(), "gb18030")
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tail_log_filters_and_detects_gbk() {
        let mut p = std::env::temp_dir();
        p.push(format!("remoteops_host_log_{}.log", std::process::id()));

        let content = "2026-12-17 01:00:00 INFO 服务启动完成\n\
                       2026-12-17 01:00:01 ERROR 数据库连接失败 password=secret123;\n\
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

        let _ = std::fs::remove_file(&p);
    }
}
