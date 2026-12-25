use serde_json::Value;

/// 单个文本单元格最大字节数（8 KiB）。
pub const MAX_CELL_TEXT_BYTES: usize = 8 * 1024;
/// BLOB/二进制单元格直接展开十六进制的最大字节数（超过则转为摘要）。
pub const MAX_BLOB_INLINE_BYTES: usize = 128;
/// BLOB 摘要保留的十六进制前缀字节数。
const BLOB_SUMMARY_PREFIX_BYTES: usize = 32;
/// 关系型查询结果总 JSON 体积软上限（512 KiB）。
pub const MAX_QUERY_PAYLOAD_BYTES: usize = 512 * 1024;

/// 按 UTF-8 字符边界安全截断文本，超限时追加 `...(truncated)`。
pub fn truncate_utf8_text(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...(truncated)", &text[..end])
}

/// 将单元格文本截断至 `MAX_CELL_TEXT_BYTES` 后封装为 JSON 字符串。
pub fn truncate_cell_string(text: &str) -> Value {
    Value::String(truncate_utf8_text(text, MAX_CELL_TEXT_BYTES))
}

/// 将 JSON/JSONB 单元格控制在 `MAX_CELL_TEXT_BYTES` 以内，超限时转为截断文本摘要。
pub fn bound_json_cell(val: Value) -> Value {
    if estimate_json_bytes(&val) <= MAX_CELL_TEXT_BYTES {
        return val;
    }
    match serde_json::to_string(&val) {
        Ok(text) => truncate_cell_string(&text),
        Err(_) => Value::String("<json too large>".to_owned()),
    }
}

/// 格式化二进制/BLOB 数据：128 字节以内直接十六进制展示，超过 128 字节仅输出长度与前缀摘要。
pub fn format_blob_summary(bytes: &[u8]) -> Value {
    if bytes.len() <= MAX_BLOB_INLINE_BYTES {
        return Value::String(format!("0x{}", bytes_to_hex(bytes)));
    }
    let prefix_len = BLOB_SUMMARY_PREFIX_BYTES.min(bytes.len());
    let hex_prefix = bytes_to_hex(&bytes[..prefix_len]);
    Value::String(format!(
        "<blob len={} hex_prefix=0x{}...>",
        bytes.len(),
        hex_prefix
    ))
}

/// 将字节切片转为小写十六进制字符串。
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// 估算 `serde_json::Value` 序列化后的字节长度（无额外堆分配）。
pub fn estimate_json_bytes(val: &Value) -> usize {
    match val {
        Value::Null => 4,
        Value::Bool(true) => 4,
        Value::Bool(false) => 5,
        Value::Number(n) => n.to_string().len(),
        Value::String(s) => s.len() + 2,
        Value::Array(items) => {
            let inner: usize = items.iter().map(|v| estimate_json_bytes(v) + 1).sum();
            inner + 2
        }
        Value::Object(map) => {
            let inner: usize = map
                .iter()
                .map(|(k, v)| k.len() + 3 + estimate_json_bytes(v) + 1)
                .sum();
            inner + 2
        }
    }
}

/// 估算一行单元格序列化后的 JSON 字节长度。
pub fn estimate_row_bytes(row: &[Value]) -> usize {
    let inner: usize = row.iter().map(|v| estimate_json_bytes(v) + 1).sum();
    inner + 3
}

/// 流式行收集器：统一强制最大行数（读满 `max_rows + 1` 即停）与总返回 JSON 体积上限（512 KiB）。
pub struct RowAccumulator {
    max_rows: usize,
    max_payload_bytes: usize,
    estimated_bytes: usize,
    pub rows: Vec<Vec<Value>>,
    pub truncated: bool,
    pub truncated_reason: Option<String>,
}

impl RowAccumulator {
    pub fn new(max_rows: usize, columns: &[String]) -> Self {
        Self::with_payload_limit(max_rows, MAX_QUERY_PAYLOAD_BYTES, columns)
    }

    pub fn with_payload_limit(
        max_rows: usize,
        max_payload_bytes: usize,
        columns: &[String],
    ) -> Self {
        let header_bytes: usize = 128 + columns.iter().map(|c| c.len() + 3).sum::<usize>();
        Self {
            max_rows,
            max_payload_bytes,
            estimated_bytes: header_bytes,
            rows: Vec::with_capacity(max_rows.min(256)),
            truncated: false,
            truncated_reason: None,
        }
    }

    /// 尝试追加一行。返回 `true` 表示可继续读取，返回 `false` 表示已达到上限应立即中止流式读取。
    pub fn push_row(&mut self, row: Vec<Value>) -> bool {
        if self.rows.len() >= self.max_rows {
            self.truncated = true;
            self.truncated_reason = Some(format!(
                "结果超过最大行数限制（max_rows={}）",
                self.max_rows
            ));
            return false;
        }
        let row_bytes = estimate_row_bytes(&row);
        if !self.rows.is_empty() && self.estimated_bytes + row_bytes > self.max_payload_bytes {
            self.truncated = true;
            self.truncated_reason = Some(format!(
                "结果体积超过 {} KiB 上限，已提前停止读取",
                self.max_payload_bytes / 1024
            ));
            return false;
        }
        self.estimated_bytes += row_bytes;
        self.rows.push(row);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn blob_summary_inline_and_truncated() {
        let small = vec![0xab, 0xcd];
        assert_eq!(format_blob_summary(&small), json!("0xabcd"));

        let large = vec![0x12u8; 256];
        let val = format_blob_summary(&large);
        let text = val.as_str().unwrap();
        assert!(text.starts_with("<blob len=256 hex_prefix=0x1212"));
        assert!(text.ends_with("...>"));
    }

    #[test]
    fn truncate_utf8_respects_char_boundaries() {
        let chinese = "数据库查询结果测试".repeat(500);
        let truncated = truncate_utf8_text(&chinese, 32);
        assert!(truncated.ends_with("...(truncated)"));
        let prefix = truncated.strip_suffix("...(truncated)").unwrap();
        assert!(prefix.len() <= 32);
    }

    #[test]
    fn row_accumulator_stops_on_row_limit_and_payload_limit() {
        let cols = vec!["c1".to_owned()];
        let mut acc = RowAccumulator::with_payload_limit(2, 1024 * 1024, &cols);
        assert!(acc.push_row(vec![json!("a")]));
        assert!(acc.push_row(vec![json!("b")]));
        assert!(!acc.push_row(vec![json!("c")]));
        assert!(acc.truncated);
        assert_eq!(acc.rows.len(), 2);
        assert!(
            acc.truncated_reason
                .as_deref()
                .unwrap()
                .contains("max_rows=2")
        );

        let mut acc_bytes = RowAccumulator::with_payload_limit(100, 300, &cols);
        assert!(acc_bytes.push_row(vec![json!("x".repeat(120))]));
        assert!(!acc_bytes.push_row(vec![json!("y".repeat(120))]));
        assert!(acc_bytes.truncated);
        assert_eq!(acc_bytes.rows.len(), 1);
        assert!(acc_bytes.truncated_reason.is_some());
    }
}
