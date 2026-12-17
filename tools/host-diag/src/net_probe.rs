use crate::models::{ProbeMode, ProbeNetworkInput};
use chrono::{DateTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use serde_json::{Map, Value, json};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

#[derive(Debug)]
struct CertCaptureVerifier {
    trust_any: bool,
    captured: Arc<Mutex<Vec<Vec<u8>>>>,
    inner: Option<Arc<rustls::client::WebPkiServerVerifier>>,
}

impl ServerCertVerifier for CertCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if let Ok(mut guard) = self.captured.lock() {
            guard.clear();
            guard.push(end_entity.as_ref().to_vec());
        }
        if self.trust_any {
            Ok(ServerCertVerified::assertion())
        } else if let Some(inner) = &self.inner {
            inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        } else {
            Ok(ServerCertVerified::assertion())
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        if self.trust_any {
            Ok(HandshakeSignatureValid::assertion())
        } else if let Some(inner) = &self.inner {
            inner.verify_tls12_signature(message, cert, dss)
        } else {
            Ok(HandshakeSignatureValid::assertion())
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        if self.trust_any {
            Ok(HandshakeSignatureValid::assertion())
        } else if let Some(inner) = &self.inner {
            inner.verify_tls13_signature(message, cert, dss)
        } else {
            Ok(HandshakeSignatureValid::assertion())
        }
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn build_tls_connector(
    trust_any: bool,
    captured: Arc<Mutex<Vec<Vec<u8>>>>,
) -> Result<TlsConnector, (&'static str, String)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let inner = if trust_any {
        None
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .map_err(|e| ("tls_error", format!("构建证书校验器失败：{e}")))?;
        Some(verifier)
    };

    let verifier = Arc::new(CertCaptureVerifier {
        trust_any,
        captured,
        inner,
    });

    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ("tls_error", format!("初始化 TLS 协议版本失败：{e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

pub async fn probe_network(input: ProbeNetworkInput) -> Result<Value, (&'static str, String)> {
    let target = input.target.trim();
    if target.is_empty() {
        return Err(("invalid_input", "target 不能为空".to_owned()));
    }

    match input.mode {
        ProbeMode::Dns => probe_dns(target, input.port.unwrap_or(80)).await,
        ProbeMode::Tcp => {
            let port = input.port.ok_or(("invalid_input", "tcp 模式必须提供 port".to_owned()))?;
            probe_tcp(target, port).await
        }
        ProbeMode::Tls => {
            let port = input.port.unwrap_or(443);
            probe_tls(target, port, input.trust_server_certificate).await
        }
        ProbeMode::Http => probe_http(&input).await,
    }
}

async fn probe_dns(host: &str, port: u16) -> Result<Value, (&'static str, String)> {
    let start = Instant::now();
    let addrs: Vec<String> = lookup_host((host, port))
        .await
        .map_err(|e| ("dns_failed", format!("DNS 解析失败：{e}")))?
        .map(|sa| sa.ip().to_string())
        .collect();
    let elapsed_ms = start.elapsed().as_millis() as u64;
    Ok(json!({
        "ok": true,
        "mode": "dns",
        "host": host,
        "elapsed_ms": elapsed_ms,
        "ips": addrs,
    }))
}

async fn probe_tcp(host: &str, port: u16) -> Result<Value, (&'static str, String)> {
    let start = Instant::now();
    let stream = TcpStream::connect((host, port))
        .await
        .map_err(|e| ("connect_failed", format!("TCP 连接 {host}:{port} 失败：{e}")))?;
    let peer = stream.peer_addr().map(|a| a.to_string()).ok();
    let elapsed_ms = start.elapsed().as_millis() as u64;
    Ok(json!({
        "ok": true,
        "mode": "tcp",
        "host": host,
        "port": port,
        "peer_addr": peer,
        "elapsed_ms": elapsed_ms,
    }))
}

async fn probe_tls(
    host: &str,
    port: u16,
    trust_any: bool,
) -> Result<Value, (&'static str, String)> {
    let start = Instant::now();
    let tcp = TcpStream::connect((host, port))
        .await
        .map_err(|e| ("connect_failed", format!("TCP 连接 {host}:{port} 失败：{e}")))?;
    let peer = tcp.peer_addr().map(|a| a.to_string()).ok();

    let captured = Arc::new(Mutex::new(Vec::new()));
    let connector = build_tls_connector(trust_any, captured.clone())?;
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|e| ("invalid_input", format!("无效的 TLS 主机名 {host}：{e}")))?;

    let _tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| ("tls_failed", format!("TLS 握手失败：{e}")))?;
    let elapsed_ms = start.elapsed().as_millis() as u64;

    let cert_info = captured
        .lock()
        .ok()
        .and_then(|v| v.first().cloned())
        .map(|der| parse_cert_summary(&der))
        .transpose()?
        .unwrap_or(Value::Null);

    Ok(json!({
        "ok": true,
        "mode": "tls",
        "host": host,
        "port": port,
        "peer_addr": peer,
        "elapsed_ms": elapsed_ms,
        "certificate": cert_info,
    }))
}

fn parse_cert_summary(der: &[u8]) -> Result<Value, (&'static str, String)> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| ("tls_error", format!("解析 X.509 证书失败：{e}")))?;

    let not_before_ts = cert.validity().not_before.timestamp();
    let not_after_ts = cert.validity().not_after.timestamp();
    let now_ts = Utc::now().timestamp();
    let days_remaining = (not_after_ts - now_ts) / 86_400;

    let mut sans = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => sans.push((*dns).to_owned()),
                GeneralName::IPAddress(ip_bytes) if ip_bytes.len() == 4 => {
                    sans.push(format!("{}.{}.{}.{}", ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]));
                }
                _ => {}
            }
        }
    }

    Ok(json!({
        "subject": cert.subject().to_string(),
        "issuer": cert.issuer().to_string(),
        "not_before": DateTime::from_timestamp(not_before_ts, 0).map(|d| d.to_rfc3339()),
        "not_after": DateTime::from_timestamp(not_after_ts, 0).map(|d| d.to_rfc3339()),
        "days_remaining": days_remaining,
        "expired": now_ts > not_after_ts,
        "sans": sans,
    }))
}

async fn probe_http(input: &ProbeNetworkInput) -> Result<Value, (&'static str, String)> {
    let method = input
        .method
        .as_deref()
        .map(str::trim)
        .unwrap_or("GET")
        .to_ascii_uppercase();
    if method != "GET" && method != "HEAD" {
        return Err((
            "invalid_input",
            "probe_network 的 http 模式仅支持只读 GET / HEAD 方法".to_owned(),
        ));
    }

    let (is_https, host, port, path_and_query) = parse_http_url(input.target.trim(), input.port)?;
    let start = Instant::now();
    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| ("connect_failed", format!("HTTP TCP 连接 {host}:{port} 失败：{e}")))?;

    let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: remoteops-host-tool/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );

    let raw_resp = if is_https {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let connector = build_tls_connector(input.trust_server_certificate, captured)?;
        let server_name = ServerName::try_from(host.clone())
            .map_err(|e| ("invalid_input", format!("无效的 HTTPS 主机名 {host}：{e}")))?;
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| ("tls_failed", format!("HTTPS TLS 握手失败：{e}")))?;
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| ("io_error", format!("发送 HTTPS 请求失败：{e}")))?;
        read_bounded_response(&mut tls, 32 * 1024).await?
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes())
            .await
            .map_err(|e| ("io_error", format!("发送 HTTP 请求失败：{e}")))?;
        read_bounded_response(&mut tcp, 32 * 1024).await?
    };

    let elapsed_ms = start.elapsed().as_millis() as u64;
    let text = String::from_utf8_lossy(&raw_resp);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .unwrap_or((text.as_ref(), ""));

    let mut head_lines = head.lines();
    let status_line = head_lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());

    let mut headers = Map::new();
    for line in head_lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), Value::String(v.trim().to_owned()));
        }
    }

    let body_preview = if body.len() > 4096 {
        let mut end = 4096;
        while !body.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...(truncated)", &body[..end])
    } else {
        body.to_owned()
    };

    Ok(json!({
        "ok": true,
        "mode": "http",
        "url": input.target.trim(),
        "status_code": status_code,
        "status_line": status_line,
        "elapsed_ms": elapsed_ms,
        "headers": headers,
        "body_preview": body_preview,
    }))
}

async fn read_bounded_response<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    max_bytes: usize,
) -> Result<Vec<u8>, (&'static str, String)> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while out.len() < max_bytes {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| ("io_error", format!("读取 HTTP 响应失败：{e}")))?;
        if n == 0 {
            break;
        }
        let take = (max_bytes - out.len()).min(n);
        out.extend_from_slice(&buf[..take]);
    }
    Ok(out)
}

fn parse_http_url(
    url: &str,
    port_override: Option<u16>,
) -> Result<(bool, String, u16, String), (&'static str, String)> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err((
            "invalid_input",
            "http 模式 target 必须以 http:// 或 https:// 开头".to_owned(),
        ));
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(("invalid_input", "URL 缺少主机名".to_owned()));
    }

    let (host, parsed_port) = if let Some(bracket_end) = authority.strip_prefix('[').and_then(|s| s.find(']')) {
        let h = &authority[1..1 + bracket_end];
        let after = &authority[2 + bracket_end..];
        let p = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok());
        (h.to_owned(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| ("invalid_input", format!("URL 端口无效：{p_str}")))?;
        (h.to_owned(), Some(p))
    } else {
        (authority.to_owned(), None)
    };

    let port = port_override
        .or(parsed_port)
        .unwrap_or(if is_https { 443 } else { 80 });
    Ok((is_https, host, port, path.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_and_https_urls() {
        let (https, host, port, path) = parse_http_url("https://127.0.0.1:5445/health/live", None).unwrap();
        assert!(https);
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 5445);
        assert_eq!(path, "/health/live");

        let (https2, host2, port2, path2) = parse_http_url("http://localhost", None).unwrap();
        assert!(!https2);
        assert_eq!(host2, "localhost");
        assert_eq!(port2, 80);
        assert_eq!(path2, "/");
    }
}
