use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

const CHECK_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeTiming {
    #[serde(rename = "requestMs")]
    pub request_ms: u64,
    #[serde(rename = "totalMs")]
    pub total_ms: u64,
}

fn validate(url: &str) -> Result<Url, String> {
    let target = Url::parse(url)
        .map_err(|_| "Connection check URL must be HTTPS without credentials.".to_string())?;
    if target.scheme() != "https" || !target.username().is_empty() || target.password().is_some() {
        return Err("Connection check URL must be HTTPS without credentials.".into());
    }
    Ok(target)
}

fn tls_connector() -> Result<tokio_rustls::TlsConnector, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

fn server_name(target: &Url) -> Result<rustls::pki_types::ServerName<'static>, String> {
    let host = target.host_str().ok_or("The check URL has no host.")?;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(rustls::pki_types::ServerName::IpAddress(ip.into()));
    }
    rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| "The check URL host is not a valid TLS name.".to_string())
}

fn authority(target: &Url) -> Result<String, String> {
    let host = target.host_str().ok_or("The check URL has no host.")?;
    Ok(match target.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

/// Read one CRLF-terminated status line and return the HTTP status code.
async fn read_status_line<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u16, String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = reader.read(&mut byte).await.map_err(|e| e.to_string())?;
        if read == 0 {
            return Err("Connection check ended without a response.".into());
        }
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            break;
        }
        if line.len() > 8192 {
            return Err("Connection check returned an invalid response.".into());
        }
    }
    let text = String::from_utf8_lossy(&line);
    text.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "Connection check returned an invalid response.".to_string())
}

/// Read the full CONNECT response head, up to and including the empty line.
async fn read_connect_head<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u16, String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = reader.read(&mut byte).await.map_err(|e| e.to_string())?;
        if read == 0 {
            return Err("Proxy closed the connection check.".into());
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 16384 {
            return Err("Proxy returned an invalid CONNECT response.".into());
        }
    }
    let text = String::from_utf8_lossy(&head);
    text.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "Proxy returned an invalid CONNECT response.".to_string())
}

/// Send a HEAD request and time only the request/response round trip, the
/// same way the legacy client measures latency: connection setup (DNS, TCP,
/// CONNECT and the TLS handshake) is excluded from requestMs.
async fn head_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: &Url,
) -> Result<u16, String> {
    let mut path = target.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = target.query() {
        path.push('?');
        path.push_str(query);
    }
    let request = format!(
        "HEAD {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        authority(target)?
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    read_status_line(stream).await
}

fn timing(started: Instant, request_started: Instant) -> ProbeTiming {
    let now = Instant::now();
    ProbeTiming {
        request_ms: now.duration_since(request_started).as_millis().max(1) as u64,
        total_ms: now.duration_since(started).as_millis().max(1) as u64,
    }
}

pub async fn probe_proxy(port: u16, url: &str) -> Result<ProbeTiming, String> {
    let target = validate(url)?;
    tokio::time::timeout(CHECK_TIMEOUT, async {
        let started = Instant::now();
        let mut socket = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|_| "Could not reach the local proxy.".to_string())?;
        let connect_authority = format!(
            "{}:{}",
            target.host_str().ok_or("The check URL has no host.")?,
            target.port().unwrap_or(443)
        );
        let request = format!(
            "CONNECT {connect_authority} HTTP/1.1\r\nHost: {connect_authority}\r\n\r\n"
        );
        socket
            .write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let code = read_connect_head(&mut socket).await?;
        if code != 200 {
            return Err(format!("Proxy rejected the connection check (HTTP {code})."));
        }
        let mut tls = tls_connector()?
            .connect(server_name(&target)?, socket)
            .await
            .map_err(|e| format!("TLS connection check failed: {e}"))?;
        let request_started = Instant::now();
        let code = head_request(&mut tls, &target).await?;
        if !(200..400).contains(&code) {
            return Err(format!("Proxy rejected the connection check (HTTP {code})."));
        }
        Ok(timing(started, request_started))
    })
    .await
    .map_err(|_| {
        "Server did not pass the HTTPS connection check within 12 seconds. Network settings were not changed."
            .to_string()
    })?
}

pub async fn probe_direct(url: &str) -> Result<ProbeTiming, String> {
    let target = validate(url)?;
    tokio::time::timeout(CHECK_TIMEOUT, async {
        let started = Instant::now();
        let host = target.host_str().ok_or("The check URL has no host.")?;
        let socket = TcpStream::connect((host, target.port().unwrap_or(443)))
            .await
            .map_err(|e| e.to_string())?;
        let mut tls = tls_connector()?
            .connect(server_name(&target)?, socket)
            .await
            .map_err(|e| format!("TLS connection check failed: {e}"))?;
        let request_started = Instant::now();
        let code = head_request(&mut tls, &target).await?;
        if !(200..400).contains(&code) {
            return Err(format!("TUN connection check returned HTTP {code}."));
        }
        Ok(timing(started, request_started))
    })
    .await
    .map_err(|_| "TUN routing check timed out.".to_string())?
}
