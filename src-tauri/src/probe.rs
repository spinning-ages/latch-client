use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use url::Url;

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

pub async fn probe_proxy(port: u16, url: &str) -> Result<ProbeTiming, String> {
    let target = validate(url)?;
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{}", port))
        .map_err(|_| "Could not configure the local proxy check.".to_string())?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| e.to_string())?;
    let started = Instant::now();
    let response = client
        .head(target)
        .send()
        .await
        .map_err(|_| {
            "Server did not pass the HTTPS connection check within 12 seconds. Network settings were not changed."
                .to_string()
        })?;
    let elapsed = started.elapsed().as_millis().max(1) as u64;
    if !response.status().is_success() && !response.status().is_redirection() {
        return Err(format!(
            "Proxy rejected the connection check (HTTP {}).",
            response.status().as_u16()
        ));
    }
    Ok(ProbeTiming {
        request_ms: elapsed,
        total_ms: elapsed,
    })
}

pub async fn probe_direct(url: &str) -> Result<ProbeTiming, String> {
    let target = validate(url)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| e.to_string())?;
    let started = Instant::now();
    let response = client
        .head(target)
        .send()
        .await
        .map_err(|_| "TUN routing check timed out.".to_string())?;
    let elapsed = started.elapsed().as_millis().max(1) as u64;
    if !response.status().is_success() && !response.status().is_redirection() {
        return Err(format!(
            "TUN connection check returned HTTP {}.",
            response.status().as_u16()
        ));
    }
    Ok(ProbeTiming {
        request_ms: elapsed,
        total_ms: elapsed,
    })
}
