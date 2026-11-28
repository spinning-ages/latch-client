use serde_json::{Value, json};
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub port: u16,
    pub secret: String,
}

pub async fn create_endpoint() -> Result<Endpoint, String> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(listener);
    let secret = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    Ok(Endpoint { port, secret })
}

pub fn api_config(endpoint: &Endpoint) -> Value {
    json!({
        "external_controller": format!("127.0.0.1:{}", endpoint.port),
        "secret": endpoint.secret,
        "access_control_allow_origin": ["http://latch.invalid"],
        "access_control_allow_private_network": false,
    })
}

pub async fn read_totals(endpoint: &Endpoint) -> Result<(u64, u64), String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(900))
        .build()
        .map_err(|e| e.to_string())?;
    let response = client
        .get(format!("http://127.0.0.1:{}/connections", endpoint.port))
        .bearer_auth(&endpoint.secret)
        .send()
        .await
        .map_err(|_| "Traffic statistics are unavailable.".to_string())?;
    if !response.status().is_success() {
        return Err("Traffic statistics are unavailable.".into());
    }
    let text = response
        .text()
        .await
        .map_err(|_| "Traffic statistics are unavailable.".to_string())?;
    if text.len() > 2 * 1024 * 1024 {
        return Err("Traffic statistics response exceeded its limit.".into());
    }
    let data: Value =
        serde_json::from_str(&text).map_err(|_| "Invalid traffic counters.".to_string())?;
    let rx = data
        .get("downloadTotal")
        .and_then(Value::as_u64)
        .ok_or_else(|| "Invalid traffic counters.".to_string())?;
    let tx = data
        .get("uploadTotal")
        .and_then(Value::as_u64)
        .ok_or_else(|| "Invalid traffic counters.".to_string())?;
    Ok((rx, tx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_config_uses_loopback() {
        let endpoint = Endpoint {
            port: 12345,
            secret: "secret".into(),
        };
        let config = api_config(&endpoint);
        assert_eq!(config["external_controller"], "127.0.0.1:12345");
        assert_eq!(config["secret"], "secret");
    }
}
