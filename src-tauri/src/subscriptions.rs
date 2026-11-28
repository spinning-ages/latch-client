use crate::parser;
use crate::singbox;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedEntry {
    pub key: String,
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub endpoint: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Feed {
    pub entries: Vec<FeedEntry>,
    pub skipped: u32,
    pub user_info: Value,
}

pub fn validate_url(value: &str) -> Result<String, String> {
    let url =
        Url::parse(value.trim()).map_err(|_| "Enter a valid subscription URL.".to_string())?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(
            "Use an HTTP or HTTPS subscription link without a username or password.".into(),
        );
    }
    if url.as_str().len() > 8192 {
        return Err("Subscription URL is too long.".into());
    }
    Ok(url.to_string())
}

pub fn parse_feed(text: &str) -> Result<Feed, String> {
    let mut content = text.trim_start_matches('\u{feff}').trim().to_string();
    if !content.contains("://")
        && content
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/_-= \t\r\n".contains(c))
    {
        let cleaned: String = content.chars().filter(|c| !c.is_whitespace()).collect();
        let padded = match cleaned.len() % 4 {
            2 => format!("{}==", cleaned),
            3 => format!("{}=", cleaned),
            _ => cleaned,
        };
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&padded) {
            if let Ok(decoded) = String::from_utf8(bytes) {
                content = decoded;
            }
        }
    }

    let mut entries = Vec::new();
    let mut skipped = 0u32;
    let mut seen = std::collections::HashSet::new();

    for line in content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        if entries.len() >= 500 {
            return Err("A subscription can contain at most 500 servers.".into());
        }
        match parser::parse_uri(line) {
            Ok(parsed) => {
                if parsed.protocol == "unknown" || singbox::to_outbound(line).is_err() {
                    skipped += 1;
                    continue;
                }
                let key = Sha256::digest(line.split('#').next().unwrap_or(line).as_bytes());
                let key = hex::encode(key);
                if !seen.insert(key.clone()) {
                    continue;
                }
                entries.push(FeedEntry {
                    key,
                    name: parsed.name.unwrap_or_else(|| parsed.server.clone()),
                    protocol: parsed.protocol,
                    server: parsed.server,
                    endpoint: parsed.endpoint,
                    raw: line.to_string(),
                });
            }
            Err(_) => skipped += 1,
        }
    }

    if entries.is_empty() {
        return Err("No supported servers found. Use a V2Ray/v2rayN subscription containing share links, as plain text or Base64. Clash YAML and sing-box JSON subscriptions are not supported.".into());
    }

    Ok(Feed {
        entries,
        skipped,
        user_info: Value::Object(Map::new()),
    })
}

pub async fn download(url: &str) -> Result<Feed, String> {
    validate_url(url)?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let response = client
        .get(url)
        .header("User-Agent", "Latch/1.5")
        .header("Accept", "text/plain, */*")
        .send()
        .await
        .map_err(|_| {
            "Could not download the subscription. Check the URL and your connection; existing servers were kept."
                .to_string()
        })?;
    if !response.status().is_success() {
        return Err(format!(
            "Subscription server returned HTTP {}.",
            response.status().as_u16()
        ));
    }

    let mut user_info = Map::new();
    if let Some(raw) = response.headers().get("subscription-userinfo") {
        if let Ok(raw) = raw.to_str() {
            for item in raw.split(';') {
                let mut parts = item.trim().splitn(2, '=');
                let Some(key) = parts.next() else { continue };
                let Some(value) = parts.next() else { continue };
                if ["upload", "download", "total", "expire"].contains(&key) {
                    if let Ok(number) = value.parse::<u64>() {
                        user_info.insert(key.to_string(), Value::from(number));
                    }
                }
            }
        }
    }

    let bytes = response
        .bytes()
        .await
        .map_err(|_| "Could not read the subscription response.".to_string())?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("Subscription exceeds the 2 MB limit.".into());
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut feed = parse_feed(&text)?;
    feed.user_info = Value::Object(user_info);
    Ok(feed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_feed() {
        let feed = parse_feed(
            "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls#Tokyo\n# comment\ninvalid\n",
        )
        .unwrap();
        assert_eq!(feed.entries.len(), 1);
        assert_eq!(feed.entries[0].name, "Tokyo");
        assert_eq!(feed.skipped, 1);
    }

    #[test]
    fn parses_base64_feed() {
        let link =
            "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls#Tokyo";
        let encoded = base64::engine::general_purpose::STANDARD.encode(link);
        let feed = parse_feed(&encoded).unwrap();
        assert_eq!(feed.entries.len(), 1);
    }

    #[test]
    fn validates_subscription_url() {
        assert!(validate_url("https://example.com/sub").is_ok());
        assert!(validate_url("http://user:pass@example.com/sub").is_err());
        assert!(validate_url("ftp://example.com/sub").is_err());
    }
}
