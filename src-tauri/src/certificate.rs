use url::Url;

/// Extract and validate SHA-256 certificate fingerprints from a share link.
pub fn parse_pins(uri: &str) -> Result<Vec<String>, String> {
    if !uri.contains("://") {
        return Ok(Vec::new());
    }
    let url = match Url::parse(uri) {
        Ok(url) => url,
        Err(_) => return Ok(Vec::new()),
    };
    let query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let value = query
        .iter()
        .find(|(key, _)| matches!(key.as_str(), "pcs" | "pinnedPeerCertSha256" | "pinSHA256"))
        .map(|(_, value)| value.clone());

    let Some(value) = value else {
        return Ok(Vec::new());
    };

    let mut pins = Vec::new();
    for pin in value.split(',') {
        let hex = pin.replace(':', "").trim().to_lowercase();
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(
                "Certificate fingerprint must contain exactly 64 hexadecimal characters.".into(),
            );
        }
        pins.push(hex);
    }
    Ok(pins)
}
