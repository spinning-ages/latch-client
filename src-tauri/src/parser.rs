use crate::certificate;
use crate::models::ParsedConfig;
use base64::Engine;
use serde_json::Value;
use url::Url;

const MAX_CONFIG: usize = 2 * 1024 * 1024;

pub fn detect_from_text(text: &str, file_name: &str) -> &'static str {
    let text = text.trim();
    let lower = file_name.to_lowercase();

    if text.to_lowercase().contains("[interface]") && text.contains("PrivateKey") {
        return "wireguard";
    }
    if lower.ends_with(".ovpn")
        || text.lines().any(|line| {
            let line = line.trim_start().to_lowercase();
            line.starts_with("remote ")
                || line.starts_with("client")
                || line.starts_with("dev tun")
                || line.starts_with("dev tap")
                || line.starts_with("<ca>")
                || line.starts_with("proto udp")
                || line.starts_with("proto tcp")
        })
    {
        return "openvpn";
    }
    if lower.ends_with(".sswan")
        || lower.ends_with(".mobileconfig")
        || ["ikev2", "ipsec", "strongswan"]
            .iter()
            .any(|needle| text.to_lowercase().contains(needle))
    {
        return "ikev2";
    }
    "unknown"
}

pub fn detect_from_uri(uri: &str) -> &'static str {
    let uri = uri.trim();
    if uri.starts_with("vmess://") {
        "vmess"
    } else if uri.starts_with("vless://") {
        "vless"
    } else if uri.starts_with("trojan://") {
        "trojan"
    } else if uri.starts_with("ss://") {
        "shadowsocks"
    } else if uri.starts_with("hysteria://")
        || uri.starts_with("hy2://")
        || uri.starts_with("hysteria2://")
    {
        "hysteria"
    } else if uri.starts_with("tuic://") {
        "tuic"
    } else if uri.starts_with("socks://") || uri.starts_with("socks5://") {
        "socks"
    } else if uri.starts_with("http://") || uri.starts_with("https://") {
        "http"
    } else {
        "unknown"
    }
}

pub fn parse(text: &str, file_name: &str) -> Result<ParsedConfig, String> {
    if text.trim().is_empty() || text.len() > MAX_CONFIG {
        return Err("Configuration is empty or too large.".into());
    }
    let trimmed = text.trim();
    if is_uri(trimmed) {
        return parse_uri(trimmed);
    }
    match detect_from_text(trimmed, file_name) {
        "wireguard" => parse_wireguard(trimmed),
        "openvpn" => parse_openvpn(trimmed),
        _ => Err(
            "Unsupported configuration. Import WireGuard, OpenVPN, or a supported share link."
                .into(),
        ),
    }
}

pub fn parse_uri(uri: &str) -> Result<ParsedConfig, String> {
    certificate::parse_pins(uri)?;
    if uri.starts_with("hysteria://") {
        return Err("Hysteria 1 links are not supported. Use a Hysteria 2 link.".into());
    }
    let protocol = detect_from_uri(uri);
    if protocol == "unknown" {
        return Err("Unsupported share link.".into());
    }

    let (server, port, mut name) = match protocol {
        "vmess" => parse_vmess_meta(uri)?,
        "shadowsocks" => parse_shadowsocks_meta(uri)?,
        "vless" | "trojan" | "socks" | "http" | "hysteria" | "tuic" => {
            let url = Url::parse(uri).map_err(|_| "Share link is not a valid URL.".to_string())?;
            let port = url.port().unwrap_or(match protocol {
                "trojan" | "vless" | "hysteria" | "tuic" => 443,
                "socks" => 1080,
                _ => 80,
            });
            (url.host_str().unwrap_or("").to_string(), port, None)
        }
        _ => return Err("Unsupported share link.".into()),
    };

    if server.is_empty() || !(1..=65535).contains(&port) {
        return Err("Share link has an invalid server or port.".into());
    }
    if name.is_none() {
        if let Some(fragment) = uri.split('#').nth(1) {
            let decoded = percent_decode(fragment);
            if !decoded.is_empty() {
                name = Some(decoded);
            }
        }
    }

    Ok(ParsedConfig {
        protocol: protocol.into(),
        server: server.clone(),
        endpoint: format!("{}:{}", server, port),
        name: Some(name.unwrap_or_else(|| server.clone())),
        address: None,
        dns: None,
        transport: Some(uri_transport(uri).to_string()),
        cipher: None,
    })
}

fn is_uri(text: &str) -> bool {
    let Some(pos) = text.find("://") else {
        return false;
    };
    pos > 0
        && text[..pos]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
}

fn parse_vmess_meta(uri: &str) -> Result<(String, u16, Option<String>), String> {
    let payload = uri.trim_start_matches("vmess://");
    let decoded = decode_base64(payload)?;
    let json: Value =
        serde_json::from_str(&decoded).map_err(|_| "Invalid VMess link.".to_string())?;
    let server = json
        .get("add")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let port = json
        .get("port")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
        .unwrap_or(443) as u16;
    let name = json
        .get("ps")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok((server, port, name))
}

fn parse_shadowsocks_meta(uri: &str) -> Result<(String, u16, Option<String>), String> {
    let mut body = uri
        .trim_start_matches("ss://")
        .split('#')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .to_string();

    if !body.contains('@') {
        let decoded = decode_base64(&body)?;
        body = decoded;
    }
    let at = body.rfind('@').ok_or("Invalid Shadowsocks credentials")?;
    let target = Url::parse(&format!("socks://{}", &body[at + 1..]))
        .map_err(|_| "Invalid Shadowsocks server.".to_string())?;
    let server = target.host_str().unwrap_or("").to_string();
    let port = target.port().unwrap_or(8388);
    Ok((server, port, None))
}

fn parse_wireguard(text: &str) -> Result<ParsedConfig, String> {
    if !text.lines().any(|l| l.trim().starts_with("PublicKey"))
        || !text.lines().any(|l| l.trim().starts_with("Endpoint"))
    {
        return Err("WireGuard configuration needs a peer public key and endpoint.".into());
    }

    let mut section = String::new();
    let mut address = String::new();
    let mut dns = String::new();
    let mut endpoint = String::new();
    let mut peer_count = 0;

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_lowercase();
            if section == "peer" {
                peer_count += 1;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if section == "interface" {
            if key.eq_ignore_ascii_case("Address") {
                address = value.into();
            } else if key.eq_ignore_ascii_case("DNS") {
                dns = value.into();
            }
        } else if section == "peer" && endpoint.is_empty() && key.eq_ignore_ascii_case("Endpoint") {
            endpoint = value.into();
        }
    }

    let server = endpoint
        .rsplit_once(':')
        .map(|(host, _)| host.trim_matches(['[', ']']))
        .unwrap_or("")
        .to_string();

    Ok(ParsedConfig {
        protocol: "wireguard".into(),
        server,
        endpoint,
        name: None,
        address: Some(address),
        dns: Some(dns),
        transport: None,
        cipher: Some(format!("{} peer(s)", peer_count)),
    })
}

fn parse_openvpn(text: &str) -> Result<ParsedConfig, String> {
    let mut remotes: Vec<(String, String)> = Vec::new();
    let mut proto = "udp".to_string();
    let mut dev = "tun".to_string();
    let mut cipher = String::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.first().copied() {
            Some("remote") if parts.len() > 1 => remotes.push((
                parts[1].to_string(),
                parts.get(2).unwrap_or(&"1194").to_string(),
            )),
            Some("proto") if parts.len() > 1 => proto = parts[1].to_string(),
            Some("dev") if parts.len() > 1 => dev = parts[1].to_string(),
            Some("cipher") | Some("data-ciphers") if parts.len() > 1 => {
                cipher = parts[1..].join(" ");
            }
            _ => {}
        }
    }

    let Some((host, port)) = remotes.first() else {
        return Err("OpenVPN configuration needs a remote server.".into());
    };

    Ok(ParsedConfig {
        protocol: "openvpn".into(),
        server: host.clone(),
        endpoint: format!("{}:{}", host, port),
        name: None,
        address: None,
        dns: None,
        transport: Some(format!("{} · {}", proto, dev)),
        cipher: Some(cipher),
    })
}

fn uri_transport(uri: &str) -> &'static str {
    let lower = uri.to_lowercase();
    if lower.contains("type=ws") {
        "ws"
    } else if lower.contains("type=grpc") {
        "grpc"
    } else if lower.contains("type=h2") || lower.contains("type=http") {
        "http"
    } else {
        "tcp"
    }
}

pub fn decode_base64(input: &str) -> Result<String, String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let padded = match cleaned.len() % 4 {
        2 => format!("{}==", cleaned),
        3 => format!("{}=", cleaned),
        _ => cleaned.clone(),
    };
    for engine in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(&padded) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Ok(text);
            }
        }
    }
    Err("Invalid Base64 data.".into())
}

fn percent_decode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&value[i + 1..i + 3], 16) {
                out.push(byte as char);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wireguard_metadata() {
        let config = "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = def\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n";
        let parsed = parse(config, "test.conf").unwrap();
        assert_eq!(parsed.protocol, "wireguard");
        assert_eq!(parsed.endpoint, "vpn.example.com:51820");
        assert_eq!(parsed.server, "vpn.example.com");
    }

    #[test]
    fn parses_openvpn_metadata() {
        let config = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\n";
        let parsed = parse(config, "test.ovpn").unwrap();
        assert_eq!(parsed.protocol, "openvpn");
        assert_eq!(parsed.endpoint, "vpn.example.com:1194");
    }

    #[test]
    fn parses_vless_uri() {
        let parsed = parse_uri(
            "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls&type=ws&path=%2Fws#Tokyo",
        )
        .unwrap();
        assert_eq!(parsed.protocol, "vless");
        assert_eq!(parsed.server, "example.com");
        assert_eq!(parsed.name.as_deref(), Some("Tokyo"));
    }

    #[test]
    fn rejects_unknown_config() {
        assert!(parse("hello world", "test.txt").is_err());
    }
}
