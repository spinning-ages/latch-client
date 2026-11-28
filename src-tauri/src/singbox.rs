use crate::models::SplitTunnel;
use crate::parser;
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value, json};
use url::Url;

#[derive(Debug, Clone, Default)]
pub struct ConfigOptions {
    pub mode: String,
    pub local_port: u16,
    pub split_tunnel: Option<SplitTunnel>,
    pub tun_stack: String,
    pub tun_mtu: u32,
    pub tun_ipv6: bool,
    pub service_mode: bool,
    pub default_interface: Option<String>,
}

pub fn to_outbound(uri: &str) -> Result<Value, String> {
    let uri = uri.trim();
    if uri.starts_with("vmess://") {
        return vmess_outbound(uri);
    }
    let url = Url::parse(uri).map_err(|_| "Share link is not a valid URL.".to_string())?;
    match url.scheme() {
        "vless" => vless_outbound(&url),
        "trojan" => trojan_outbound(&url),
        "ss" => shadowsocks_outbound(uri),
        "socks" | "socks5" => socks_outbound(&url),
        "http" | "https" => http_outbound(&url),
        "hy2" | "hysteria2" => hysteria2_outbound(&url),
        "tuic" => tuic_outbound(&url),
        _ => Err("Unsupported share link for the current engine.".into()),
    }
}

fn vless_outbound(url: &Url) -> Result<Value, String> {
    let encryption = query(url, "encryption").unwrap_or_else(|| "none".into());
    if encryption != "none" {
        return Err("This VLESS encryption variant is not supported by the current engine.".into());
    }
    let uuid = decode(url.username());
    if uuid.is_empty() {
        return Err("VLESS link has no UUID.".into());
    }
    let mut out = json!({
        "type": "vless",
        "tag": "proxy",
        "server": host(url),
        "server_port": port(url, 443),
        "uuid": uuid,
    });
    if let Some(flow) = query(url, "flow").filter(|v| !v.is_empty()) {
        out["flow"] = Value::String(flow);
    }
    if let Some(tls) = tls_options(url, false)? {
        out["tls"] = tls;
    }
    if let Some(transport) = transport_options(url)? {
        out["transport"] = transport;
    }
    Ok(out)
}

fn trojan_outbound(url: &Url) -> Result<Value, String> {
    let password = decode(url.username());
    if password.is_empty() {
        return Err("Trojan link has no password.".into());
    }
    let mut out = json!({
        "type": "trojan",
        "tag": "proxy",
        "server": host(url),
        "server_port": port(url, 443),
        "password": password,
    });
    if let Some(tls) = tls_options(url, true)? {
        out["tls"] = tls;
    }
    if let Some(transport) = transport_options(url)? {
        out["transport"] = transport;
    }
    Ok(out)
}

fn vmess_outbound(uri: &str) -> Result<Value, String> {
    let decoded = parser::decode_base64(uri.trim_start_matches("vmess://"))?;
    let json: Value =
        serde_json::from_str(&decoded).map_err(|_| "Invalid VMess link.".to_string())?;
    let server = json.get("add").and_then(Value::as_str).unwrap_or("");
    let port = json
        .get("port")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
        .unwrap_or(443);
    let id = json.get("id").and_then(Value::as_str).unwrap_or("");
    if server.is_empty() || id.is_empty() {
        return Err("VMess link is missing its server or UUID.".into());
    }
    let mut out = json!({
        "type": "vmess",
        "tag": "proxy",
        "server": server,
        "server_port": port,
        "uuid": id,
        "security": json.get("scy").and_then(Value::as_str).unwrap_or("auto"),
        "alter_id": json.get("aid").and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok())).unwrap_or(0),
    });
    let tls = json.get("tls").and_then(Value::as_str).unwrap_or("none");
    if tls == "tls" {
        let sni = json
            .get("sni")
            .and_then(Value::as_str)
            .or_else(|| json.get("host").and_then(Value::as_str))
            .unwrap_or(server);
        out["tls"] = json!({
            "enabled": true,
            "server_name": sni,
            "insecure": false,
        });
        if let Some(fp) = json.get("fp").and_then(Value::as_str) {
            if !fp.is_empty() {
                out["tls"]["utls"] = json!({"enabled": true, "fingerprint": fp});
            }
        }
    }
    let network = json.get("net").and_then(Value::as_str).unwrap_or("tcp");
    match network {
        "ws" => {
            let path = json.get("path").and_then(Value::as_str).unwrap_or("/");
            let host = json.get("host").and_then(Value::as_str).unwrap_or("");
            let mut headers = Map::new();
            if !host.is_empty() {
                headers.insert("Host".into(), Value::String(host.into()));
            }
            out["transport"] = json!({"type": "ws", "path": path, "headers": headers});
        }
        "grpc" => {
            let service = json
                .get("path")
                .and_then(Value::as_str)
                .or_else(|| json.get("serviceName").and_then(Value::as_str))
                .unwrap_or("");
            out["transport"] = json!({"type": "grpc", "service_name": service});
        }
        "h2" | "http" => {
            let path = json.get("path").and_then(Value::as_str).unwrap_or("/");
            let host = json.get("host").and_then(Value::as_str).unwrap_or("");
            out["transport"] = json!({"type": "http", "path": path, "host": [host]});
        }
        "tcp" | "raw" | "" => {}
        other => {
            return Err(format!(
                "Transport {other} is not supported by this engine."
            ));
        }
    }
    Ok(out)
}

fn shadowsocks_outbound(uri: &str) -> Result<Value, String> {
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
        body = parser::decode_base64(&body)?;
    }
    let at = body.rfind('@').ok_or("Invalid Shadowsocks credentials")?;
    let credentials = &body[..at];
    let credentials = if credentials.contains(':') {
        decode(credentials)
    } else {
        parser::decode_base64(credentials)?
    };
    let (method, password) = credentials
        .split_once(':')
        .ok_or("Invalid Shadowsocks method")?;
    let target = Url::parse(&format!("socks://{}", &body[at + 1..]))
        .map_err(|_| "Invalid Shadowsocks server.".to_string())?;
    Ok(json!({
        "type": "shadowsocks",
        "tag": "proxy",
        "server": target.host_str().unwrap_or(""),
        "server_port": target.port().unwrap_or(8388),
        "method": method,
        "password": password,
    }))
}

fn socks_outbound(url: &Url) -> Result<Value, String> {
    let mut out = json!({
        "type": "socks",
        "tag": "proxy",
        "server": host(url),
        "server_port": port(url, 1080),
    });
    if !url.username().is_empty() {
        out["username"] = Value::String(decode(url.username()));
        out["password"] = Value::String(decode(url.password().unwrap_or("")));
    }
    Ok(out)
}

fn http_outbound(url: &Url) -> Result<Value, String> {
    let mut out = json!({
        "type": "http",
        "tag": "proxy",
        "server": host(url),
        "server_port": port(url, if url.scheme() == "https" { 443 } else { 80 }),
    });
    if !url.username().is_empty() {
        out["username"] = Value::String(decode(url.username()));
        out["password"] = Value::String(decode(url.password().unwrap_or("")));
    }
    if url.scheme() == "https" {
        out["tls"] = json!({"enabled": true, "server_name": host(url), "insecure": false});
    }
    Ok(out)
}

fn hysteria2_outbound(url: &Url) -> Result<Value, String> {
    let mut password = decode(url.username());
    if let Some(extra) = url.password() {
        password.push(':');
        password.push_str(&decode(extra));
    }
    if password.is_empty() {
        return Err("Hysteria2 link has no password.".into());
    }
    let mut out = json!({
        "type": "hysteria2",
        "tag": "proxy",
        "server": host(url),
        "server_port": port(url, 443),
        "password": password,
        "tls": {
            "enabled": true,
            "server_name": query(url, "sni").unwrap_or_else(|| host(url)),
            "insecure": query(url, "insecure").as_deref() == Some("1"),
        }
    });
    if let Some(obfs) = query(url, "obfs") {
        out["obfs"] =
            json!({"type": obfs, "password": query(url, "obfs-password").unwrap_or_default()});
    }
    Ok(out)
}

fn tuic_outbound(url: &Url) -> Result<Value, String> {
    let uuid = decode(url.username());
    if uuid.is_empty() {
        return Err("TUIC link has no UUID.".into());
    }
    let mut out = json!({
        "type": "tuic",
        "tag": "proxy",
        "server": host(url),
        "server_port": port(url, 443),
        "uuid": uuid,
        "password": decode(url.password().unwrap_or("")),
        "congestion_control": query(url, "congestion_control").unwrap_or_else(|| "bbr".into()),
        "tls": {
            "enabled": true,
            "server_name": query(url, "sni").unwrap_or_else(|| host(url)),
            "insecure": query(url, "insecure").as_deref() == Some("1"),
            "alpn": query(url, "alpn").unwrap_or_else(|| "h3".into()).split(',').collect::<Vec<_>>(),
        }
    });
    if out.get("password").and_then(Value::as_str) == Some("") {
        out.as_object_mut().unwrap().remove("password");
    }
    Ok(out)
}

fn tls_options(url: &Url, default_tls: bool) -> Result<Option<Value>, String> {
    let security = query(url, "security").unwrap_or_else(|| {
        if default_tls {
            "tls".into()
        } else {
            "none".into()
        }
    });
    if security != "tls" && security != "reality" {
        return Ok(None);
    }
    let server_name = query(url, "sni")
        .or_else(|| query(url, "host"))
        .unwrap_or_else(|| host(url));
    let mut tls = json!({
        "enabled": true,
        "server_name": server_name,
        "insecure": false,
    });
    if let Some(fp) = query(url, "fp") {
        if !fp.is_empty() {
            tls["utls"] = json!({"enabled": true, "fingerprint": fp});
        }
    }
    if security == "reality" {
        let public_key = query(url, "pbk").unwrap_or_default();
        let short_id = query(url, "sid").unwrap_or_default();
        tls["reality"] = json!({
            "enabled": true,
            "public_key": public_key,
            "short_id": short_id,
        });
    }
    if let Some(alpn) = query(url, "alpn") {
        tls["alpn"] = Value::Array(
            alpn.split(',')
                .filter(|part| !part.is_empty())
                .map(|part| Value::String(part.to_string()))
                .collect(),
        );
    }
    Ok(Some(tls))
}

fn transport_options(url: &Url) -> Result<Option<Value>, String> {
    let network = query(url, "type")
        .or_else(|| query(url, "net"))
        .unwrap_or_else(|| "tcp".into());
    match network.as_str() {
        "tcp" | "raw" | "" => Ok(None),
        "ws" => {
            let mut headers = Map::new();
            if let Some(host) = query(url, "host") {
                if !host.is_empty() {
                    headers.insert("Host".into(), Value::String(host));
                }
            }
            Ok(Some(json!({
                "type": "ws",
                "path": query(url, "path").unwrap_or_else(|| "/".into()),
                "headers": headers,
            })))
        }
        "grpc" => Ok(Some(json!({
            "type": "grpc",
            "service_name": query(url, "serviceName").or_else(|| query(url, "path")).unwrap_or_default(),
        }))),
        "h2" | "http" => Ok(Some(json!({
            "type": "http",
            "path": query(url, "path").unwrap_or_else(|| "/".into()),
            "host": [query(url, "host").unwrap_or_default()],
        }))),
        other => Err(format!(
            "Transport {other} is not supported by this engine."
        )),
    }
}

pub fn build_config(outbound: &Value, options: &ConfigOptions) -> Value {
    let mode = if options.mode.is_empty() {
        "proxy"
    } else {
        &options.mode
    };
    let port = if options.local_port == 0 {
        10808
    } else {
        options.local_port
    };
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "local",
        "listen": "127.0.0.1",
        "listen_port": port,
    })];
    let mut rules = Vec::new();
    let ipv4_only = mode == "tun" && !options.tun_ipv6;

    if mode == "tun" {
        inbounds.insert(
            0,
            json!({
                "type": "tun",
                "tag": "tun",
                "interface_name": "Latch-TUN",
                "address": ["172.29.255.1/30", "fdfe:dcba:9876::1/126"],
                "stack": if options.tun_stack.is_empty() { "gvisor" } else { options.tun_stack.as_str() },
                "mtu": if options.tun_mtu == 0 { 1400 } else { options.tun_mtu },
                "auto_route": true,
                "strict_route": true,
                "dns_mode": "hijack",
            }),
        );
        rules.push(json!({"port": 53, "action": "hijack-dns"}));
        if ipv4_only {
            rules.push(json!({"ip_version": 6, "action": "reject"}));
        }
    }

    let split = options.split_tunnel.clone().unwrap_or_default();
    let mut final_outbound = if split.mode == "include" {
        "direct".to_string()
    } else {
        "proxy".to_string()
    };
    if split.mode == "advanced" {
        rules.push(
            json!({"action": "sniff", "sniffer": ["http", "tls", "quic"], "timeout": "100ms"}),
        );
        if let Ok(value) = serde_json::to_value(&split) {
            if let Ok(compiled) = crate::routing::compile_routing(&value) {
                if let Some(advanced) = compiled["rules"].as_array() {
                    rules.extend(advanced.clone());
                }
                if let Some(action) = compiled["final"].as_str() {
                    final_outbound = action.to_string();
                }
            }
        }
    }
    let has_ips = split.mode != "off" && !split.ips.is_empty();
    if has_ips {
        rules.push(json!({"action": "resolve"}));
    }
    if split.mode == "exclude" && has_ips {
        rules.push(json!({
            "ip_cidr": split.ips.iter().map(|ip| if ip.contains('/') { ip.clone() } else { format!("{ip}/32") }).collect::<Vec<_>>(),
            "action": "route",
            "outbound": "direct",
        }));
    } else if split.mode == "include" && has_ips {
        rules.push(json!({
            "ip_cidr": split.ips.iter().map(|ip| if ip.contains('/') { ip.clone() } else { format!("{ip}/32") }).collect::<Vec<_>>(),
            "action": "route",
            "outbound": "proxy",
        }));
    }

    let mut servers = vec![json!({
        "type": "https",
        "tag": "remote",
        "server": "1.1.1.1",
        "tls": {"enabled": true, "server_name": "cloudflare-dns.com"},
        "detour": "proxy",
    })];
    if options.service_mode {
        servers.push(json!({
            "type": "https",
            "tag": "bootstrap",
            "server": "1.1.1.1",
            "tls": {"enabled": true, "server_name": "cloudflare-dns.com"},
            "detour": "direct",
        }));
    }

    let route = if let Some(interface) = options.default_interface.as_deref() {
        json!({
            "default_interface": interface,
            "default_domain_resolver": if ipv4_only { json!({"server": "remote", "strategy": "ipv4_only"}) } else { json!("remote") },
            "rules": rules,
            "final": final_outbound.clone(),
        })
    } else {
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": if ipv4_only { json!({"server": "remote", "strategy": "ipv4_only"}) } else { json!("remote") },
            "rules": rules,
            "final": final_outbound.clone(),
        })
    };

    let mut config = json!({
        "log": {"level": "info", "timestamp": false},
        "dns": {
            "servers": servers,
            "final": "remote",
        },
        "inbounds": inbounds,
        "outbounds": [outbound.clone(), {"type": "direct", "tag": "direct"}],
        "route": route,
    });
    if ipv4_only {
        config["dns"]["strategy"] = json!("ipv4_only");
    }
    config
}

fn host(url: &Url) -> String {
    url.host_str()
        .unwrap_or("")
        .trim_matches(['[', ']'])
        .to_string()
}

fn port(url: &Url, default: u16) -> u16 {
    url.port().unwrap_or(default)
}

fn query(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

fn decode(value: &str) -> String {
    percent_decode_str(value).decode_utf8_lossy().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_vless_websocket_outbound() {
        let outbound = to_outbound(
            "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls&type=ws&path=%2Fws&sni=example.com#Tokyo",
        )
        .unwrap();
        assert_eq!(outbound["type"], "vless");
        assert_eq!(outbound["server"], "example.com");
        assert_eq!(outbound["server_port"], 443);
        assert_eq!(outbound["tls"]["enabled"], true);
        assert_eq!(outbound["transport"]["type"], "ws");
        assert_eq!(outbound["transport"]["path"], "/ws");
    }

    #[test]
    fn builds_full_tun_config() {
        let outbound = to_outbound("trojan://secret@example.com:443#Test").unwrap();
        let config = build_config(
            &outbound,
            &ConfigOptions {
                mode: "tun".into(),
                local_port: 10808,
                split_tunnel: Some(SplitTunnel::default()),
                tun_stack: "gvisor".into(),
                tun_mtu: 1400,
                tun_ipv6: false,
                service_mode: false,
                default_interface: None,
            },
        );
        assert_eq!(config["inbounds"][0]["type"], "tun");
        assert_eq!(config["inbounds"][0]["interface_name"], "Latch-TUN");
        assert_eq!(config["inbounds"][1]["type"], "mixed");
        assert_eq!(config["route"]["final"], "proxy");
    }

    #[test]
    fn rejects_hysteria_one() {
        assert!(to_outbound("hysteria://example.com:443").is_err());
    }
}
