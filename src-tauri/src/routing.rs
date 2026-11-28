use serde_json::{Map, Value, json};
use std::net::IpAddr;

const TYPES: &[&str] = &[
    "domain",
    "domain_suffix",
    "domain_keyword",
    "ip_cidr",
    "process_name",
    "process_path",
    "port",
    "network",
    "private",
];

pub fn validate_routing(input: &Value) -> Result<(Vec<Value>, Value), String> {
    let final_action = input
        .get("final")
        .and_then(Value::as_str)
        .unwrap_or("proxy");
    if !["proxy", "direct", "block"].contains(&final_action) {
        return Err("Choose a default routing action.".into());
    }
    let rules = input
        .get("rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if rules.len() > 200 {
        return Err("Use at most 200 routing rules.".into());
    }

    let mut normalized = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        let fail = |message: &str| format!("Rule {}: {message}", index + 1);
        let rule_type = rule
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("unknown match type."))?;
        if !TYPES.contains(&rule_type) {
            return Err(fail("unknown match type."));
        }
        let action = rule
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| fail("choose an action."))?;
        if !["proxy", "direct", "block"].contains(&action) {
            return Err(fail("choose an action."));
        }
        if let Some(enabled) = rule.get("enabled") {
            if !enabled.is_boolean() {
                return Err(fail("invalid enabled state."));
            }
        }
        let network = rule.get("network").and_then(Value::as_str).unwrap_or("any");
        if !["any", "tcp", "udp"].contains(&network) {
            return Err(fail("choose TCP, UDP or Any."));
        }
        if rule_type == "network" && network != "any" {
            return Err(fail("use Any transport when matching TCP / UDP directly."));
        }

        let mut values: Vec<String> = rule
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or("")
            .split(['\n', ','])
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .collect();
        if rule_type == "private" {
            values.clear();
        } else if values.is_empty() || values.len() > 100 {
            return Err(fail("enter between 1 and 100 values."));
        }

        let mut cleaned = Vec::new();
        for mut value in values {
            if value.len() > 512 || value.chars().any(|c| c.is_control()) {
                return Err(fail("invalid value."));
            }
            if ["domain", "domain_suffix"].contains(&rule_type) {
                value = value
                    .trim_start_matches("*.")
                    .trim_start_matches('.')
                    .to_string();
                let ascii = idna::domain_to_ascii(&value)
                    .map_err(|_| fail("enter a domain without a URL or path."))?;
                let ascii = ascii.to_lowercase();
                if ascii.is_empty()
                    || ascii.len() > 253
                    || !ascii.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                    })
                {
                    return Err(fail("enter a domain without a URL or path."));
                }
                value = ascii;
            }
            if rule_type == "ip_cidr" {
                let mut parts = value.split('/');
                let host = parts.next().unwrap_or("");
                let prefix = parts.next();
                if parts.next().is_some() {
                    return Err(fail("enter a valid IPv4/IPv6 address or network."));
                }
                let ip: IpAddr = host
                    .parse()
                    .map_err(|_| fail("enter a valid IPv4/IPv6 address or network."))?;
                if let Some(prefix) = prefix {
                    let prefix: u8 = prefix
                        .parse()
                        .map_err(|_| fail("enter a valid IPv4/IPv6 address or network."))?;
                    let max = if ip.is_ipv4() { 32 } else { 128 };
                    if prefix > max {
                        return Err(fail("enter a valid IPv4/IPv6 address or network."));
                    }
                }
            }
            if rule_type == "port" {
                let valid = value
                    .split(['-', ':'])
                    .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()));
                if !valid {
                    return Err(fail("use a port or range such as 8000-9000."));
                }
                let parts: Vec<u32> = value
                    .split(['-', ':'])
                    .filter_map(|part| part.parse().ok())
                    .collect();
                let first = parts.first().copied().unwrap_or(0);
                let last = parts.last().copied().unwrap_or(first);
                if first < 1 || last > 65535 || first > last {
                    return Err(fail("ports must be between 1 and 65535."));
                }
                value = if first == last {
                    first.to_string()
                } else {
                    format!("{}:{}", first, last)
                };
            }
            if rule_type == "network" && !["tcp", "udp"].contains(&value.as_str()) {
                return Err(fail("use tcp or udp."));
            }
            if rule_type == "process_name" && (value.contains('\\') || value.contains('/')) {
                return Err(fail("use an executable name, or select Process path."));
            }
            if rule_type == "process_path" && !is_absolute_windows_path(&value) {
                return Err(fail("use an absolute Windows path."));
            }
            cleaned.push(value);
        }
        cleaned.sort();
        cleaned.dedup();

        normalized.push(json!({
            "type": rule_type,
            "value": cleaned.join("\n"),
            "action": action,
            "network": network,
            "enabled": rule.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        }));
    }

    Ok((normalized, Value::String(final_action.to_string())))
}

pub fn compile_routing(input: &Value) -> Result<Value, String> {
    let (rules, final_action) = validate_routing(input)?;
    let final_action = final_action.as_str().unwrap_or("proxy");
    let mut compiled = Vec::new();

    for rule in rules {
        if !rule.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
            continue;
        }
        let rule_type = rule.get("type").and_then(Value::as_str).unwrap_or("");
        let action = rule
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("proxy");
        let network = rule.get("network").and_then(Value::as_str).unwrap_or("any");
        let values: Vec<String> = rule
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or("")
            .lines()
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .collect();

        let mut matched = Map::new();
        if rule_type == "private" || rule_type == "ip_cidr" {
            compiled.push(json!({"action": "resolve"}));
        }
        if rule_type == "private" {
            matched.insert("ip_is_private".into(), Value::Bool(true));
        } else if rule_type == "port" {
            let ports: Vec<u64> = values
                .iter()
                .filter(|value| !value.contains(':'))
                .filter_map(|value| value.parse().ok())
                .collect();
            let ranges: Vec<String> = values
                .iter()
                .filter(|value| value.contains(':'))
                .cloned()
                .collect();
            if !ports.is_empty() {
                matched.insert("port".into(), json!(ports));
            }
            if !ranges.is_empty() {
                matched.insert("port_range".into(), json!(ranges));
            }
        } else {
            matched.insert(rule_type.to_string(), json!(values));
        }
        if network != "any" {
            matched.insert("network".into(), json!([network]));
        }
        if action == "block" {
            matched.insert("action".into(), json!("reject"));
        } else {
            matched.insert("action".into(), json!("route"));
            matched.insert("outbound".into(), json!(action));
        }
        compiled.push(Value::Object(matched));
    }

    if final_action == "block" {
        compiled.push(json!({"action": "reject"}));
    }
    Ok(json!({
        "rules": compiled,
        "final": if final_action == "block" { "direct" } else { final_action },
    }))
}

fn is_absolute_windows_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/'))
        || value.starts_with("\\\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_port_and_domain_rules() {
        let input = json!({
            "final": "proxy",
            "rules": [
                {"type": "domain_suffix", "value": "example.com", "action": "direct", "network": "any", "enabled": true},
                {"type": "port", "value": "8000-9000", "action": "block", "network": "tcp", "enabled": true}
            ]
        });
        let compiled = compile_routing(&input).unwrap();
        assert_eq!(compiled["rules"][0]["domain_suffix"][0], "example.com");
        assert_eq!(compiled["rules"][1]["port_range"][0], "8000:9000");
        assert_eq!(compiled["rules"][1]["action"], "reject");
    }

    #[test]
    fn rejects_invalid_network_rule() {
        let input = json!({
            "final": "proxy",
            "rules": [{"type": "network", "value": "tcp", "action": "direct", "network": "tcp"}]
        });
        assert!(validate_routing(&input).is_err());
    }
}
