use crate::models::SplitTunnel;
use serde::{Deserialize, Serialize};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedRoute {
    pub net: String,
    pub mask: String,
    pub gateway: String,
}

pub fn apply_to_wireguard_config(config: &str, split: &SplitTunnel) -> String {
    if split.mode != "include" || split.ips.is_empty() {
        return config.to_string();
    }
    let allowed = split.ips.join(", ");
    config
        .lines()
        .map(|line| {
            if line
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("allowedips")
            {
                format!("AllowedIPs = {allowed}")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub async fn get_default_gateway() -> Option<String> {
    let output = command("route")
        .args(["print", "0.0.0.0"])
        .output()
        .await
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut best: Option<(String, u32)> = None;
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 || cols[0] != "0.0.0.0" || cols[1] != "0.0.0.0" {
            continue;
        }
        let gateway = cols[2];
        if gateway == "On-link" || gateway.is_empty() {
            continue;
        }
        let metric = cols
            .get(4)
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(9999);
        if best
            .as_ref()
            .map(|(_, current)| metric < *current)
            .unwrap_or(true)
        {
            best = Some((gateway.to_string(), metric));
        }
    }
    best.map(|(gateway, _)| gateway)
}

pub async fn add_exclude_routes(split: &SplitTunnel) -> Result<Vec<AppliedRoute>, String> {
    if split.mode != "exclude" || split.ips.is_empty() {
        return Ok(Vec::new());
    }
    let Some(gateway) = get_default_gateway().await else {
        return Err("Split-tunnel: could not determine the physical gateway.".into());
    };
    let mut applied = Vec::new();
    for cidr in &split.ips {
        let (net, prefix) = match cidr.split_once('/') {
            Some((net, prefix)) => (net, prefix.parse::<u8>().unwrap_or(32)),
            None => (cidr.as_str(), 32),
        };
        let mask = prefix_to_mask(prefix)?;
        let output = command("route")
            .args(["add", net, "mask", &mask, &gateway, "metric", "1"])
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if !output.status.success() {
            remove_exclude_routes(&applied).await;
            return Err(format!(
                "Could not add route for {cidr}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        applied.push(AppliedRoute {
            net: net.to_string(),
            mask,
            gateway: gateway.clone(),
        });
    }
    Ok(applied)
}

pub async fn remove_exclude_routes(applied: &[AppliedRoute]) {
    for route in applied {
        let _ = command("route")
            .args(["delete", &route.net, "mask", &route.mask, &route.gateway])
            .output()
            .await;
    }
}

fn prefix_to_mask(prefix: u8) -> Result<String, String> {
    if prefix > 32 {
        return Err("Invalid IPv4 prefix.".into());
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ok([24, 16, 8, 0]
        .iter()
        .map(|shift| ((mask >> shift) & 0xff).to_string())
        .collect::<Vec<_>>()
        .join("."))
}

fn command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_allowed_ips_for_include_mode() {
        let split = SplitTunnel {
            mode: "include".into(),
            ips: vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()],
            ..SplitTunnel::default()
        };
        let config = "[Interface]\nAllowedIPs = 0.0.0.0/0\n";
        assert!(
            apply_to_wireguard_config(config, &split)
                .contains("AllowedIPs = 10.0.0.0/8, 192.168.0.0/16")
        );
    }

    #[test]
    fn prefix_masks_are_valid() {
        assert_eq!(prefix_to_mask(24).unwrap(), "255.255.255.0");
        assert_eq!(prefix_to_mask(0).unwrap(), "0.0.0.0");
    }
}
