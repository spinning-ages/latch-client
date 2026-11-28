use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub theme: String,
    pub opacity: u32,
    pub auto_reconnect: bool,
    pub kill_switch: bool,
    pub connection_mode: String,
    pub local_port: u16,
    pub test_url: String,
    pub tun_stack: String,
    pub tun_mtu: u32,
    #[serde(rename = "tunIPv6")]
    pub tun_ipv6: bool,
    pub auto_start: bool,
    pub start_minimized: bool,
    pub auto_connect: bool,
    pub startup_profile_id: String,
    pub last_profile_id: String,
    pub close_to_tray: bool,
    pub retry_delay: u32,
    pub retry_limit: u32,
    pub service_mode: bool,
    pub service_auto_start: bool,
    pub keep_service_running: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            opacity: 100,
            auto_reconnect: true,
            kill_switch: false,
            connection_mode: "proxy".into(),
            local_port: 10808,
            test_url: "https://cp.cloudflare.com/generate_204".into(),
            tun_stack: "gvisor".into(),
            tun_mtu: 1400,
            tun_ipv6: false,
            auto_start: false,
            start_minimized: false,
            auto_connect: false,
            startup_profile_id: String::new(),
            last_profile_id: String::new(),
            close_to_tray: true,
            retry_delay: 3,
            retry_limit: 5,
            service_mode: false,
            service_auto_start: false,
            keep_service_running: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ProfileMeta {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub endpoint: String,
    #[serde(default)]
    pub meta: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subscription_orphan: Option<bool>,
    pub created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileFull {
    #[serde(flatten)]
    pub meta: ProfileMeta,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub interval_hours: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_updated: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_attempt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_info: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionView {
    pub id: String,
    pub name: String,
    pub interval_hours: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_updated: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_attempt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_info: Option<Value>,
    pub host: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SplitTunnel {
    pub mode: String,
    pub apps: Vec<String>,
    pub ips: Vec<String>,
    #[serde(default)]
    pub rules: Vec<Value>,
    #[serde(rename = "final")]
    pub final_action: Value,
}

impl Default for SplitTunnel {
    fn default() -> Self {
        Self {
            mode: "off".into(),
            apps: Vec::new(),
            ips: Vec::new(),
            rules: Vec::new(),
            final_action: Value::Null,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct StateFile {
    pub profiles: Vec<ProfileMeta>,
    pub settings: Settings,
    pub split_tunnel: SplitTunnel,
    pub subscriptions: Vec<Subscription>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedConfig {
    pub protocol: String,
    pub server: String,
    pub endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
}

pub const PROTOCOLS: &[&str] = &[
    "wireguard",
    "openvpn",
    "ikev2",
    "shadowsocks",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
    "tuic",
    "socks",
    "http",
    "unknown",
];
