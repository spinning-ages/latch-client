use crate::models::{
    ProfileFull, ProfileMeta, Settings, SplitTunnel, StateFile, Subscription, SubscriptionView,
};
use crate::parser;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileInput {
    pub name: String,
    pub protocol: String,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub meta: Value,
    #[serde(default)]
    pub raw: String,
}

pub struct Store {
    pub profiles_dir: PathBuf,
    file: PathBuf,
    state: StateFile,
}

impl Store {
    pub fn new(data_dir: PathBuf) -> Result<Self, String> {
        let dir = data_dir;
        let profiles_dir = dir.join("profiles");
        fs::create_dir_all(&profiles_dir).map_err(|e| e.to_string())?;
        let file = dir.join("state.json");
        let mut state = read_state(&file).unwrap_or_default();
        if state.settings.theme == "mono" {
            state.settings.theme = "dark".into();
        }
        Ok(Self {
            profiles_dir,
            file,
            state,
        })
    }

    pub fn settings(&self) -> Settings {
        self.state.settings.clone()
    }

    pub fn split_tunnel(&self) -> SplitTunnel {
        self.state.split_tunnel.clone()
    }

    pub fn list_profiles(&self) -> Vec<ProfileMeta> {
        let mut profiles = self.state.profiles.clone();
        profiles.sort_by_key(|profile| profile.created_at);
        profiles
    }

    pub fn get_profile(&self, id: &str) -> Result<ProfileFull, String> {
        let profile = self
            .state
            .profiles
            .iter()
            .find(|profile| profile.id == id)
            .cloned()
            .ok_or_else(|| "Profile not found.".to_string())?;
        let raw = fs::read_to_string(self.profile_path(id)).ok();
        Ok(ProfileFull { meta: profile, raw })
    }

    pub fn add_profile(&mut self, input: ProfileInput) -> Result<ProfileMeta, String> {
        if !["wireguard", "openvpn"].contains(&input.protocol.as_str()) {
            crate::singbox::to_outbound(&input.raw)?;
        }
        let id = Uuid::new_v4().to_string();
        let meta = ProfileMeta {
            id: id.clone(),
            name: input.name,
            protocol: input.protocol,
            server: input.server,
            endpoint: input.endpoint,
            meta: input.meta,
            subscription_id: None,
            subscription_key: None,
            subscription_orphan: None,
            created_at: now_ms(),
            updated_at: None,
        };
        write_atomic(&self.profile_path(&id), input.raw.as_bytes())?;
        self.state.profiles.push(meta.clone());
        self.save()?;
        Ok(meta)
    }

    pub fn remove_profile(&mut self, id: &str) -> Result<(), String> {
        if !self.state.profiles.iter().any(|profile| profile.id == id) {
            return Err("Profile not found.".into());
        }
        self.state.profiles.retain(|profile| profile.id != id);
        if self.state.settings.startup_profile_id == id {
            self.state.settings.startup_profile_id.clear();
            self.state.settings.auto_connect = false;
        }
        if self.state.settings.last_profile_id == id {
            self.state.settings.last_profile_id.clear();
        }
        let _ = fs::remove_file(self.profile_path(id));
        self.save()
    }

    pub fn update_profile(
        &mut self,
        id: &str,
        name: &str,
        raw: &str,
    ) -> Result<ProfileFull, String> {
        if raw.trim().is_empty() || raw.len() > 2 * 1024 * 1024 {
            return Err("Enter a configuration smaller than 2 MB.".into());
        }
        let raw = raw.trim();
        let existing = self
            .state
            .profiles
            .iter()
            .find(|profile| profile.id == id)
            .cloned()
            .ok_or_else(|| "Profile not found.".to_string())?;
        let file_name = if existing.protocol == "openvpn" {
            "profile.ovpn"
        } else {
            "profile.conf"
        };
        let parsed = parser::parse(raw, file_name)?;
        if !["wireguard", "openvpn"].contains(&parsed.protocol.as_str()) {
            crate::singbox::to_outbound(raw)?;
        }
        let replacement = ProfileInput {
            name: if name.trim().is_empty() {
                parsed.name.clone().unwrap_or_else(|| existing.name.clone())
            } else {
                name.trim().chars().take(160).collect()
            },
            protocol: parsed.protocol.clone(),
            server: parsed.server.clone(),
            endpoint: if parsed.endpoint.is_empty() {
                parsed.server.clone()
            } else {
                parsed.endpoint.clone()
            },
            meta: serde_json::json!({
                "address": parsed.address,
                "dns": parsed.dns,
                "transport": parsed.transport,
                "cipher": parsed.cipher,
            }),
            raw: raw.to_string(),
        };

        if existing.subscription_id.is_some() {
            let created = self.add_profile(replacement)?;
            return self.get_profile(&created.id);
        }

        write_atomic(&self.profile_path(id), replacement.raw.as_bytes())?;
        let profile = self
            .state
            .profiles
            .iter_mut()
            .find(|profile| profile.id == id)
            .expect("profile exists");
        profile.name = replacement.name;
        profile.protocol = replacement.protocol;
        profile.server = replacement.server;
        profile.endpoint = replacement.endpoint;
        profile.meta = replacement.meta;
        profile.updated_at = Some(now_ms());
        self.save()?;
        self.get_profile(id)
    }

    pub fn profile_path(&self, id: &str) -> PathBuf {
        self.profiles_dir.join(format!("{}.conf", id))
    }

    pub fn list_subscriptions(&self) -> Vec<SubscriptionView> {
        self.state
            .subscriptions
            .iter()
            .map(|subscription| SubscriptionView {
                id: subscription.id.clone(),
                name: subscription.name.clone(),
                interval_hours: subscription.interval_hours,
                last_updated: subscription.last_updated,
                last_attempt: subscription.last_attempt,
                update_error: subscription.update_error.clone(),
                skipped: subscription.skipped,
                user_info: subscription.user_info.clone(),
                host: url::Url::parse(&subscription.url)
                    .ok()
                    .and_then(|url| url.host_str().map(str::to_string))
                    .unwrap_or_default(),
                count: self
                    .state
                    .profiles
                    .iter()
                    .filter(|profile| {
                        profile.subscription_id.as_deref() == Some(&subscription.id)
                            && profile.subscription_orphan != Some(true)
                    })
                    .count(),
            })
            .collect()
    }

    pub fn add_subscription(
        &mut self,
        name: &str,
        url: &str,
        interval_hours: u32,
    ) -> Result<String, String> {
        let url = crate::subscriptions::validate_url(url)?;
        if ![0, 4, 12, 24].contains(&interval_hours) {
            return Err("Choose a supported update interval.".into());
        }
        if self.state.subscriptions.len() >= 30 {
            return Err("Use at most 30 subscriptions.".into());
        }
        if self
            .state
            .subscriptions
            .iter()
            .any(|subscription| subscription.url == url)
        {
            return Err("This subscription is already added.".into());
        }
        let host = url::Url::parse(&url)
            .ok()
            .and_then(|parsed| parsed.host_str().map(str::to_string))
            .unwrap_or_default();
        let id = Uuid::new_v4().to_string();
        let name = if name.trim().is_empty() {
            host.chars().take(100).collect()
        } else {
            name.trim().chars().take(100).collect()
        };
        self.state.subscriptions.push(Subscription {
            id: id.clone(),
            name,
            url,
            interval_hours,
            last_updated: None,
            last_attempt: None,
            update_error: None,
            skipped: None,
            user_info: None,
        });
        self.save()?;
        Ok(id)
    }

    pub fn subscription_failed(&mut self, id: &str, message: &str) {
        if let Some(subscription) = self
            .state
            .subscriptions
            .iter_mut()
            .find(|subscription| subscription.id == id)
        {
            subscription.last_attempt = Some(now_ms());
            subscription.update_error = Some(message.to_string());
            let _ = self.save();
        }
    }

    pub fn remove_subscription(
        &mut self,
        id: &str,
        active_id: Option<&str>,
    ) -> Result<Vec<SubscriptionView>, String> {
        if self.state.profiles.iter().any(|profile| {
            profile.subscription_id.as_deref() == Some(id) && active_id == Some(profile.id.as_str())
        }) {
            return Err(
                "Disconnect this subscription profile before removing its subscription.".into(),
            );
        }
        if !self
            .state
            .subscriptions
            .iter()
            .any(|subscription| subscription.id == id)
        {
            return Err("Subscription not found.".into());
        }
        let profile_ids: Vec<String> = self
            .state
            .profiles
            .iter()
            .filter(|profile| profile.subscription_id.as_deref() == Some(id))
            .map(|profile| profile.id.clone())
            .collect();
        for profile_id in profile_ids {
            self.remove_profile(&profile_id)?;
        }
        self.state
            .subscriptions
            .retain(|subscription| subscription.id != id);
        self.save()?;
        Ok(self.list_subscriptions())
    }

    pub fn subscription_interval(
        &mut self,
        id: &str,
        interval_hours: u32,
    ) -> Result<Vec<SubscriptionView>, String> {
        if ![0, 4, 12, 24].contains(&interval_hours) {
            return Err("Choose a supported update interval.".into());
        }
        let subscription = self
            .state
            .subscriptions
            .iter_mut()
            .find(|subscription| subscription.id == id)
            .ok_or_else(|| "Subscription not found.".to_string())?;
        subscription.interval_hours = interval_hours;
        self.save()?;
        Ok(self.list_subscriptions())
    }

    pub fn sync_subscription(
        &mut self,
        id: &str,
        entries: Vec<crate::subscriptions::FeedEntry>,
        skipped: u32,
        user_info: Value,
        active_id: Option<&str>,
    ) -> Result<SubscriptionView, String> {
        if !self
            .state
            .subscriptions
            .iter()
            .any(|subscription| subscription.id == id)
        {
            return Err("Subscription no longer exists.".into());
        }

        let old: Vec<ProfileMeta> = self
            .state
            .profiles
            .iter()
            .filter(|profile| profile.subscription_id.as_deref() == Some(id))
            .cloned()
            .collect();
        let mut updated = Vec::new();

        for entry in entries {
            let existing = old
                .iter()
                .find(|profile| profile.subscription_key.as_deref() == Some(entry.key.as_str()));
            let profile_id = existing
                .map(|profile| profile.id.clone())
                .unwrap_or_else(|| Uuid::new_v4().to_string());
            write_atomic(&self.profile_path(&profile_id), entry.raw.as_bytes())?;
            updated.push(ProfileMeta {
                id: profile_id,
                name: entry.name,
                protocol: entry.protocol,
                server: entry.server,
                endpoint: entry.endpoint,
                meta: Value::Object(Map::new()),
                subscription_id: Some(id.to_string()),
                subscription_key: Some(entry.key),
                subscription_orphan: None,
                created_at: existing
                    .map(|profile| profile.created_at)
                    .unwrap_or_else(now_ms),
                updated_at: None,
            });
        }

        let retained: Vec<String> = updated.iter().map(|profile| profile.id.clone()).collect();
        let removed: Vec<ProfileMeta> = old
            .iter()
            .filter(|profile| {
                !retained.contains(&profile.id) && active_id != Some(profile.id.as_str())
            })
            .cloned()
            .collect();
        let active_orphan = old.iter().find(|profile| {
            active_id == Some(profile.id.as_str()) && !retained.contains(&profile.id)
        });

        self.state
            .profiles
            .retain(|profile| profile.subscription_id.as_deref() != Some(id));
        self.state.profiles.extend(updated);
        if let Some(mut orphan) = active_orphan.cloned() {
            orphan.subscription_orphan = Some(true);
            self.state.profiles.push(orphan);
        }

        for profile in &removed {
            if self.state.settings.startup_profile_id == profile.id {
                self.state.settings.startup_profile_id.clear();
                self.state.settings.auto_connect = false;
            }
            if self.state.settings.last_profile_id == profile.id {
                self.state.settings.last_profile_id.clear();
            }
        }

        if let Some(subscription) = self
            .state
            .subscriptions
            .iter_mut()
            .find(|subscription| subscription.id == id)
        {
            subscription.last_updated = Some(now_ms());
            subscription.last_attempt = Some(now_ms());
            subscription.update_error = None;
            subscription.skipped = Some(skipped);
            subscription.user_info = Some(user_info);
        }

        self.save()?;
        for profile in removed {
            let _ = fs::remove_file(self.profile_path(&profile.id));
        }

        Ok(self
            .list_subscriptions()
            .into_iter()
            .find(|subscription| subscription.id == id)
            .expect("subscription exists"))
    }

    pub fn get_subscription(&self, id: &str) -> Option<Subscription> {
        self.state
            .subscriptions
            .iter()
            .find(|subscription| subscription.id == id)
            .cloned()
    }

    pub fn due_subscriptions(&self, now: u64) -> Vec<Subscription> {
        self.state
            .subscriptions
            .iter()
            .filter(|subscription| {
                subscription.interval_hours > 0
                    && subscription.last_updated.is_none_or(|last| {
                        now.saturating_sub(last) >= subscription.interval_hours as u64 * 3_600_000
                    })
                    && subscription
                        .last_attempt
                        .is_none_or(|last| now.saturating_sub(last) >= 15 * 60_000)
            })
            .cloned()
            .collect()
    }

    pub fn update_settings(&mut self, patch: Value) -> Result<Settings, String> {
        let patch = patch
            .as_object()
            .ok_or_else(|| "Settings patch must be an object.".to_string())?;
        let known = [
            "theme",
            "opacity",
            "autoReconnect",
            "killSwitch",
            "connectionMode",
            "localPort",
            "testUrl",
            "tunStack",
            "tunMtu",
            "tunIPv6",
            "autoStart",
            "startMinimized",
            "autoConnect",
            "startupProfileId",
            "lastProfileId",
            "closeToTray",
            "retryDelay",
            "retryLimit",
            "serviceMode",
            "serviceAutoStart",
            "keepServiceRunning",
        ];
        for key in patch.keys() {
            if !known.contains(&key.as_str()) {
                return Err(format!("Unknown setting: {}", key));
            }
        }

        let mut current = serde_json::to_value(&self.state.settings).map_err(|e| e.to_string())?;
        let current = current
            .as_object_mut()
            .ok_or_else(|| "Invalid settings state.".to_string())?;
        current.extend(patch.clone());
        let next: Settings =
            serde_json::from_value(Value::Object(current.clone())).map_err(|e| e.to_string())?;

        if next.opacity < 55 || next.opacity > 100 {
            return Err("opacity must be between 55 and 100.".into());
        }
        if next.local_port < 1024 {
            return Err("localPort must be between 1024 and 65535.".into());
        }
        if next.retry_delay < 3 || next.retry_delay > 120 {
            return Err("retryDelay must be between 3 and 120.".into());
        }
        if next.retry_limit < 1 || next.retry_limit > 20 {
            return Err("retryLimit must be between 1 and 20.".into());
        }
        if next.tun_mtu < 1280 || next.tun_mtu > 9000 {
            return Err("tunMtu must be between 1280 and 9000.".into());
        }
        if !["proxy", "tun", "manual"].contains(&next.connection_mode.as_str()) {
            return Err("Invalid connection mode.".into());
        }
        if !["gvisor", "mixed", "system"].contains(&next.tun_stack.as_str()) {
            return Err("Choose a supported TUN network stack.".into());
        }
        let test_url = url::Url::parse(&next.test_url)
            .map_err(|_| "Connection check URL must be HTTPS without credentials.".to_string())?;
        if test_url.scheme() != "https"
            || !test_url.username().is_empty()
            || test_url.password().is_some()
        {
            return Err("Connection check URL must be HTTPS without credentials.".into());
        }
        if next.service_mode && next.connection_mode != "tun" {
            return Err("Choose Full TUN before enabling the Windows service.".into());
        }
        if next.auto_connect && next.startup_profile_id.is_empty() {
            return Err("Choose an automatic connection profile first.".into());
        }
        if patch.get("killSwitch").and_then(Value::as_bool) == Some(true) {
            return Err("Kill switch is not available in this version.".into());
        }
        if !["dark", "light", "system"].contains(&next.theme.as_str()) {
            return Err("Invalid theme.".into());
        }
        if !next.startup_profile_id.is_empty()
            && !self
                .state
                .profiles
                .iter()
                .any(|profile| profile.id == next.startup_profile_id)
        {
            return Err("Selected profile no longer exists.".into());
        }
        if !next.last_profile_id.is_empty()
            && !self
                .state
                .profiles
                .iter()
                .any(|profile| profile.id == next.last_profile_id)
        {
            return Err("Selected profile no longer exists.".into());
        }

        self.state.settings = next.clone();
        self.save()?;
        Ok(next)
    }

    pub fn update_split_tunnel(&mut self, patch: Value) -> Result<SplitTunnel, String> {
        let patch = patch
            .as_object()
            .ok_or_else(|| "Split tunnel patch must be an object.".to_string())?;
        let current = serde_json::to_value(&self.state.split_tunnel).map_err(|e| e.to_string())?;
        let mut merged = current
            .as_object()
            .cloned()
            .ok_or_else(|| "Invalid split tunnel state.".to_string())?;
        merged.extend(patch.clone());
        let mut next: SplitTunnel =
            serde_json::from_value(Value::Object(merged)).map_err(|e| e.to_string())?;

        if !["off", "include", "exclude", "advanced"].contains(&next.mode.as_str()) {
            return Err("Invalid split mode.".into());
        }
        if patch.contains_key("ips") {
            next.ips = next
                .ips
                .iter()
                .map(|ip| ip.trim().to_string())
                .filter(|ip| !ip.is_empty())
                .collect();
            next.ips.sort();
            next.ips.dedup();
            for ip in &next.ips {
                validate_ipv4_network(ip)?;
            }
        }
        if patch.contains_key("rules") || patch.contains_key("final") || next.mode == "advanced" {
            let value = serde_json::to_value(&next).map_err(|e| e.to_string())?;
            let (rules, final_action) = crate::routing::validate_routing(&value)?;
            next.rules = rules;
            next.final_action = final_action;
        }

        self.state.split_tunnel = next.clone();
        self.save()?;
        Ok(next)
    }

    fn save(&self) -> Result<(), String> {
        let json = serde_json::to_string_pretty(&self.state).map_err(|e| e.to_string())?;
        write_atomic(&self.file, json.as_bytes())
    }
}

fn read_state(path: &Path) -> Option<StateFile> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension(format!(
        "{}.tmp",
        path.extension().and_then(|ext| ext.to_str()).unwrap_or("")
    ));
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

fn validate_ipv4_network(value: &str) -> Result<(), String> {
    let (host, prefix) = match value.split_once('/') {
        Some((host, prefix)) => (host, Some(prefix)),
        None => (value, None),
    };
    if host.parse::<std::net::Ipv4Addr>().is_err() {
        return Err("Enter a valid IPv4 address or network, for example 192.168.1.0/24.".into());
    }
    if let Some(prefix) = prefix {
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| "Enter a valid IPv4 prefix.".to_string())?;
        if prefix > 32 {
            return Err("Enter a valid IPv4 prefix.".into());
        }
    }
    Ok(())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}
