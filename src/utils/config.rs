use base64::Engine;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use toml_edit::{Array, DocumentMut, Item, Table, Value};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ConfigFile {
    pub tcp_bind: Option<SocketAddr>,
    pub quic_bind: Option<SocketAddr>,
    pub ws_bind: Option<SocketAddr>,
    #[serde(default = "default_allow_plain_ws")]
    pub allow_plain_ws: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_host: Option<String>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub network: Ipv4Net,
    #[serde(default)]
    pub custom_nets: HashMap<String, Ipv4Net>,
    #[serde(default)]
    pub group_types: HashMap<String, crate::server::control_server::db::GroupType>,
    #[serde(default)]
    pub white_list: HashSet<String>,
    #[serde(default)]
    pub white_list_patterns: HashSet<String>,
    #[serde(default)]
    pub source_ip_whitelist: crate::utils::ip_geo::SourceIpWhitelistConfig,
    #[serde(default)]
    pub ip_geo: crate::utils::ip_geo::IpGeoConfig,
    pub lease_duration: u64,
    pub web_bind: Option<SocketAddr>,
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub persistence: bool,
    pub server_quic_bind: Option<SocketAddr>,
    #[serde(default)]
    pub peer_transport: PeerTransportMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_relay_allowlist: Vec<PeerRelayRule>,
    #[serde(default)]
    pub peer_servers: Vec<String>,
    pub server_token: Option<String>,
    pub ikev2: Option<Ikev2Config>,
    pub wireguard: Option<WireGuardConfig>,
    #[serde(default)]
    pub client_access: ClientAccessConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) port_mappings: Vec<crate::server::reverse_proxy::MappingRule>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PeerRelayRule {
    pub network_code: String,
    #[serde(default)]
    pub source_any: bool,
    #[serde(default)]
    pub source_device_ids: Vec<String>,
    #[serde(default)]
    pub destination_any: bool,
    #[serde(default)]
    pub destination_device_ids: Vec<String>,
    #[serde(default)]
    pub target_peer_any: bool,
    #[serde(default)]
    pub target_peers: Vec<String>,
}

impl PeerRelayRule {
    pub fn validate_and_normalize(&mut self) -> anyhow::Result<()> {
        self.network_code = self.network_code.trim().to_string();
        validate_network_code(&self.network_code)?;
        self.source_device_ids = normalize_relay_selectors(
            self.source_any,
            std::mem::take(&mut self.source_device_ids),
            "源设备",
            "任意节点",
        )?;
        self.destination_device_ids = normalize_relay_selectors(
            self.destination_any,
            std::mem::take(&mut self.destination_device_ids),
            "目标设备",
            "任意节点",
        )?;
        self.target_peers = normalize_relay_selectors(
            self.target_peer_any,
            std::mem::take(&mut self.target_peers),
            "目标 VNTS",
            "任意 VNTS",
        )?;
        Ok(())
    }

    pub fn validate(&self) -> anyhow::Result<Self> {
        let mut normalized = self.clone();
        normalized.validate_and_normalize()?;
        Ok(normalized)
    }
}

fn normalize_relay_selectors(
    allow_any: bool,
    values: Vec<String>,
    label: &str,
    any_label: &str,
) -> anyhow::Result<Vec<String>> {
    if allow_any {
        return Ok(Vec::new());
    }
    let mut normalized = Vec::new();
    let mut seen = HashSet::new();
    for raw in values {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            anyhow::bail!("{label}包含无效项");
        }
        if seen.insert(trimmed.to_string()) {
            normalized.push(trimmed.to_string());
        }
    }
    if normalized.is_empty() {
        anyhow::bail!("{label}须勾选「{any_label}」或至少选择一项");
    }
    Ok(normalized)
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum PeerTransportMode {
    #[default]
    Quic,
    Udp,
    Tcp,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct ClientAccessConfig {
    /// The one control endpoint embedded in newly issued subscriptions.
    #[serde(default)]
    pub subscription_server: String,
    /// Default data-plane endpoints. An empty list means the subscription endpoint.
    #[serde(default)]
    pub traffic_servers: Vec<String>,
}

impl ClientAccessConfig {
    pub fn new(subscription_server: String, traffic_servers: Vec<String>) -> Self {
        Self {
            subscription_server,
            traffic_servers,
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.effective_subscription_server().is_empty() {
            anyhow::bail!("client_access.subscription_server 不能为空");
        }
        self.validate_optional()
    }

    pub fn validate_optional(&self) -> anyhow::Result<()> {
        let subscription_server = self.effective_subscription_server();
        if subscription_server.is_empty() && !self.effective_traffic_servers().is_empty() {
            anyhow::bail!("配置 client_access.traffic_servers 前必须先配置 subscription_server");
        }
        if !subscription_server.is_empty() {
            let trimmed = subscription_server.trim();
            if trimmed.is_empty() || subscription_server != trimmed {
                anyhow::bail!("client_access.subscription_server 包含无效地址");
            }
            validate_client_endpoint(trimmed)?;
        }
        let mut unique = HashSet::new();
        for endpoint in self.effective_traffic_servers() {
            let trimmed = endpoint.trim();
            if trimmed.is_empty() || endpoint != trimmed {
                anyhow::bail!("client_access 包含无效地址");
            }
            validate_client_endpoint(trimmed)?;
            if !unique.insert(trimmed.to_string()) {
                anyhow::bail!("client_access 包含重复地址");
            }
        }
        Ok(())
    }

    pub fn effective_subscription_server(&self) -> String {
        self.subscription_server.clone()
    }

    pub fn effective_traffic_servers(&self) -> Vec<String> {
        self.traffic_servers.clone()
    }

    pub fn resolved_traffic_servers(&self) -> Vec<String> {
        let servers = self.effective_traffic_servers();
        if servers.is_empty() {
            vec![self.effective_subscription_server()]
        } else {
            servers
        }
    }
}

fn validate_client_endpoint(endpoint: &str) -> anyhow::Result<()> {
    let (scheme, rest) = ["tcp://", "quic://", "wss://", "ws://"]
        .into_iter()
        .find_map(|scheme| endpoint.strip_prefix(scheme).map(|rest| (scheme, rest)))
        .ok_or_else(|| anyhow::anyhow!("客户端接入地址仅支持 tcp://、quic://、wss:// 或 ws://"))?;
    let (authority, path, query) = if matches!(scheme, "ws://" | "wss://") {
        let (before_query, query) = match rest.split_once('?') {
            Some((before, q)) => (before, Some(q)),
            None => (rest, None),
        };
        let (authority, path) = match before_query.find('/') {
            Some(pos) => (&before_query[..pos], Some(&before_query[pos..])),
            None => (before_query, None),
        };
        (authority, path, query)
    } else {
        (rest, None, None)
    };
    if let Some(path) = path {
        if path.bytes().any(|byte| byte.is_ascii_whitespace()) || path.contains(['?', '#']) {
            anyhow::bail!("客户端接入 WebSocket 路径格式无效");
        }
    }
    if let Some(query) = query {
        let valid_host_override = scheme == "ws://"
            && !query.bytes().any(|byte| byte.is_ascii_whitespace())
            && !query.contains('#')
            && query
                .strip_prefix("host=")
                .is_some_and(|host| {
                    !host.is_empty()
                        && host
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
                });
        if !valid_host_override {
            anyhow::bail!("客户端接入 WebSocket 参数仅支持 ?host=<伪装域名>");
        }
    }
    if authority.is_empty()
        || authority.bytes().any(|byte| byte.is_ascii_whitespace())
        || authority.contains(['/', '?', '#', '@'])
    {
        anyhow::bail!("客户端接入地址格式无效，必须包含主机和端口");
    }
    if let Ok(address) = authority.parse::<SocketAddr>() {
        if address.port() == 0 {
            anyhow::bail!("客户端接入端口不能为 0");
        }
        return Ok(());
    }
    // A bracketed IPv6 authority should have parsed as SocketAddr above.
    if authority.starts_with('[') || authority.contains(']') {
        anyhow::bail!("客户端接入 IPv6 地址格式无效");
    }
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("客户端接入地址必须包含端口"))?;
    if host.is_empty()
        || host.contains(':')
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        anyhow::bail!("客户端接入主机名无效");
    }
    let port: u16 = port
        .parse()
        .map_err(|_| anyhow::anyhow!("客户端接入端口无效"))?;
    if port == 0 {
        anyhow::bail!("客户端接入端口不能为 0");
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct WireGuardConfig {
    pub enabled: bool,
    pub bind: SocketAddr,
    #[serde(default)]
    pub endpoint: String,
    pub private_key: Option<String>,
    #[serde(default = "default_wireguard_keepalive")]
    pub persistent_keepalive: u16,
}

const fn default_wireguard_keepalive() -> u16 {
    25
}

impl Default for WireGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: "[::]:51820".parse().unwrap(),
            endpoint: String::new(),
            private_key: None,
            persistent_keepalive: default_wireguard_keepalive(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Ikev2Config {
    pub enabled: bool,
    pub ike_bind: SocketAddr,
    pub natt_bind: SocketAddr,
    #[serde(default)]
    pub server_address: String,
    pub remote_id: String,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    #[serde(default)]
    pub dns: Vec<Ipv4Addr>,
}

impl Default for Ikev2Config {
    fn default() -> Self {
        Self {
            enabled: false,
            ike_bind: "[::]:500".parse().expect("valid IKE bind default"),
            natt_bind: "[::]:4500".parse().expect("valid NAT-T bind default"),
            server_address: String::new(),
            remote_id: String::new(),
            cert: None,
            key: None,
            dns: Vec::new(),
        }
    }
}
const fn default_allow_plain_ws() -> bool {
    true
}

impl Default for ConfigFile {
    fn default() -> Self {
        Self {
            tcp_bind: Some("[::]:29872".parse().unwrap()),
            quic_bind: Some("[::]:29872".parse().unwrap()),
            ws_bind: Some("[::]:29872".parse().unwrap()),
            allow_plain_ws: true,
            ws_path: Some(crate::server::ws_crypto::DEFAULT_WS_PATH.to_string()),
            ws_host: None,
            cert: None,
            key: None,
            network: Ipv4Net::new_assert(Ipv4Addr::new(10, 26, 0, 0), 24),
            custom_nets: Default::default(),
            group_types: Default::default(),
            white_list: Default::default(),
            white_list_patterns: Default::default(),
            source_ip_whitelist: Default::default(),
            ip_geo: Default::default(),
            lease_duration: 24 * 60 * 60,
            web_bind: Some("[::]:29871".parse().unwrap()),
            username: Some("admin".to_string()),
            password: Some("admin".to_string()),
            persistence: true,
            server_quic_bind: None,
            peer_transport: PeerTransportMode::Quic,
            peer_relay_allowlist: Vec::new(),
            peer_servers: vec![],
            server_token: None,
            ikev2: None,
            wireguard: None,
            client_access: ClientAccessConfig::default(),
            port_mappings: Vec::new(),
        }
    }
}

impl ConfigFile {
    pub fn save_to(&self, path: &Path) -> anyhow::Result<()> {
        let s = toml::to_string_pretty(self)?;

        let mut file = std::fs::File::create(path)?;
        file.write_all(s.as_bytes())?;

        Ok(())
    }
    pub fn load_from(path: Option<PathBuf>) -> anyhow::Result<Self> {
        let path = if let Some(path) = path {
            path
        } else {
            let path = Path::new("config.toml");
            if !path.exists() {
                let file = Self::default();
                _ = file.save_to(path);
                return Ok(file);
            }
            path.to_path_buf()
        };
        let content = std::fs::read_to_string(path)?;
        let cfg: ConfigFile = toml::from_str(&content)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> anyhow::Result<()> {
        if let Some(ws_path) = &self.ws_path {
            crate::server::ws_crypto::normalize_ws_path(ws_path)?;
        }
        if let Some(ws_host) = &self.ws_host {
            crate::server::ws_crypto::normalize_ws_host(ws_host)?;
        }
        crate::server::reverse_proxy::ReverseProxy::validate(&self.port_mappings)?;
        for network_code in self.white_list.iter().chain(self.custom_nets.keys()) {
            validate_network_code(network_code)?;
        }
        for pattern in &self.white_list_patterns {
            validate_network_pattern(pattern)?;
        }
        for rule in &self.peer_relay_allowlist {
            rule.validate()?;
        }
        self.source_ip_whitelist.validate()?;
        self.ip_geo.validate()?;
        if let Some(ikev2) = &self.ikev2 {
            ikev2.validate()?;
        }
        if let Some(wireguard) = &self.wireguard {
            wireguard.validate()?;
        }
        // An empty endpoint list is allowed at process startup so existing
        // installations remain compatible. Managed-device creation validates it.
        self.client_access.validate_optional()?;
        Ok(())
    }
}

impl WireGuardConfig {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        if self.enabled {
            validate_wireguard_endpoint(&self.endpoint)?;
        }
        if let Some(private_key) = &self.private_key
            && !private_key.is_empty()
        {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(private_key)
                .map_err(|_| anyhow::anyhow!("wireguard.private_key must be valid base64"))?;
            if decoded.len() != 32 {
                anyhow::bail!("wireguard.private_key must decode to 32 bytes");
            }
        }
        Ok(())
    }
}

fn validate_wireguard_endpoint(endpoint: &str) -> anyhow::Result<()> {
    if endpoint.trim().is_empty() || endpoint.trim() != endpoint {
        anyhow::bail!("wireguard.endpoint cannot be empty or contain surrounding whitespace");
    }
    if let Ok(address) = endpoint.parse::<SocketAddr>() {
        if address.port() == 0 {
            anyhow::bail!("wireguard.endpoint port cannot be zero");
        }
        return Ok(());
    }
    let (host, port) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("wireguard.endpoint must use host:port syntax"))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| anyhow::anyhow!("wireguard.endpoint has an invalid port"))?;
    if port == 0 || host.is_empty() || host.starts_with('[') || host.ends_with(']') {
        anyhow::bail!("wireguard.endpoint is invalid");
    }
    validate_ikev2_host(host, "wireguard.endpoint host")
}

impl Ikev2Config {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        if self.ike_bind == self.natt_bind {
            anyhow::bail!("ikev2.ike_bind and ikev2.natt_bind must be different");
        }
        if self.enabled {
            validate_ikev2_server_address(&self.server_address)?;
            validate_ikev2_remote_id(&self.remote_id)?;
        }
        if self.cert.is_some() != self.key.is_some() {
            anyhow::bail!("ikev2.cert and ikev2.key must both be set or both be empty");
        }
        // When both paths are empty the web/startup preparation layer generates a
        // locally managed CA and server certificate before starting the responder.
        Ok(())
    }
}

fn validate_ikev2_server_address(server_address: &str) -> anyhow::Result<()> {
    if server_address.trim().is_empty() {
        anyhow::bail!("ikev2.server_address cannot be empty");
    }
    if server_address.trim() != server_address {
        anyhow::bail!("ikev2.server_address cannot contain surrounding whitespace");
    }
    validate_ikev2_host(server_address, "ikev2.server_address")
}

fn validate_ikev2_remote_id(remote_id: &str) -> anyhow::Result<()> {
    if remote_id.trim().is_empty() {
        anyhow::bail!("ikev2.remote_id cannot be empty");
    }
    if remote_id.trim() != remote_id {
        anyhow::bail!("ikev2.remote_id cannot contain surrounding whitespace");
    }
    if remote_id.parse::<std::net::IpAddr>().is_ok() {
        return if remote_id.parse::<Ipv4Addr>().is_ok() {
            Ok(())
        } else {
            anyhow::bail!("ikev2.remote_id only supports a domain name or IPv4 address")
        };
    }
    validate_ikev2_host(remote_id, "ikev2.remote_id")
}

fn validate_ikev2_host(value: &str, field: &str) -> anyhow::Result<()> {
    if value.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    if value.len() > 253
        || !value.is_ascii()
        || value.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        anyhow::bail!("{field} must be a valid domain name or IP address");
    }
    Ok(())
}

pub fn validate_network_code(network_code: &str) -> anyhow::Result<()> {
    if network_code.is_empty() {
        anyhow::bail!("network_code cannot be empty");
    }
    if network_code.trim() != network_code {
        anyhow::bail!(
            "network_code '{}' cannot contain leading or trailing whitespace",
            network_code
        );
    }
    if network_code.len() > 32 {
        anyhow::bail!("network_code '{}' length exceeds 32 bytes", network_code);
    }
    Ok(())
}

pub fn validate_network_pattern(pattern: &str) -> anyhow::Result<()> {
    validate_network_code(pattern)?;
    anyhow::ensure!(
        pattern.contains('*') && !pattern.trim_matches('*').is_empty(),
        "通配符规则必须包含 * 和至少一个非星号字符"
    );
    Ok(())
}

pub fn update_white_list(
    path: &Path,
    network_codes: &[String],
    network_patterns: &[String],
) -> anyhow::Result<()> {
    for network_code in network_codes {
        validate_network_code(network_code)?;
    }
    for pattern in network_patterns {
        validate_network_pattern(pattern)?;
    }

    let content = std::fs::read_to_string(path)?;
    let mut document = content.parse::<DocumentMut>()?;
    for (key, rules) in [
        ("white_list", network_codes),
        ("white_list_patterns", network_patterns),
    ] {
        if let Some(array) = document.get_mut(key).and_then(Item::as_array_mut) {
            array.clear();
            array.extend(rules.iter().map(String::as_str));
        } else {
            let array = rules.iter().map(String::as_str).collect::<Array>();
            document[key] = Item::Value(Value::Array(array));
        }
    }

    persist_document(path, document.to_string())
}

pub fn update_peer_relay_allowlist(path: &Path, rules: &[PeerRelayRule]) -> anyhow::Result<()> {
    let normalized = rules
        .iter()
        .map(PeerRelayRule::validate)
        .collect::<anyhow::Result<Vec<_>>>()?;
    let content = std::fs::read_to_string(path)?;
    let mut document = content.parse::<DocumentMut>()?;
    let array = normalized
        .iter()
        .map(|rule| {
            let mut row = toml_edit::InlineTable::new();
            row.insert("network_code", Value::from(rule.network_code.as_str()));
            if rule.source_any {
                row.insert("source_any", Value::from(true));
            } else {
                let items = rule
                    .source_device_ids
                    .iter()
                    .map(String::as_str)
                    .collect::<Array>();
                row.insert("source_device_ids", Value::Array(items));
            }
            if rule.destination_any {
                row.insert("destination_any", Value::from(true));
            } else {
                let items = rule
                    .destination_device_ids
                    .iter()
                    .map(String::as_str)
                    .collect::<Array>();
                row.insert("destination_device_ids", Value::Array(items));
            }
            if rule.target_peer_any {
                row.insert("target_peer_any", Value::from(true));
            } else {
                let items = rule
                    .target_peers
                    .iter()
                    .map(String::as_str)
                    .collect::<Array>();
                row.insert("target_peers", Value::Array(items));
            }
            Value::InlineTable(row)
        })
        .collect::<Array>();
    document["peer_relay_allowlist"] = Item::Value(Value::Array(array));
    persist_document(path, document.to_string())
}

pub fn update_source_ip_whitelist(
    path: &Path,
    config: &crate::utils::ip_geo::SourceIpWhitelistConfig,
) -> anyhow::Result<crate::utils::ip_geo::SourceIpWhitelistConfig> {
    let normalized = config.validate()?;
    let content = std::fs::read_to_string(path)?;
    let mut document = content.parse::<DocumentMut>()?;
    if !document
        .get("source_ip_whitelist")
        .is_some_and(Item::is_table)
    {
        let mut table = Table::new();
        table.set_implicit(false);
        document["source_ip_whitelist"] = Item::Table(table);
    }
    let table = document["source_ip_whitelist"]
        .as_table_mut()
        .expect("source_ip_whitelist table initialized");
    let cidrs = normalized
        .cidrs
        .iter()
        .map(String::as_str)
        .collect::<Array>();
    let regions = normalized
        .regions
        .iter()
        .map(String::as_str)
        .collect::<Array>();
    table["cidrs"] = Item::Value(Value::Array(cidrs));
    table["regions"] = Item::Value(Value::Array(regions));
    persist_document(path, document.to_string())?;
    Ok(normalized)
}

pub fn update_ip_geo_config(
    path: &Path,
    config: &crate::utils::ip_geo::IpGeoConfig,
) -> anyhow::Result<crate::utils::ip_geo::IpGeoConfig> {
    let normalized = config.validate()?;
    let content = std::fs::read_to_string(path)?;
    let mut document = content.parse::<DocumentMut>()?;
    if !document.get("ip_geo").is_some_and(Item::is_table) {
        let mut table = Table::new();
        table.set_implicit(false);
        document["ip_geo"] = Item::Table(table);
    }
    let table = document["ip_geo"]
        .as_table_mut()
        .expect("ip_geo table initialized");
    table["enabled"] = Item::Value(Value::from(normalized.enabled));
    table["ip2region_path"] = Item::Value(Value::from(normalized.ip2region_path.as_str()));
    table["ip2region_url"] = Item::Value(Value::from(normalized.ip2region_url.as_str()));
    table["update_interval_hours"] =
        Item::Value(Value::from(normalized.update_interval_hours as i64));
    table["geolite2_path"] = Item::Value(Value::from(normalized.geolite2_path.as_str()));
    table["tencent_lbs_key"] = Item::Value(Value::from(normalized.tencent_lbs_key.as_str()));
    persist_document(path, document.to_string())?;
    Ok(normalized)
}

pub fn load_ikev2_config(path: &Path) -> anyhow::Result<Option<Ikev2Config>> {
    Ok(ConfigFile::load_from(Some(path.to_path_buf()))?.ikev2)
}

pub fn load_wireguard_config(path: &Path) -> anyhow::Result<Option<WireGuardConfig>> {
    Ok(ConfigFile::load_from(Some(path.to_path_buf()))?.wireguard)
}

pub fn update_client_access_config(
    path: &Path,
    config: &ClientAccessConfig,
) -> anyhow::Result<ClientAccessConfig> {
    config.validate_optional()?;
    let content = std::fs::read_to_string(path)?;
    let mut document = content.parse::<DocumentMut>()?;
    if !document.contains_key("client_access") {
        document["client_access"] = Item::Table(Table::new());
    }
    let table = document["client_access"]
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("client_access 必须是表"))?;
    table.remove("server");
    table.remove("cert_mode");
    insert_value(
        table,
        "subscription_server",
        Value::from(config.effective_subscription_server()),
    );
    let mut traffic_servers = Array::new();
    for endpoint in config.effective_traffic_servers() {
        traffic_servers.push(endpoint);
    }
    insert_value(table, "traffic_servers", Value::Array(traffic_servers));
    let rendered = document.to_string();
    let parsed: ConfigFile = toml::from_str(&rendered)?;
    parsed.client_access.validate_optional()?;
    persist_document(path, rendered)?;
    Ok(parsed.client_access)
}

pub(crate) fn update_port_mappings(
    path: &Path,
    rules: &[crate::server::reverse_proxy::MappingRule],
) -> anyhow::Result<()> {
    #[derive(Serialize)]
    struct Mappings<'a> {
        port_mappings: &'a [crate::server::reverse_proxy::MappingRule],
    }

    let mut document = std::fs::read_to_string(path)?.parse::<DocumentMut>()?;
    let mut mappings = toml::to_string(&Mappings {
        port_mappings: rules,
    })?
    .parse::<DocumentMut>()?;
    document.remove("port_mappings");
    if let Some(item) = mappings.remove("port_mappings") {
        document.insert("port_mappings", item);
    }
    persist_document(path, document.to_string())
}

pub fn update_wireguard_config(
    path: &Path,
    config: &WireGuardConfig,
) -> anyhow::Result<WireGuardConfig> {
    config.validate()?;
    let content = std::fs::read_to_string(path)?;
    let mut document = content.parse::<DocumentMut>()?;
    if !document.contains_key("wireguard") {
        document["wireguard"] = Item::Table(Table::new());
    }
    let table = document["wireguard"]
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("wireguard 必须是表"))?;
    insert_value(table, "enabled", Value::from(config.enabled));
    insert_value(table, "bind", Value::from(config.bind.to_string()));
    insert_value(table, "endpoint", Value::from(config.endpoint.clone()));
    match &config.private_key {
        Some(private_key) => insert_value(table, "private_key", Value::from(private_key.clone())),
        None => {
            table.remove("private_key");
        }
    }
    insert_value(
        table,
        "persistent_keepalive",
        Value::from(i64::from(config.persistent_keepalive)),
    );
    let rendered = document.to_string();
    let parsed: ConfigFile = toml::from_str(&rendered)?;
    let wireguard = parsed
        .wireguard
        .ok_or_else(|| anyhow::anyhow!("WireGuard 服务尚未配置"))?;
    persist_document(path, rendered)?;
    Ok(wireguard)
}

pub fn update_ikev2_config(path: &Path, config: &Ikev2Config) -> anyhow::Result<Ikev2Config> {
    config.validate()?;
    let content = std::fs::read_to_string(path)?;
    let mut document = content.parse::<DocumentMut>()?;
    if !document.contains_key("ikev2") {
        document["ikev2"] = Item::Table(Table::new());
    }
    let table = document["ikev2"]
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("ikev2 必须是表"))?;
    insert_value(table, "enabled", Value::from(config.enabled));
    insert_value(table, "ike_bind", Value::from(config.ike_bind.to_string()));
    insert_value(
        table,
        "natt_bind",
        Value::from(config.natt_bind.to_string()),
    );
    insert_value(
        table,
        "server_address",
        Value::from(config.server_address.clone()),
    );
    insert_value(table, "remote_id", Value::from(config.remote_id.clone()));
    match &config.cert {
        Some(path) => {
            insert_value(
                table,
                "cert",
                Value::from(path.to_string_lossy().to_string()),
            );
        }
        None => {
            table.remove("cert");
        }
    }
    match &config.key {
        Some(path) => {
            insert_value(
                table,
                "key",
                Value::from(path.to_string_lossy().to_string()),
            );
        }
        None => {
            table.remove("key");
        }
    }
    table.remove("public_ip");
    let mut dns = Array::new();
    for address in &config.dns {
        dns.push(address.to_string());
    }
    insert_value(table, "dns", Value::Array(dns));

    table.remove("networks");

    let rendered = document.to_string();
    let parsed: ConfigFile = toml::from_str(&rendered)?;
    let ikev2 = parsed
        .ikev2
        .ok_or_else(|| anyhow::anyhow!("IKEv2 服务尚未配置"))?;
    persist_document(path, rendered)?;
    Ok(ikev2)
}

fn insert_value(table: &mut Table, key: &str, value: Value) {
    let decor = table
        .get(key)
        .and_then(Item::as_value)
        .map(|value| value.decor().clone());
    table.insert(key, Item::Value(value));
    if let (Some(decor), Some(value)) = (decor, table.get_mut(key).and_then(Item::as_value_mut)) {
        *value.decor_mut() = decor;
    }
}

pub(crate) fn persist_config_text(path: &Path, content: String) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary
        .as_file()
        .set_permissions(std::fs::metadata(path)?.permissions())?;
    temporary.write_all(content.as_bytes())?;
    temporary.flush()?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    Ok(())
}

fn persist_document(path: &Path, content: String) -> anyhow::Result<()> {
    persist_config_text(path, content)
}

pub fn print_example() {
    let str = r#"# 绑定tcp地址，不写则不启用tcp服务
tcp_bind = "[::]:29872"
# 绑定quic地址，不写则不启用quic服务
quic_bind = "[::]:29872"
# 绑定ws/wss地址，不写则不启用ws/wss服务；与tcp_bind相同时自动在同端口支持 tcp://、wss://、ws://
ws_bind = "[::]:29872"
# 是否允许明文 ws://（含内层 AEAD 加密）接入；设为 false 时仅保留 TLS（tcp://、wss://）
allow_plain_ws = true
# 限制明文 ws:// 允许的请求路径（默认 /speed/doAnalsLoad.do；留空接受任意路径，不建议留空）
ws_path = "/speed/doAnalsLoad.do"
# 可选：限制明文 ws:// 允许的 HTTP Host 头（例如 "speedtest.cn"；留空则不限制）
# ws_host = "speedtest.cn"
# 默认虚拟网段
network = "10.26.0.0/24"
# 精确匹配的网络编码，星号按普通字符匹配
white_list = []
# 通配符规则，* 可位于任意位置，例如 "office-*" 或 "*-vpn"；两份列表均为空时允许所有网络
white_list_patterns = []
# 客户端源 IP 白名单（可选；cidrs 和 regions 均为空时允许全部来源 IP，仅限制隧道接入不影响 Web 管理端）
# regions 仅使用 6 位中国国标行政区划码（如 "310000" 上海、"440000" 广东全省、"330100" 杭州）或 2 位 ISO 国家码（如 "CN"、"US"、"JP"）
# [source_ip_whitelist]
# cidrs = ["1.2.3.4/32", "114.80.0.0/16"]
# regions = ["310000", "440000", "330100"]
# 离线归属地查询与地区限制（默认开启，即使未配置地域白名单也会在设备列表展示客户端公网出口地区；支持 ip2region 自动下载与更新，可选挂载 GeoLite2-City.mmdb）
# [ip_geo]
# enabled = true
# ip2region_path = "data/ip2region_v4.xdb"
# ip2region_url = "https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb"
# update_interval_hours = 168
# geolite2_path = ""
# # 可选：腾讯位置服务 IP 定位 Key（默认留空不启用；本地库不存在或地区不匹配时兜底查询）
# tencent_lbs_key = ""
# IP租约时长，单位秒，默认24小时，离线超过这个时间IP就会被回收
lease_duration = 86400
# Web管理端绑定地址，不写则不启用web服务
web_bind = "[::]:29871"
# 管理端登录用户名密码
username = "admin"
# 管理端登录用户密码
password = "admin"
# 是否启用数据持久化
persistence = true

# tls证书不填时将自动生成
# 自定义tls证书路径
cert = "cert.pem"
# 自定义tls私钥路径
key = "key.pem"

# 服务端互联配置（可选）
# 服务端之间通信的UDP端口，不填则不启用服务端互联
# server_quic_bind = "[::]:29873"
# 服务端互联传输协议：quic（默认，内置QUIC/TLS加密）、udp（裸UDP）或 tcp（裸TCP，适合经本机 sing-box Hy2 有序流转发）
# peer_transport = "quic"
# 发往其他服务器的中继白名单（按设备 ID 与目标 VNTS 匹配），省略或空列表表示全通
# peer_relay_allowlist = [{ network_code = "office", source_device_ids = ["dev-a"], destination_any = true, target_peers = ["server1.example.com:29873"] }]
# 其他服务器地址列表
# peer_servers = ["server1.example.com:29873", "192.168.1.100:29873"]
# 服务器验证码，用于服务器之间的身份验证
# server_token = "your-secret-token"

# IKEv2/IPsec 接入（可选；启用后通常需要管理员/root权限绑定 500/4500）
# [ikev2]
# enabled = true
# ike_bind = "[::]:500"
# natt_bind = "[::]:4500"
# server_address = "vpn.example.com" # 客户端实际连接地址
# remote_id = "vpn.example.com"
# cert = "ikev2-cert.pem"
# key = "ikev2-key.pem"
# dns = []
#
# WireGuard 接入（可选；使用独立 UDP 监听端口）
# [wireguard]
# enabled = true
# bind = "[::]:51820"
# endpoint = "vpn.example.com:51820"
# private_key = "" # 留空时首次启用自动生成
# persistent_keepalive = 25
#
# 自定义虚拟网段 格式：网络编号 = "网段"
[custom_nets]

# net1 = "10.25.0.0/24"
# net2 = "10.27.1.0/24"
"#;
    println!("{}", str);
}

#[cfg(test)]
mod tests {
    use super::{
        ClientAccessConfig, ConfigFile, Ikev2Config, load_ikev2_config, load_wireguard_config,
        update_ikev2_config, update_white_list, update_wireguard_config, validate_network_code,
        validate_network_pattern,
    };
    use std::collections::HashSet;

    #[test]
    fn saving_grouped_relay_rules_keeps_other_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            r#"
network = "10.26.0.0/24"
lease_duration = 86400
"#,
        )
        .unwrap();
        for expected in [
            vec![
                super::PeerRelayRule {
                    network_code: "office".into(),
                    source_any: false,
                    source_device_ids: vec!["dev-a".into(), "dev-b".into()],
                    destination_any: true,
                    destination_device_ids: Vec::new(),
                    target_peer_any: false,
                    target_peers: vec!["peer-1.example.com:29873".into()],
                },
                super::PeerRelayRule {
                    network_code: "lab".into(),
                    source_any: true,
                    source_device_ids: Vec::new(),
                    destination_any: false,
                    destination_device_ids: vec!["gateway-1".into()],
                    target_peer_any: true,
                    target_peers: Vec::new(),
                },
            ],
            vec![],
        ] {
            super::update_peer_relay_allowlist(&path, &expected).unwrap();
            let content = std::fs::read_to_string(&path).unwrap();
            let loaded: ConfigFile = toml::from_str(&content).unwrap();
            assert_eq!(loaded.lease_duration, 86400);
            assert_eq!(loaded.peer_relay_allowlist, expected);
        }
    }

    #[test]
    fn client_access_requires_a_supported_host_and_nonzero_port() {
        for endpoint in [
            "tcp://vpn.example.com:29872",
            "quic://192.0.2.10:443",
            "wss://[2001:db8::1]:29872",
            "ws://vpn.example.com:29872",
            "ws://192.0.2.10:29872/speed/doAnalsLoad.do",
            "ws://192.0.2.10:29872?host=speedtest.cn",
            "ws://[2001:db8::1]:29872/speed/doAnalsLoad.do?host=alt.example.com",
        ] {
            assert!(
                ClientAccessConfig::new(endpoint.to_string(), Vec::new())
                    .validate()
                    .is_ok(),
                "expected valid endpoint: {endpoint}"
            );
        }
        for endpoint in [
            "http://vpn.example.com:29872",
            "tcp://vpn.example.com",
            "tcp://vpn.example.com:0",
            "tcp://2001:db8::1:29872",
            "tcp://vpn.example.com:29872/path",
            "ws://vpn.example.com:29872/path?query=1",
        ] {
            assert!(
                ClientAccessConfig::new(endpoint.to_string(), Vec::new())
                    .validate()
                    .is_err(),
                "expected invalid endpoint: {endpoint}"
            );
        }
    }

    #[test]
    fn client_access_serializes_only_subscription_and_traffic_servers() {
        let access: ClientAccessConfig = toml::from_str(
            r#"subscription_server = "tcp://control.example.com:29872"
traffic_servers = ["quic://traffic.example.com:29872"]
"#,
        )
        .unwrap();
        assert_eq!(
            access.effective_subscription_server(),
            "tcp://control.example.com:29872"
        );
        assert_eq!(
            access.effective_traffic_servers(),
            vec!["quic://traffic.example.com:29872"]
        );
        let rendered = toml::to_string(&ClientAccessConfig::new(
            access.effective_subscription_server(),
            access.effective_traffic_servers(),
        ))
        .unwrap();
        assert!(rendered.contains("subscription_server"));
        assert!(rendered.contains("traffic_servers"));
        assert!(!rendered.contains("cert_mode"));
    }

    #[test]
    fn missing_white_list_and_custom_nets_use_empty_defaults() {
        let config: ConfigFile = toml::from_str(
            r#"
network = "10.26.0.0/24"
lease_duration = 86400
"#,
        )
        .expect("config");

        assert!(config.white_list.is_empty());
        assert!(config.white_list_patterns.is_empty());
        assert!(config.custom_nets.is_empty());
        assert!(config.allow_plain_ws);
        assert!(config.ws_host.is_none());
    }

    #[test]
    fn plain_ws_config_defaults_and_validation() {
        let default_cfg = ConfigFile::default();
        assert!(default_cfg.allow_plain_ws);
        assert_eq!(
            default_cfg.ws_path.as_deref(),
            Some(crate::server::ws_crypto::DEFAULT_WS_PATH)
        );
        assert!(default_cfg.validate().is_ok());

        let disabled: ConfigFile = toml::from_str(
            r#"
network = "10.26.0.0/24"
lease_duration = 86400
allow_plain_ws = false
ws_host = "speedtest.cn"
"#,
        )
        .unwrap();
        assert!(!disabled.allow_plain_ws);
        assert_eq!(disabled.ws_host.as_deref(), Some("speedtest.cn"));
        assert!(disabled.validate().is_ok());

        let invalid_host: ConfigFile = toml::from_str(
            r#"
network = "10.26.0.0/24"
lease_duration = 86400
ws_host = "bad host/path"
"#,
        )
        .unwrap();
        assert!(invalid_host.validate().is_err());
    }

    #[test]
    fn ikev2_disabled_drafts_allow_empty_identity() {
        let draft: ConfigFile = toml::from_str(
            r#"
network = "10.26.0.0/24"
lease_duration = 86400
[ikev2]
enabled = false
ike_bind = "0.0.0.0:500"
natt_bind = "0.0.0.0:4500"
remote_id = ""
"#,
        )
        .unwrap();
        assert!(draft.validate().is_ok());

        let mut identity = Ikev2Config {
            enabled: true,
            server_address: "vpn.example.com".to_string(),
            remote_id: "192.0.2.1".to_string(),
            ..Ikev2Config::default()
        };
        assert!(identity.validate().is_ok());
        identity.remote_id = "vpn.example.com".to_string();
        assert!(identity.validate().is_ok());
        identity.remote_id = "2001:db8::1".to_string();
        assert!(identity.validate().is_err());
        identity.remote_id = "not a host".to_string();
        assert!(identity.validate().is_err());

        identity.remote_id = "vpn.example.com".to_string();
        identity.server_address.clear();
        assert!(identity.validate().is_err());
        identity.server_address = "203.0.113.10".to_string();
        assert!(identity.validate().is_ok());
        identity.server_address = "2001:db8::1".to_string();
        assert!(identity.validate().is_ok());
        identity.server_address = "https://vpn.example.com".to_string();
        assert!(identity.validate().is_err());
    }

    #[test]
    fn network_codes_with_surrounding_whitespace_are_rejected() {
        let config: ConfigFile = toml::from_str(
            r#"
network = "10.26.0.0/24"
lease_duration = 86400
white_list = [" net1"]
"#,
        )
        .expect("config syntax");

        assert!(config.validate().is_err());
    }

    #[test]
    fn network_code_validation_matches_whitelist_rules() {
        assert!(validate_network_code("net1").is_ok());
        assert!(validate_network_code("").is_err());
        assert!(validate_network_code(" net1").is_err());
        assert!(validate_network_code(&"网".repeat(11)).is_err());
        assert!(validate_network_code("net*").is_ok());
    }

    #[test]
    fn network_patterns_require_a_star_and_a_literal_within_the_byte_limit() {
        for pattern in ["net*", "*net", "*net**", "net*prod", "*?*"] {
            assert!(validate_network_pattern(pattern).is_ok(), "{pattern}");
        }
        for pattern in ["", "net", "*", "***", " net*", "*net "] {
            assert!(validate_network_pattern(pattern).is_err(), "{pattern}");
        }
        assert!(validate_network_pattern(&format!("{}**", "网".repeat(10))).is_ok());
        assert!(validate_network_pattern(&format!("{}***", "网".repeat(10))).is_err());
    }

    #[test]
    fn updating_white_list_preserves_other_config_and_comments() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("custom.toml");
        std::fs::write(
            &path,
            r#"# keep this comment
network = "10.26.0.0/24"
white_list = ["old"] # whitelist comment
lease_duration = 86400
"#,
        )
        .unwrap();

        update_white_list(
            &path,
            &["alpha*".to_string(), "beta".to_string()],
            &["*vpn".to_string()],
        )
        .unwrap();

        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(updated.contains("# keep this comment"));
        assert!(updated.contains("# whitelist comment"));
        assert!(updated.contains("network = \"10.26.0.0/24\""));
        let config = ConfigFile::load_from(Some(path)).unwrap();
        assert_eq!(
            config.white_list,
            HashSet::from(["alpha*".to_string(), "beta".to_string()])
        );
        assert_eq!(
            config.white_list_patterns,
            HashSet::from(["*vpn".to_string()])
        );
    }

    #[test]
    fn ikev2_empty_certificate_paths_enable_auto_generation() {
        let config: ConfigFile = toml::from_str(
            r#"
network = "10.26.0.0/24"
lease_duration = 86400
[ikev2]
enabled = true
ike_bind = "0.0.0.0:500"
natt_bind = "0.0.0.0:4500"
server_address = "vpn.example.com"
remote_id = "vpn.example.com"
"#,
        )
        .unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn updating_full_ikev2_config_preserves_comments_and_unknown_fields() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        std::fs::write(
            &path,
            r#"# root comment
network = "10.26.0.0/24"
lease_duration = 86400
[ikev2]
enabled = true
ike_bind = "0.0.0.0:500" # bind comment
natt_bind = "0.0.0.0:4500"
server_address = "old-access.example.com"
remote_id = "old.example.com"
public_ip = "203.0.113.10"
future_global_option = "keep"
"#,
        )
        .unwrap();

        let mut config = load_ikev2_config(&path).unwrap().unwrap();
        config.server_address = "vpn-access.example.com".to_string();
        config.remote_id = "vpn.example.com".to_string();
        update_ikev2_config(&path, &config).unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("# root comment"));
        assert!(content.contains("# bind comment"));
        assert!(content.contains("future_global_option = \"keep\""));
        assert!(!content.contains("public_ip"));
        let updated = load_ikev2_config(&path).unwrap().unwrap();
        assert_eq!(updated.server_address, "vpn-access.example.com");
        assert_eq!(updated.remote_id, "vpn.example.com");
    }

    #[test]
    fn wireguard_config_validates_endpoint_and_key() {
        let config: ConfigFile = toml::from_str(
            r#"network = "10.26.0.0/24"
lease_duration = 86400
[wireguard]
enabled = true
bind = "0.0.0.0:51820"
endpoint = "vpn.example.com:51820"
private_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
persistent_keepalive = 25
"#,
        )
        .unwrap();
        assert!(config.validate().is_ok());

        let mut invalid = config.wireguard.unwrap();
        invalid.endpoint = "vpn.example.com".to_string();
        assert!(invalid.validate().is_err());
        invalid.endpoint = "vpn.example.com:51820".to_string();
        invalid.private_key = Some("not-a-key".to_string());
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn updating_wireguard_preserves_comments_and_other_sections() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        std::fs::write(
            &path,
            r#"# root comment
network = "10.26.0.0/24"
lease_duration = 86400
[wireguard]
enabled = false
bind = "0.0.0.0:51820" # bind comment
endpoint = ""
persistent_keepalive = 25
future_option = "keep"
[custom_nets]
alpha = "10.27.0.0/24"
"#,
        )
        .unwrap();
        let mut config = load_wireguard_config(&path).unwrap().unwrap();
        config.endpoint = "vpn.example.com:51820".to_string();
        config.private_key = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string());
        update_wireguard_config(&path, &config).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("# root comment"));
        assert!(content.contains("# bind comment"));
        assert!(content.contains("future_option = \"keep\""));
        assert!(content.contains("alpha = \"10.27.0.0/24\""));
    }
}
