use anyhow::{Context, bail};
use dashmap::DashMap;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use parking_lot::RwLock;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

pub const DEFAULT_IP2REGION_PATH: &str = "data/ip2region_v4.xdb";
pub const DEFAULT_IP2REGION_URL: &str =
    "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb";
pub const DEFAULT_UPDATE_INTERVAL_HOURS: u64 = 168;

const TENCENT_LBS_TIMEOUT: Duration = Duration::from_secs(5);
const TENCENT_LBS_MAX_BYTES: usize = 64 * 1024;
const TENCENT_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const TENCENT_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(60);
const TENCENT_CACHE_MAX_ENTRIES: usize = 10_000;

const XDB_HEADER_LEN: usize = 256;
const XDB_VECTOR_INDEX_ROWS: usize = 256;
const XDB_VECTOR_INDEX_COLS: usize = 256;
const XDB_VECTOR_INDEX_ENTRY_SIZE: usize = 8;
const XDB_VECTOR_INDEX_SIZE: usize =
    XDB_VECTOR_INDEX_ROWS * XDB_VECTOR_INDEX_COLS * XDB_VECTOR_INDEX_ENTRY_SIZE;
const XDB_V4_SEGMENT_SIZE: usize = 14;
const XDB_V6_SEGMENT_SIZE: usize = 38;

const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

fn default_ip2region_path() -> String {
    DEFAULT_IP2REGION_PATH.to_string()
}

fn default_ip2region_url() -> String {
    DEFAULT_IP2REGION_URL.to_string()
}

const fn default_ip_geo_enabled() -> bool {
    true
}

const fn default_update_interval_hours() -> u64 {
    DEFAULT_UPDATE_INTERVAL_HOURS
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct IpGeoConfig {
    /// Whether IP geolocation lookup (for device display & optional region whitelist) is enabled.
    /// Defaults to `true` so client exit IP regions are displayed out of the box even when
    /// `source_ip_whitelist.regions` is empty (no access restriction).
    #[serde(default = "default_ip_geo_enabled")]
    pub enabled: bool,
    /// Local filesystem path for the ip2region `.xdb` file.
    #[serde(default = "default_ip2region_path")]
    pub ip2region_path: String,
    /// Upstream download URL for first-time download and periodic/manual updates.
    #[serde(default = "default_ip2region_url")]
    pub ip2region_url: String,
    /// Auto-update interval in hours (`0` disables periodic updates).
    #[serde(default = "default_update_interval_hours")]
    pub update_interval_hours: u64,
    /// Optional local path to MaxMind `GeoLite2-City.mmdb` (native English, timezone & IPv6).
    #[serde(default)]
    pub geolite2_path: String,
    /// Optional Tencent Location Service WebService IP API key used as fallback when
    /// local DB lookup misses or fails region validation. Empty by default (disabled).
    #[serde(default)]
    pub tencent_lbs_key: String,
}

impl Default for IpGeoConfig {
    fn default() -> Self {
        Self {
            enabled: default_ip_geo_enabled(),
            ip2region_path: default_ip2region_path(),
            ip2region_url: default_ip2region_url(),
            update_interval_hours: default_update_interval_hours(),
            geolite2_path: String::new(),
            tencent_lbs_key: String::new(),
        }
    }
}

impl IpGeoConfig {
    pub fn validate(&self) -> anyhow::Result<Self> {
        let ip2region_path = self.ip2region_path.trim().to_string();
        let ip2region_url = self.ip2region_url.trim().to_string();
        let geolite2_path = self.geolite2_path.trim().to_string();
        let tencent_lbs_key = self.tencent_lbs_key.trim().to_string();

        if self.enabled
            && ip2region_path.is_empty()
            && geolite2_path.is_empty()
            && tencent_lbs_key.is_empty()
        {
            bail!("启用归属地功能时，至少需配置 ip2region_path、geolite2_path 或 tencent_lbs_key");
        }
        if !ip2region_url.is_empty() {
            parse_http_url(&ip2region_url)?;
        }
        if self.update_interval_hours > 24 * 365 {
            bail!("update_interval_hours 不能超过 8760（1 年）");
        }
        if tencent_lbs_key.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            bail!("tencent_lbs_key 不能包含空白或控制字符");
        }
        Ok(Self {
            enabled: self.enabled,
            ip2region_path,
            ip2region_url,
            update_interval_hours: self.update_interval_hours,
            geolite2_path,
            tencent_lbs_key,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct IpGeoStatus {
    pub enabled: bool,
    pub ready: bool,
    pub ip2region_loaded: bool,
    pub ip2region_size_bytes: u64,
    pub ip2region_updated_at: Option<i64>,
    pub geolite2_loaded: bool,
    pub updating: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpGeoInfo {
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adcode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_location: Option<String>,
    pub provider: String,
}

impl IpGeoInfo {
    pub fn private(ip: IpAddr) -> Self {
        Self {
            ip: normalize_ip(ip).to_string(),
            country: Some("Private Network".to_string()),
            country_code: Some("LOCAL".to_string()),
            region: None,
            city: None,
            adcode: None,
            org: Some("Local / Private Network".to_string()),
            timezone: None,
            raw_location: None,
            provider: "local".to_string(),
        }
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        for item in [
            self.city.as_deref(),
            self.region.as_deref(),
            self.country.as_deref().or(self.country_code.as_deref()),
        ]
        .into_iter()
        .flatten()
        {
            let trimmed = item.trim();
            if !trimmed.is_empty()
                && !parts
                    .iter()
                    .any(|existing: &&str| existing.eq_ignore_ascii_case(trimmed))
            {
                parts.push(trimmed);
            }
        }
        if parts.is_empty()
            && let Some(raw) = self.raw_location.as_deref().map(str::trim)
            && !raw.is_empty()
        {
            return raw.to_string();
        }
        parts.join(", ")
    }

    /// Checks whether this geolocation record matches a strict region code rule:
    /// - Official 6-digit China GB/T 2260 `adcode` (e.g. `"440000"` matches any IP in Guangdong;
    ///   `"440300"` matches Shenzhen; `"440305"` matches Nanshan District).
    /// - 2-letter ISO 3166-1 alpha-2 country code (e.g. `"CN"`, `"US"`, `"JP"`).
    pub fn matches_region(&self, raw_rule: &str) -> bool {
        let rule = raw_rule.trim();
        if rule.is_empty() {
            return false;
        }

        if crate::utils::china_divisions::is_adcode(rule) {
            return self
                .adcode
                .as_deref()
                .is_some_and(|cand| crate::utils::china_divisions::adcode_matches(rule, cand));
        }

        if is_iso_country_code(rule) {
            return self
                .country_code
                .as_deref()
                .is_some_and(|code| code.trim().eq_ignore_ascii_case(rule));
        }

        false
    }
}

fn is_iso_country_code(raw: &str) -> bool {
    raw.len() == 2 && raw.bytes().all(|b| b.is_ascii_alphabetic())
}

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

pub fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => is_local_or_private_v4(v4),
        IpAddr::V6(v6) => is_local_or_private_v6(v6),
    }
}

fn is_local_or_private_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || is_cgnat
}

fn is_local_or_private_v6(v6: Ipv6Addr) -> bool {
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || v6.is_unique_local()
        || v6.is_unicast_link_local()
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct SourceIpWhitelistConfig {
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub regions: Vec<String>,
}

impl SourceIpWhitelistConfig {
    pub fn validate(&self) -> anyhow::Result<Self> {
        let mut cidrs = Vec::with_capacity(self.cidrs.len());
        let mut seen_cidrs = HashSet::new();
        for raw in &self.cidrs {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = parse_cidr_rule(trimmed)?.to_string();
            if seen_cidrs.insert(normalized.clone()) {
                cidrs.push(normalized);
            }
        }

        let mut regions = Vec::with_capacity(self.regions.len());
        let mut seen_regions = HashSet::new();
        for raw in &self.regions {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = normalize_region_rule(trimmed)?;
            if seen_regions.insert(normalized.clone()) {
                regions.push(normalized);
            }
        }

        Ok(Self { cidrs, regions })
    }
}

pub fn parse_cidr_rule(raw: &str) -> anyhow::Result<IpNet> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("IP/CIDR 规则不能为空");
    }
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(normalize_ip_net(net));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let ip = normalize_ip(ip);
        return Ok(match ip {
            IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new_assert(v4, 32)),
            IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new_assert(v6, 128)),
        });
    }
    bail!("无效的 IP/CIDR 规则: '{trimmed}'（示例：1.2.3.4/32、114.80.0.0/16、240e::/16）")
}

fn normalize_ip_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V4(v4) => IpNet::V4(v4.trunc()),
        IpNet::V6(v6) => {
            if v6.prefix_len() >= 96
                && let Some(mapped) = v6.addr().to_ipv4_mapped()
            {
                let v4_prefix = v6.prefix_len() - 96;
                return IpNet::V4(Ipv4Net::new_assert(mapped, v4_prefix).trunc());
            }
            IpNet::V6(v6.trunc())
        }
    }
}

pub fn normalize_region_rule(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("区域规则不能为空");
    }
    if crate::utils::china_divisions::is_adcode(trimmed) {
        if crate::utils::china_divisions::lookup_by_adcode(trimmed).is_none() {
            bail!("未知的中国行政区划码: '{trimmed}'");
        }
        return Ok(trimmed.to_string());
    }
    if is_iso_country_code(trimmed) {
        return Ok(trimmed.to_ascii_uppercase());
    }
    bail!(
        "无效的区域编码: '{trimmed}'（仅支持 6 位中国行政区划码如 440000 / 330100，或 2 位 ISO 国家码如 CN / US / JP）"
    )
}

#[derive(Debug, Clone, Default)]
pub struct CompiledSourceIpWhitelist {
    config: SourceIpWhitelistConfig,
    cidrs: Vec<IpNet>,
}

impl CompiledSourceIpWhitelist {
    pub fn compile(config: SourceIpWhitelistConfig) -> anyhow::Result<Self> {
        let validated = config.validate()?;
        let cidrs = validated
            .cidrs
            .iter()
            .map(|rule| parse_cidr_rule(rule))
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Self {
            config: validated,
            cidrs,
        })
    }

    pub fn config(&self) -> SourceIpWhitelistConfig {
        self.config.clone()
    }

    /// Synchronous evaluation using local offline databases only.
    #[cfg(test)]
    pub fn evaluate(
        &self,
        ip: IpAddr,
        geo_service: &IpGeoService,
    ) -> Result<Option<IpGeoInfo>, String> {
        let geo_enabled = geo_service.is_enabled();
        let active_regions = geo_enabled && !self.config.regions.is_empty();
        if self.cidrs.is_empty() && !active_regions {
            return Ok(None);
        }

        let ip = normalize_ip(ip);
        if is_local_or_private_ip(ip) {
            return Ok(None);
        }
        if self.cidrs.iter().any(|net| net.contains(&ip)) {
            return Ok(None);
        }
        if !active_regions {
            return Err(format!("source IP {ip} not in CIDR whitelist"));
        }

        let geo = geo_service.lookup(ip);
        self.check_region_match(ip, geo.as_ref())?;
        Ok(geo)
    }

    /// Evaluates whether `ip` is allowed under this whitelist + offline GeoIP service.
    /// When local DB lookup fails or does NOT match configured region rules, falls back
    /// to Tencent Location Service WebService API (if `tencent_lbs_key` is configured).
    pub async fn evaluate_async(
        &self,
        ip: IpAddr,
        geo_service: &IpGeoService,
    ) -> Result<Option<IpGeoInfo>, String> {
        let geo_enabled = geo_service.is_enabled();
        let active_regions = geo_enabled && !self.config.regions.is_empty();
        if self.cidrs.is_empty() && !active_regions {
            return Ok(None);
        }

        let ip = normalize_ip(ip);
        if is_local_or_private_ip(ip) {
            return Ok(None);
        }
        if self.cidrs.iter().any(|net| net.contains(&ip)) {
            return Ok(None);
        }
        if !active_regions {
            return Err(format!("source IP {ip} not in CIDR whitelist"));
        }

        // 1. Try fast offline DB (ip2region / GeoLite2) first.
        let local_geo = geo_service.lookup(ip);
        if self.check_region_match(ip, local_geo.as_ref()).is_ok() {
            return Ok(local_geo);
        }

        // 2. Local DB lookup missed or failed region validation -> fallback to Tencent LBS API.
        if geo_service.has_tencent_fallback() {
            let tencent_geo = geo_service.lookup_tencent_lbs(ip).await;
            if let Some(ref geo) = tencent_geo {
                self.check_region_match(ip, Some(geo))?;
                return Ok(tencent_geo);
            }
        }

        self.check_region_match(ip, local_geo.as_ref())?;
        Ok(local_geo)
    }

    pub fn check_region_match(&self, ip: IpAddr, geo: Option<&IpGeoInfo>) -> Result<(), String> {
        let ip = normalize_ip(ip);
        let Some(geo) = geo else {
            return Err(format!(
                "source IP {ip} offline geolocation unavailable (fail-closed)"
            ));
        };
        if self
            .config
            .regions
            .iter()
            .any(|region| geo.matches_region(region))
        {
            Ok(())
        } else {
            let location = geo.summary();
            Err(format!(
                "source IP {ip} region '{location}' not in whitelist"
            ))
        }
    }
}

// ---------- Pure-Rust ip2region (.xdb) Offline Reader ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XdbIpVersion {
    V4,
    V6,
}

#[derive(Debug)]
pub struct XdbReader {
    data: Vec<u8>,
    ip_version: XdbIpVersion,
}

impl XdbReader {
    pub fn from_bytes(data: Vec<u8>) -> anyhow::Result<Self> {
        if data.len() < XDB_HEADER_LEN + XDB_VECTOR_INDEX_SIZE {
            bail!(
                "invalid ip2region xdb file: size {} is smaller than header + vector index",
                data.len()
            );
        }
        let version = u16::from_le_bytes([data[0], data[1]]);
        if version < 2 {
            bail!("unsupported ip2region xdb header version: {version}");
        }
        let start_index_ptr = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let end_index_ptr = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
        if start_index_ptr < XDB_HEADER_LEN + XDB_VECTOR_INDEX_SIZE
            || end_index_ptr < start_index_ptr
            || end_index_ptr >= data.len()
        {
            bail!(
                "invalid ip2region xdb index pointers: start={start_index_ptr}, end={end_index_ptr}, len={}",
                data.len()
            );
        }
        // In ip2region v3+, bytes 16..18 encode ip_version (4 or 6); v2 files store 0 (IPv4).
        let raw_ip_ver = u16::from_le_bytes([data[16], data[17]]);
        let ip_version = match raw_ip_ver {
            0 | 4 => XdbIpVersion::V4,
            6 => XdbIpVersion::V6,
            other => bail!("unsupported ip2region xdb ip_version: {other}"),
        };
        Ok(Self { data, ip_version })
    }

    pub fn len_bytes(&self) -> u64 {
        self.data.len() as u64
    }

    pub fn search(&self, ip: IpAddr) -> Option<String> {
        match (self.ip_version, normalize_ip(ip)) {
            (XdbIpVersion::V4, IpAddr::V4(v4)) => self.search_v4(v4),
            (XdbIpVersion::V6, IpAddr::V6(v6)) => self.search_v6(v6),
            _ => None,
        }
    }

    fn search_v4(&self, ip: Ipv4Addr) -> Option<String> {
        let octets = ip.octets();
        let ip_u32 = u32::from(ip);
        let il0 = octets[0] as usize;
        let il1 = octets[1] as usize;
        let idx = XDB_HEADER_LEN + (il0 * XDB_VECTOR_INDEX_COLS + il1) * XDB_VECTOR_INDEX_ENTRY_SIZE;
        let s_ptr = self.read_u32(idx)? as usize;
        let e_ptr = self.read_u32(idx + 4)? as usize;
        if s_ptr == 0 || e_ptr < s_ptr {
            return None;
        }
        let mut low = 0usize;
        let mut high = (e_ptr - s_ptr) / XDB_V4_SEGMENT_SIZE;
        while low <= high {
            let mid = (low + high) / 2;
            let p = s_ptr + mid * XDB_V4_SEGMENT_SIZE;
            if p + XDB_V4_SEGMENT_SIZE > self.data.len() {
                return None;
            }
            let sip = self.read_u32(p)?;
            if ip_u32 < sip {
                if mid == 0 {
                    return None;
                }
                high = mid - 1;
            } else {
                let eip = self.read_u32(p + 4)?;
                if ip_u32 > eip {
                    low = mid + 1;
                } else {
                    let data_len = self.read_u16(p + 8)? as usize;
                    let data_ptr = self.read_u32(p + 10)? as usize;
                    let slice = self.data.get(data_ptr..data_ptr.checked_add(data_len)?)?;
                    return std::str::from_utf8(slice).ok().map(str::to_string);
                }
            }
        }
        None
    }

    fn search_v6(&self, ip: Ipv6Addr) -> Option<String> {
        let octets = ip.octets();
        let il0 = octets[0] as usize;
        let il1 = octets[1] as usize;
        let idx = XDB_HEADER_LEN + (il0 * XDB_VECTOR_INDEX_COLS + il1) * XDB_VECTOR_INDEX_ENTRY_SIZE;
        let s_ptr = self.read_u32(idx)? as usize;
        let e_ptr = self.read_u32(idx + 4)? as usize;
        if s_ptr == 0 || e_ptr < s_ptr {
            return None;
        }
        let mut low = 0usize;
        let mut high = (e_ptr - s_ptr) / XDB_V6_SEGMENT_SIZE;
        while low <= high {
            let mid = (low + high) / 2;
            let p = s_ptr + mid * XDB_V6_SEGMENT_SIZE;
            if p + XDB_V6_SEGMENT_SIZE > self.data.len() {
                return None;
            }
            let sip = &self.data[p..p + 16];
            if octets.as_slice() < sip {
                if mid == 0 {
                    return None;
                }
                high = mid - 1;
            } else {
                let eip = &self.data[p + 16..p + 32];
                if octets.as_slice() > eip {
                    low = mid + 1;
                } else {
                    let data_len = self.read_u16(p + 32)? as usize;
                    let data_ptr = self.read_u32(p + 34)? as usize;
                    let slice = self.data.get(data_ptr..data_ptr.checked_add(data_len)?)?;
                    return std::str::from_utf8(slice).ok().map(str::to_string);
                }
            }
        }
        None
    }

    #[inline]
    fn read_u32(&self, offset: usize) -> Option<u32> {
        let bytes: [u8; 4] = self.data.get(offset..offset + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    #[inline]
    fn read_u16(&self, offset: usize) -> Option<u16> {
        let bytes: [u8; 2] = self.data.get(offset..offset + 2)?.try_into().ok()?;
        Some(u16::from_le_bytes(bytes))
    }
}

/// Parses an ip2region string into structured `IpGeoInfo` with clean English display fields
/// and raw Chinese location. Supports all ip2region schema variants:
/// - New v3/v4 5-field: `Country|Province|City|ISP|ISO` (e.g. `中国|广东省|深圳市|电信|CN`, `中国|上海市|0|电信|CN`)
/// - Legacy v2 5-field: `Country|0|Province|City|ISP` (e.g. `中国|0|上海市|上海市|电信`)
/// - 4-field: `Country|Province|City|ISP`
pub(crate) fn parse_ip2region_record(ip: &str, raw: &str) -> Option<IpGeoInfo> {
    let parts: Vec<&str> = raw.split('|').map(str::trim).collect();
    if parts.len() < 4 {
        return None;
    }
    fn clean<'a>(s: Option<&&'a str>) -> Option<&'a str> {
        s.copied().filter(|v| !v.is_empty() && *v != "0")
    }
    let is_iso2 = |s: &str| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase());

    let (country_raw, province_raw, city_raw, isp_raw, explicit_iso) = if parts.len() >= 5 {
        let p4 = clean(parts.get(4));
        let p1 = clean(parts.get(1));
        if p4.is_some_and(is_iso2) || (p1.is_some() && p4.is_none()) {
            // New v3/v4 format: Country|Province|City|ISP|ISO
            (
                clean(parts.first()),
                p1,
                clean(parts.get(2)),
                clean(parts.get(3)),
                p4.filter(|s| is_iso2(s)),
            )
        } else {
            // Legacy v2 format: Country|Region(0)|Province|City|ISP
            (
                clean(parts.first()),
                clean(parts.get(2)),
                clean(parts.get(3)),
                p4,
                None,
            )
        }
    } else {
        (
            clean(parts.first()),
            clean(parts.get(1)),
            clean(parts.get(2)),
            clean(parts.get(3)),
            None,
        )
    };

    if country_raw.is_none() && province_raw.is_none() && city_raw.is_none() && isp_raw.is_none() {
        return None;
    }

    let raw_parts: Vec<&str> = [country_raw, province_raw, city_raw]
        .into_iter()
        .flatten()
        .collect();
    let raw_location = (!raw_parts.is_empty()).then(|| raw_parts.join(" "));

    let country_code = explicit_iso
        .map(str::to_string)
        .or_else(|| country_raw.and_then(country_code_from_name));
    let adcode = if matches!(
        country_code.as_deref(),
        Some("CN" | "HK" | "MO" | "TW")
    ) {
        let prov_hint = province_raw.or_else(|| {
            country_raw.filter(|c| {
                matches!(
                    normalize_geo_text(c).as_str(),
                    "香港" | "澳门" | "台湾" | "hong kong" | "macao" | "taiwan"
                )
            })
        });
        crate::utils::china_divisions::resolve_china_adcode(prov_hint, city_raw, None)
            .map(str::to_string)
    } else {
        None
    };
    let country = country_raw.map(translate_geo_to_english);
    let region = province_raw.map(translate_geo_to_english);
    let city = city_raw
        .map(|raw| translate_city_to_english(province_raw, raw))
        .or_else(|| {
            // For direct-controlled municipalities (e.g. `中国|上海市|0|电信|CN`), mirror region as city.
            province_raw
                .filter(|p| {
                    let norm = normalize_geo_text(p);
                    matches!(norm.as_str(), "北京" | "上海" | "天津" | "重庆" | "香港" | "澳门")
                })
                .map(translate_geo_to_english)
        });
    let org = isp_raw.map(translate_isp_to_english);

    Some(IpGeoInfo {
        ip: ip.to_string(),
        country,
        country_code,
        region,
        city,
        adcode,
        org,
        timezone: None,
        raw_location,
        provider: "ip2region".to_string(),
    })
}

// ---------- Optional MaxMind GeoLite2-City (.mmdb) Reader ----------

#[derive(Deserialize)]
struct MmdbCityRecord<'a> {
    #[serde(borrow)]
    country: Option<MmdbCountry<'a>>,
    #[serde(borrow)]
    subdivisions: Option<Vec<MmdbSubdivision<'a>>>,
    #[serde(borrow)]
    city: Option<MmdbCity<'a>>,
    #[serde(borrow)]
    location: Option<MmdbLocation<'a>>,
}

#[derive(Deserialize)]
struct MmdbCountry<'a> {
    iso_code: Option<&'a str>,
    #[serde(borrow)]
    names: Option<MmdbNames<'a>>,
}

#[derive(Deserialize)]
struct MmdbSubdivision<'a> {
    iso_code: Option<&'a str>,
    #[serde(borrow)]
    names: Option<MmdbNames<'a>>,
}

#[derive(Deserialize)]
struct MmdbCity<'a> {
    #[serde(borrow)]
    names: Option<MmdbNames<'a>>,
}

#[derive(Deserialize)]
struct MmdbNames<'a> {
    en: Option<&'a str>,
    #[serde(rename = "zh-CN")]
    zh_cn: Option<&'a str>,
}

#[derive(Deserialize)]
struct MmdbLocation<'a> {
    time_zone: Option<&'a str>,
}

struct GeoLite2Reader {
    reader: maxminddb::Reader<Vec<u8>>,
}

impl GeoLite2Reader {
    fn from_path(path: &Path) -> anyhow::Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("failed to read GeoLite2 database at {}", path.display()))?;
        let reader = maxminddb::Reader::from_source(bytes)
            .with_context(|| format!("invalid GeoLite2 mmdb file at {}", path.display()))?;
        Ok(Self { reader })
    }

    fn lookup(&self, ip: IpAddr) -> Option<IpGeoInfo> {
        let record: MmdbCityRecord<'_> = self.reader.lookup(ip).ok()?.decode().ok()??;
        let country_code = record
            .country
            .as_ref()
            .and_then(|c| c.iso_code)
            .map(str::to_string);
        let country = record
            .country
            .as_ref()
            .and_then(|c| c.names.as_ref())
            .and_then(|n| n.en.or(n.zh_cn))
            .map(str::to_string);
        let region = record
            .subdivisions
            .as_ref()
            .and_then(|list| list.first())
            .and_then(|s| s.names.as_ref())
            .and_then(|n| n.en.or(n.zh_cn))
            .map(str::to_string);
        let city = record
            .city
            .as_ref()
            .and_then(|c| c.names.as_ref())
            .and_then(|n| n.en.or(n.zh_cn))
            .map(str::to_string);
        let timezone = record
            .location
            .as_ref()
            .and_then(|l| l.time_zone)
            .map(str::to_string);

        let zh_parts: Vec<&str> = [
            record
                .country
                .as_ref()
                .and_then(|c| c.names.as_ref())
                .and_then(|n| n.zh_cn),
            record
                .subdivisions
                .as_ref()
                .and_then(|list| list.first())
                .and_then(|s| s.names.as_ref())
                .and_then(|n| n.zh_cn),
            record
                .city
                .as_ref()
                .and_then(|c| c.names.as_ref())
                .and_then(|n| n.zh_cn),
        ]
        .into_iter()
        .flatten()
        .collect();
        let raw_location = (!zh_parts.is_empty()).then(|| zh_parts.join(" "));

        let subdivision = record.subdivisions.as_ref().and_then(|list| list.first());
        let subdivision_iso = subdivision.and_then(|s| s.iso_code);
        let region_zh = subdivision
            .and_then(|s| s.names.as_ref())
            .and_then(|n| n.zh_cn);
        let city_zh = record
            .city
            .as_ref()
            .and_then(|c| c.names.as_ref())
            .and_then(|n| n.zh_cn);
        let adcode = match country_code.as_deref() {
            Some("CN") => crate::utils::china_divisions::resolve_china_adcode(
                region_zh.or(region.as_deref()),
                city_zh.or(city.as_deref()),
                subdivision_iso,
            )
            .map(str::to_string),
            Some("HK") => Some("810000".to_string()),
            Some("MO") => Some("820000".to_string()),
            Some("TW") => crate::utils::china_divisions::resolve_china_adcode(
                Some("台湾"),
                city_zh.or(city.as_deref()),
                Some("TW"),
            )
            .map(str::to_string),
            _ => None,
        };

        if country.is_none() && region.is_none() && city.is_none() && country_code.is_none() {
            return None;
        }
        Some(IpGeoInfo {
            ip: ip.to_string(),
            country,
            country_code,
            region,
            city,
            adcode,
            org: None,
            timezone,
            raw_location,
            provider: "GeoLite2".to_string(),
        })
    }
}

// ---------- Offline IpGeoService Manager ----------

struct IpGeoState {
    config: IpGeoConfig,
    ip2region: Option<Arc<XdbReader>>,
    ip2region_updated_at: Option<i64>,
    geolite2: Option<Arc<GeoLite2Reader>>,
    last_error: Option<String>,
    updater_cancel: Option<CancellationToken>,
}

#[derive(Clone)]
struct CachedTencentEntry {
    value: Option<IpGeoInfo>,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct IpGeoService {
    state: Arc<RwLock<IpGeoState>>,
    updating: Arc<AtomicBool>,
    update_lock: Arc<tokio::sync::Mutex<()>>,
    tencent_cache: Arc<DashMap<IpAddr, CachedTencentEntry>>,
    tencent_in_flight: Arc<DashMap<IpAddr, watch::Receiver<Option<Option<IpGeoInfo>>>>>,
    #[cfg(test)]
    test_overrides: Arc<DashMap<IpAddr, IpGeoInfo>>,
    #[cfg(test)]
    test_tencent_overrides: Arc<DashMap<IpAddr, Option<IpGeoInfo>>>,
}

impl Default for IpGeoService {
    fn default() -> Self {
        Self::new()
    }
}

impl IpGeoService {
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(IpGeoState {
                config: IpGeoConfig {
                    enabled: false,
                    ..IpGeoConfig::default()
                },
                ip2region: None,
                ip2region_updated_at: None,
                geolite2: None,
                last_error: None,
                updater_cancel: None,
            })),
            updating: Arc::new(AtomicBool::new(false)),
            update_lock: Arc::new(tokio::sync::Mutex::new(())),
            tencent_cache: Arc::new(DashMap::new()),
            tencent_in_flight: Arc::new(DashMap::new()),
            #[cfg(test)]
            test_overrides: Arc::new(DashMap::new()),
            #[cfg(test)]
            test_tencent_overrides: Arc::new(DashMap::new()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.state.read().config.enabled
    }

    pub fn has_tencent_fallback(&self) -> bool {
        let state = self.state.read();
        state.config.enabled && !state.config.tencent_lbs_key.trim().is_empty()
    }

    pub fn config(&self) -> IpGeoConfig {
        self.state.read().config.clone()
    }

    pub fn status(&self) -> IpGeoStatus {
        let state = self.state.read();
        let ip2region_loaded = state.ip2region.is_some();
        let geolite2_loaded = state.geolite2.is_some();
        let tencent_configured = !state.config.tencent_lbs_key.trim().is_empty();
        IpGeoStatus {
            enabled: state.config.enabled,
            ready: state.config.enabled
                && (ip2region_loaded || geolite2_loaded || tencent_configured),
            ip2region_loaded,
            ip2region_size_bytes: state
                .ip2region
                .as_ref()
                .map(|r| r.len_bytes())
                .unwrap_or(0),
            ip2region_updated_at: state.ip2region_updated_at,
            geolite2_loaded,
            updating: self.updating.load(Ordering::Acquire),
            last_error: state.last_error.clone(),
        }
    }

    #[cfg(test)]
    pub fn inject_test_geo(&self, ip: IpAddr, geo: IpGeoInfo) {
        self.test_overrides.insert(normalize_ip(ip), geo);
    }

    #[cfg(test)]
    pub fn inject_test_tencent_geo(&self, ip: IpAddr, geo: Option<IpGeoInfo>) {
        self.test_tencent_overrides.insert(normalize_ip(ip), geo);
    }

    /// Applies a new `IpGeoConfig` cleanly:
    /// - When `enabled == false`: cancels any periodic updater, releases in-memory DBs.
    /// - When `enabled == true`: loads local `.xdb` / `.mmdb` if present; spawns first-time
    ///   download if `ip2region_path` is missing; starts periodic updater if interval > 0.
    pub fn apply_config(&self, config: IpGeoConfig) -> anyhow::Result<IpGeoStatus> {
        let config = config.validate()?;

        // Cancel previous periodic updater before reconfiguring.
        let prev_cancel = {
            let mut state = self.state.write();
            state.updater_cancel.take()
        };
        if let Some(cancel) = prev_cancel {
            cancel.cancel();
        }

        if !config.enabled {
            {
                let mut state = self.state.write();
                state.config = config;
                state.ip2region = None;
                state.ip2region_updated_at = None;
                state.geolite2 = None;
                state.last_error = None;
            }
            return Ok(self.status());
        }

        let mut errors = Vec::new();

        // Try loading existing local ip2region.xdb (if present).
        let (ip2region_reader, ip2region_updated_at, need_initial_download) =
            if !config.ip2region_path.is_empty() {
                let path = PathBuf::from(&config.ip2region_path);
                if path.exists() {
                    match load_xdb_from_path(&path) {
                        Ok((reader, mtime)) => {
                            log::info!(
                                "loaded offline ip2region database from {} ({} bytes)",
                                path.display(),
                                reader.len_bytes()
                            );
                            (Some(Arc::new(reader)), mtime, false)
                        }
                        Err(err) => {
                            log::warn!(
                                "failed to load local ip2region database {}: {err:#}",
                                path.display()
                            );
                            errors.push(format!("ip2region 加载失败: {err}"));
                            (None, None, !config.ip2region_url.is_empty())
                        }
                    }
                } else {
                    (None, None, !config.ip2region_url.is_empty())
                }
            } else {
                (None, None, false)
            };

        // Try loading optional GeoLite2-City.mmdb.
        let geolite2_reader = if !config.geolite2_path.is_empty() {
            let path = PathBuf::from(&config.geolite2_path);
            match GeoLite2Reader::from_path(&path) {
                Ok(reader) => {
                    log::info!("loaded optional GeoLite2 database from {}", path.display());
                    Some(Arc::new(reader))
                }
                Err(err) => {
                    log::warn!(
                        "failed to load GeoLite2 database {}: {err:#}",
                        path.display()
                    );
                    errors.push(format!("GeoLite2 加载失败: {err}"));
                    None
                }
            }
        } else {
            None
        };

        let cancel = CancellationToken::new();
        {
            let mut state = self.state.write();
            state.config = config.clone();
            state.ip2region = ip2region_reader;
            state.ip2region_updated_at = ip2region_updated_at;
            state.geolite2 = geolite2_reader;
            state.last_error = if errors.is_empty() {
                None
            } else {
                Some(errors.join("; "))
            };
            state.updater_cancel = Some(cancel.clone());
        }

        // First-time download in background if ip2region file does not exist yet.
        if need_initial_download && let Ok(handle) = tokio::runtime::Handle::try_current() {
            let service = self.clone();
            let cancel_init = cancel.clone();
            handle.spawn(async move {
                if cancel_init.is_cancelled() {
                    return;
                }
                if let Err(err) = service.update_ip2region_now().await {
                    log::warn!("initial ip2region download failed: {err:#}");
                }
            });
        }

        // Periodic background updater (only when enabled & interval > 0 & URL configured).
        if config.update_interval_hours > 0
            && !config.ip2region_path.is_empty()
            && !config.ip2region_url.is_empty()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let service = self.clone();
            let interval = Duration::from_secs(config.update_interval_hours.saturating_mul(3600));
            handle.spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(interval) => {
                            if cancel.is_cancelled() || !service.is_enabled() {
                                break;
                            }
                            if let Err(err) = service.update_ip2region_now().await {
                                log::warn!("periodic ip2region update failed: {err:#}");
                            }
                        }
                    }
                }
            });
        }

        Ok(self.status())
    }

    /// Downloads fresh `ip2region.xdb`, validates it, atomically persists to disk,
    /// swaps in-memory reader, and reloads optional `geolite2_path`.
    pub async fn update_ip2region_now(&self) -> anyhow::Result<IpGeoStatus> {
        let _guard = self.update_lock.lock().await;
        let config = self.config();
        if !config.enabled {
            bail!("归属地功能未启用");
        }
        if config.ip2region_path.is_empty() || config.ip2region_url.is_empty() {
            bail!("未配置 ip2region_path 或 ip2region_url");
        }

        self.updating.store(true, Ordering::Release);
        let result = self.perform_update(&config).await;
        self.updating.store(false, Ordering::Release);

        match result {
            Ok(()) => Ok(self.status()),
            Err(err) => {
                self.state.write().last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    async fn perform_update(&self, config: &IpGeoConfig) -> anyhow::Result<()> {
        log::info!(
            "downloading ip2region database from {} -> {}",
            config.ip2region_url,
            config.ip2region_path
        );
        let bytes = download_http_bytes(&config.ip2region_url).await?;
        let reader = XdbReader::from_bytes(bytes.clone())
            .context("downloaded ip2region file failed header validation")?;

        let path = PathBuf::from(&config.ip2region_path);
        let write_path = path.clone();
        tokio::task::spawn_blocking(move || atomic_write_bytes(&write_path, &bytes))
            .await
            .context("persist task join failed")??;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        let geolite2_reloaded = if !config.geolite2_path.is_empty() {
            let geo_path = PathBuf::from(&config.geolite2_path);
            GeoLite2Reader::from_path(&geo_path).ok().map(Arc::new)
        } else {
            None
        };

        let mut state = self.state.write();
        if state.config.enabled && state.config.ip2region_path == config.ip2region_path {
            state.ip2region = Some(Arc::new(reader));
            state.ip2region_updated_at = Some(now);
            if geolite2_reloaded.is_some() {
                state.geolite2 = geolite2_reloaded;
            }
            state.last_error = None;
        }
        log::info!(
            "ip2region database updated successfully ({} bytes)",
            path.metadata().map(|m| m.len()).unwrap_or(0)
        );
        Ok(())
    }

    /// Synchronous, microsecond-level offline geolocation lookup.
    /// Never makes any network request!
    pub fn lookup(&self, ip: IpAddr) -> Option<IpGeoInfo> {
        let ip = normalize_ip(ip);
        if is_local_or_private_ip(ip) {
            return Some(IpGeoInfo::private(ip));
        }

        #[cfg(test)]
        if let Some(geo) = self.test_overrides.get(&ip) {
            return Some(geo.clone());
        }

        let (enabled, xdb, mmdb) = {
            let state = self.state.read();
            (
                state.config.enabled,
                state.ip2region.clone(),
                state.geolite2.clone(),
            )
        };
        if !enabled {
            return None;
        }

        let ip_str = ip.to_string();
        let xdb_geo = xdb
            .as_ref()
            .and_then(|reader| reader.search(ip))
            .and_then(|raw| parse_ip2region_record(&ip_str, &raw));
        let mmdb_geo = mmdb.as_ref().and_then(|reader| reader.lookup(ip));

        match (mmdb_geo, xdb_geo) {
            (Some(mut en), Some(cn)) => {
                // Combine GeoLite2 native English + timezone with ip2region ISP & accurate domestic raw_location.
                if en.org.is_none() {
                    en.org = cn.org;
                }
                if cn.country_code.as_deref() == Some("CN") {
                    // Prefer ip2region's city/province/adcode accuracy for China while keeping English names.
                    if cn.city.is_some() {
                        en.city = cn.city;
                    }
                    if cn.region.is_some() {
                        en.region = cn.region;
                    }
                    if cn.adcode.is_some() {
                        en.adcode = cn.adcode;
                    }
                    if cn.raw_location.is_some() {
                        en.raw_location = cn.raw_location;
                    }
                } else {
                    if en.adcode.is_none() {
                        en.adcode = cn.adcode;
                    }
                    if en.raw_location.is_none() {
                        en.raw_location = cn.raw_location;
                    }
                }
                en.provider = "GeoLite2 + ip2region".to_string();
                Some(en)
            }
            (Some(en), None) => Some(en),
            (None, Some(cn)) => Some(cn),
            (None, None) => None,
        }
    }

    /// Fallback lookup via Tencent Location Service WebService IP API:
    /// `https://apis.map.qq.com/ws/location/v1/ip?ip={ip}&key={key}`
    /// Cached in memory (24h positive / 60s negative) with in-flight deduplication.
    pub async fn lookup_tencent_lbs(&self, ip: IpAddr) -> Option<IpGeoInfo> {
        let ip = normalize_ip(ip);
        if is_local_or_private_ip(ip) {
            return Some(IpGeoInfo::private(ip));
        }

        #[cfg(test)]
        if let Some(entry) = self.test_tencent_overrides.get(&ip) {
            return entry.clone();
        }

        let key = {
            let state = self.state.read();
            if !state.config.enabled {
                return None;
            }
            let key = state.config.tencent_lbs_key.trim().to_string();
            if key.is_empty() {
                return None;
            }
            key
        };

        let now = Instant::now();
        if let Some(entry) = self.tencent_cache.get(&ip) {
            if entry.expires_at > now {
                return entry.value.clone();
            }
            drop(entry);
            self.tencent_cache.remove(&ip);
        }

        enum LookupRole {
            Leader(watch::Sender<Option<Option<IpGeoInfo>>>),
            Follower(watch::Receiver<Option<Option<IpGeoInfo>>>),
        }

        let role = match self.tencent_in_flight.entry(ip) {
            dashmap::mapref::entry::Entry::Occupied(entry) => {
                LookupRole::Follower(entry.get().clone())
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                let (tx, rx) = watch::channel(None);
                entry.insert(rx);
                LookupRole::Leader(tx)
            }
        };

        match role {
            LookupRole::Follower(mut rx) => {
                if rx.wait_for(|v| v.is_some()).await.is_ok() {
                    return rx.borrow().clone().flatten();
                }
                None
            }
            LookupRole::Leader(tx) => {
                let result = match fetch_tencent_lbs_ip(ip, &key).await {
                    Ok(info) => Some(info),
                    Err(err) => {
                        log::warn!("Tencent LBS IP lookup failed for {ip}: {err:#}");
                        None
                    }
                };
                let ttl = if result.is_some() {
                    TENCENT_CACHE_TTL
                } else {
                    TENCENT_NEGATIVE_CACHE_TTL
                };
                self.insert_tencent_cache(ip, result.clone(), ttl);
                let _ = tx.send(Some(result.clone()));
                self.tencent_in_flight.remove(&ip);
                result
            }
        }
    }

    fn insert_tencent_cache(&self, ip: IpAddr, value: Option<IpGeoInfo>, ttl: Duration) {
        if self.tencent_cache.len() >= TENCENT_CACHE_MAX_ENTRIES {
            let now = Instant::now();
            self.tencent_cache.retain(|_, entry| entry.expires_at > now);
            if self.tencent_cache.len() >= TENCENT_CACHE_MAX_ENTRIES {
                let keys: Vec<IpAddr> = self
                    .tencent_cache
                    .iter()
                    .take(TENCENT_CACHE_MAX_ENTRIES / 10)
                    .map(|entry| *entry.key())
                    .collect();
                for k in keys {
                    self.tencent_cache.remove(&k);
                }
            }
        }
        self.tencent_cache.insert(
            ip,
            CachedTencentEntry {
                value,
                expires_at: Instant::now() + ttl,
            },
        );
    }
}

async fn fetch_tencent_lbs_ip(ip: IpAddr, key: &str) -> anyhow::Result<IpGeoInfo> {
    let ip_str = ip.to_string();
    let path = format!("/ws/location/v1/ip?ip={ip_str}&key={key}");
    let raw = tokio::time::timeout(TENCENT_LBS_TIMEOUT, async {
        let tcp = TcpStream::connect(("apis.map.qq.com", 443))
            .await
            .context("connect apis.map.qq.com:443")?;
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: apis.map.qq.com\r\nUser-Agent: vnts2/{}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            env!("CARGO_PKG_VERSION")
        );
        let connector = shared_tls_connector()?;
        let server_name = ServerName::try_from("apis.map.qq.com".to_string())
            .map_err(|_| anyhow::anyhow!("invalid server name apis.map.qq.com"))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .context("tls handshake apis.map.qq.com")?;
        send_and_read_http_limited(tls, request.as_bytes(), TENCENT_LBS_MAX_BYTES).await
    })
    .await
    .map_err(|_| anyhow::anyhow!("timeout querying Tencent LBS IP API"))??;

    let (status, _, body) = parse_http_response(&raw)?;
    if status != 200 {
        bail!("Tencent LBS HTTP status {status}");
    }
    let text = String::from_utf8_lossy(&body);
    parse_tencent_lbs_json(&ip_str, &text)
}

pub(crate) fn parse_tencent_lbs_json(ip: &str, body: &str) -> anyhow::Result<IpGeoInfo> {
    let val: Value = serde_json::from_str(body).context("invalid Tencent LBS JSON")?;
    let status = val
        .get("status")
        .and_then(Value::as_i64)
        .context("Tencent LBS JSON missing status")?;
    if status != 0 {
        let msg = val
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        bail!("Tencent LBS API error status={status}, message={msg}");
    }
    let ad_info = val
        .get("result")
        .and_then(|r| r.get("ad_info"))
        .context("Tencent LBS JSON missing result.ad_info")?;

    let str_field = |k: &str| -> Option<&str> {
        ad_info
            .get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let nation_raw = str_field("nation");
    let province_raw = str_field("province");
    let city_raw = str_field("city");
    let district_raw = str_field("district");
    let raw_adcode = ad_info.get("adcode").and_then(|v| {
        if let Some(n) = v.as_i64() {
            (n >= 100_000 && n <= 999_999).then(|| format!("{n:06}"))
        } else {
            v.as_str()
                .map(str::trim)
                .filter(|s| crate::utils::china_divisions::is_adcode(s))
                .map(str::to_string)
        }
    });

    if nation_raw.is_none()
        && province_raw.is_none()
        && city_raw.is_none()
        && district_raw.is_none()
    {
        bail!("Tencent LBS returned empty ad_info");
    }

    let raw_parts: Vec<&str> = [nation_raw, province_raw, city_raw, district_raw]
        .into_iter()
        .flatten()
        .collect();
    let raw_location = (!raw_parts.is_empty()).then(|| raw_parts.join(" "));

    let country_code = nation_raw.and_then(country_code_from_name);
    let adcode = raw_adcode.or_else(|| {
        if matches!(country_code.as_deref(), Some("CN" | "HK" | "MO" | "TW")) {
            crate::utils::china_divisions::resolve_china_adcode(
                province_raw.or(nation_raw),
                city_raw,
                None,
            )
            .map(str::to_string)
        } else {
            None
        }
    });
    let country = nation_raw.map(translate_geo_to_english);
    let region = province_raw.map(translate_geo_to_english);
    let city = city_raw.map(|raw| translate_city_to_english(province_raw, raw));

    Ok(IpGeoInfo {
        ip: ip.to_string(),
        country,
        country_code,
        region,
        city,
        adcode,
        org: None,
        timezone: None,
        raw_location,
        provider: "tencent-lbs".to_string(),
    })
}

fn load_xdb_from_path(path: &Path) -> anyhow::Result<(XdbReader, Option<i64>)> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("failed to stat {}", path.display()))?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    let bytes = std::fs::read(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let reader = XdbReader::from_bytes(bytes)?;
    Ok((reader, mtime))
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("ip2region.xdb"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    std::fs::write(&tmp_path, bytes)
        .with_context(|| format!("failed to write temp file {}", tmp_path.display()))?;
    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("failed to rename {} -> {}", tmp_path.display(), path.display()))?;
    Ok(())
}

// ---------- Pure-Rust HTTP/HTTPS Downloader (only for ip2region.xdb updates) ----------

struct ParsedHttpUrl {
    https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_http_url(url: &str) -> anyhow::Result<ParsedHttpUrl> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("下载地址仅支持 http:// 或 https://");
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        bail!("下载地址缺少主机名");
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if authority.starts_with('[') {
        if let Some((h, p)) = authority.rsplit_once("]:") {
            let port = p.parse::<u16>().context("无效的下载地址端口")?;
            (h.trim_start_matches('[').to_string(), port)
        } else {
            (
                authority
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string(),
                default_port,
            )
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().context("无效的下载地址端口")?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        bail!("下载地址主机名无效");
    }
    Ok(ParsedHttpUrl {
        https,
        host,
        port,
        path_and_query,
    })
}

fn shared_tls_connector() -> anyhow::Result<TlsConnector> {
    static CONNECTOR: OnceLock<Result<TlsConnector, String>> = OnceLock::new();
    let result = CONNECTOR.get_or_init(|| {
        let mut root_store = RootCertStore::empty();
        // Always include bundled Mozilla root CAs so minimal Docker images (scratch/alpine
        // without ca-certificates) and embedded/musl builds can verify HTTPS endpoints.
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(config)))
    });
    result.clone().map_err(|e| anyhow::anyhow!(e))
}

async fn download_http_bytes(initial_url: &str) -> anyhow::Result<Vec<u8>> {
    let mut current_url = initial_url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let parsed = parse_http_url(&current_url)?;
        let raw = tokio::time::timeout(DOWNLOAD_TIMEOUT, async {
            let tcp = TcpStream::connect((parsed.host.as_str(), parsed.port))
                .await
                .with_context(|| format!("connect {}:{}", parsed.host, parsed.port))?;
            let host_header = if (parsed.https && parsed.port == 443)
                || (!parsed.https && parsed.port == 80)
            {
                parsed.host.clone()
            } else {
                format!("{}:{}", parsed.host, parsed.port)
            };
            let request = format!(
                "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: vnts2/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
                parsed.path_and_query,
                env!("CARGO_PKG_VERSION")
            );
            if parsed.https {
                let connector = shared_tls_connector()?;
                let server_name = ServerName::try_from(parsed.host.clone())
                    .map_err(|_| anyhow::anyhow!("invalid server name {}", parsed.host))?;
                let tls = connector
                    .connect(server_name, tcp)
                    .await
                    .with_context(|| format!("tls handshake {}", parsed.host))?;
                send_and_read_http(tls, request.as_bytes()).await
            } else {
                send_and_read_http(tcp, request.as_bytes()).await
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("下载超时: {current_url}"))??;

        let (status, location, body) = parse_http_response(&raw)?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let next = location.context("HTTP redirect missing Location header")?;
            current_url = if next.starts_with("http://") || next.starts_with("https://") {
                next
            } else if next.starts_with('/') {
                let scheme = if parsed.https { "https" } else { "http" };
                format!("{scheme}://{}:{}{next}", parsed.host, parsed.port)
            } else {
                bail!("unsupported redirect Location: {next}");
            };
            continue;
        }
        if status != 200 {
            bail!("HTTP 下载失败，状态码 {status}");
        }
        return Ok(body);
    }
    bail!("HTTP 重定向次数过多")
}

async fn send_and_read_http<S>(stream: S, req: &[u8]) -> anyhow::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    send_and_read_http_limited(stream, req, DOWNLOAD_MAX_BYTES).await
}

async fn send_and_read_http_limited<S>(
    mut stream: S,
    req: &[u8],
    max_bytes: usize,
) -> anyhow::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(req).await?;
    stream.flush().await?;
    let mut buf = Vec::with_capacity(max_bytes.min(64 * 1024));
    let mut chunk = [0u8; 16 * 1024];
    let mut expected_total_len: Option<usize> = None;
    loop {
        let n = match stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(err)
                if err.kind() == std::io::ErrorKind::UnexpectedEof
                    && buf.windows(4).any(|w| w == b"\r\n\r\n") =>
            {
                // Some TLS servers close the TCP socket without a TLS close_notify alert
                // right after sending the full HTTP body.
                break;
            }
            Err(err) => return Err(err.into()),
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > max_bytes {
            bail!("HTTP 响应超过最大限制 ({max_bytes} bytes)");
        }
        if expected_total_len.is_none()
            && let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            && let Ok(header_str) = std::str::from_utf8(&buf[..header_end])
        {
            for line in header_str.split("\r\n").skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                    && let Ok(content_len) = v.trim().parse::<usize>()
                {
                    expected_total_len = Some(header_end + 4 + content_len);
                    break;
                }
            }
        }
        if let Some(total) = expected_total_len
            && buf.len() >= total
        {
            buf.truncate(total);
            break;
        }
    }
    Ok(buf)
}

fn parse_http_response(raw: &[u8]) -> anyhow::Result<(u16, Option<String>, Vec<u8>)> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("malformed HTTP response: missing header terminator")?;
    let header_str = std::str::from_utf8(&raw[..header_end]).context("invalid HTTP headers")?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().context("missing HTTP status line")?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .context("missing HTTP status code")?
        .parse()
        .context("invalid HTTP status code")?;

    let mut is_chunked = false;
    let mut location = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if key.eq_ignore_ascii_case("location") {
                location = Some(val.to_string());
            }
        }
    }

    let body_bytes = &raw[header_end + 4..];
    let decoded = if is_chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    Ok((status_code, location, decoded))
}

fn decode_chunked_body(mut input: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&input[..pos])
            .context("invalid chunk size")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16).context("invalid hex chunk size")?;
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size {
            bail!("truncated chunked response");
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Ok(out)
}

// ---------- Bilingual Geo Normalization & English Translation ----------

fn country_code_from_name(name: &str) -> Option<String> {
    let norm = normalize_geo_text(name);
    let code = match norm.as_str() {
        "中国" | "china" | "cn" => "CN",
        "香港" | "hong kong" | "hongkong" | "hk" => "HK",
        "台湾" | "taiwan" | "tw" => "TW",
        "澳门" | "macao" | "macau" | "mo" => "MO",
        "美国" | "united states" | "usa" | "us" => "US",
        "日本" | "japan" | "jp" => "JP",
        "新加坡" | "singapore" | "sg" => "SG",
        "韩国" | "south korea" | "korea" | "kr" => "KR",
        "德国" | "germany" | "de" => "DE",
        "英国" | "united kingdom" | "uk" | "gb" => "GB",
        "法国" | "france" | "fr" => "FR",
        "荷兰" | "netherlands" | "nl" => "NL",
        "加拿大" | "canada" | "ca" => "CA",
        "澳大利亚" | "australia" | "au" => "AU",
        "俄罗斯" | "russia" | "ru" => "RU",
        "印度" | "india" | "in" => "IN",
        "马来西亚" | "malaysia" | "my" => "MY",
        "泰国" | "thailand" | "th" => "TH",
        "越南" | "vietnam" | "vn" => "VN",
        _ => return None,
    };
    Some(code.to_string())
}

fn translate_geo_to_english(raw: &str) -> String {
    let norm = normalize_geo_text(raw);
    for (zh, en) in ZH_TO_EN_GEO {
        if norm == *zh {
            return (*en).to_string();
        }
    }
    if let Some(en) = crate::utils::china_divisions::lookup_china_english_name(None, raw) {
        return en.to_string();
    }
    raw.trim().to_string()
}

fn translate_city_to_english(province_hint: Option<&str>, raw: &str) -> String {
    if let Some(en) = crate::utils::china_divisions::lookup_china_english_name(province_hint, raw) {
        return en.to_string();
    }
    translate_geo_to_english(raw)
}

fn translate_isp_to_english(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed {
        "电信" | "中国电信" => "China Telecom".to_string(),
        "联通" | "中国联通" => "China Unicom".to_string(),
        "移动" | "中国移动" => "China Mobile".to_string(),
        "广电" | "中国广电" => "China Broadnet".to_string(),
        "教育网" => "CERNET".to_string(),
        "铁通" => "China Tietong".to_string(),
        "鹏博士" => "Dr. Peng Telecom".to_string(),
        "阿里云" => "Alibaba Cloud".to_string(),
        "腾讯云" => "Tencent Cloud".to_string(),
        "华为云" => "Huawei Cloud".to_string(),
        "内网IP" => "Local / Private Network".to_string(),
        other => other.to_string(),
    }
}

fn normalize_geo_text(input: &str) -> String {
    // Collapse internal whitespace (ASCII & full-width) into single spaces, lowercase,
    // and strip common Chinese administrative suffixes.
    let collapsed = input
        .split(|c: char| c.is_whitespace() || c == '\u{3000}')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let mut s = collapsed.to_lowercase();
    for suffix in [
        "特别行政区",
        "维吾尔自治区",
        "壮族自治区",
        "回族自治区",
        "自治区",
        "自治州",
        "省",
        "市",
    ] {
        if s.ends_with(suffix) && s.len() > suffix.len() {
            s.truncate(s.len() - suffix.len());
            break;
        }
    }
    s.trim().to_string()
}

const ZH_TO_EN_GEO: &[(&str, &str)] = &[
    ("中国", "China"),
    ("香港", "Hong Kong"),
    ("台湾", "Taiwan"),
    ("澳门", "Macao"),
    ("美国", "United States"),
    ("日本", "Japan"),
    ("新加坡", "Singapore"),
    ("韩国", "South Korea"),
    ("德国", "Germany"),
    ("英国", "United Kingdom"),
    ("法国", "France"),
    ("荷兰", "Netherlands"),
    ("加拿大", "Canada"),
    ("澳大利亚", "Australia"),
    ("俄罗斯", "Russia"),
    ("印度", "India"),
    ("马来西亚", "Malaysia"),
    ("泰国", "Thailand"),
    ("越南", "Vietnam"),
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal valid ip2region v2/v3 IPv4 `.xdb` binary for offline tests.
    fn build_synthetic_xdb_v4(entries: &[(Ipv4Addr, Ipv4Addr, &str)]) -> Vec<u8> {
        let mut buf = vec![0u8; XDB_HEADER_LEN + XDB_VECTOR_INDEX_SIZE];
        // Header version = 2, ip_version = 4
        buf[0..2].copy_from_slice(&2u16.to_le_bytes());
        buf[2..4].copy_from_slice(&1u16.to_le_bytes());
        buf[16..18].copy_from_slice(&4u16.to_le_bytes());

        // Write region strings first
        let mut region_ptrs = Vec::with_capacity(entries.len());
        for (_, _, region) in entries {
            let ptr = buf.len() as u32;
            let bytes = region.as_bytes();
            buf.extend_from_slice(bytes);
            region_ptrs.push((ptr, bytes.len() as u16));
        }

        // Write segment index entries sorted by start_ip
        let start_index_ptr = buf.len() as u32;
        let mut segment_ptrs = Vec::with_capacity(entries.len());
        for ((sip, eip, _), (data_ptr, data_len)) in entries.iter().zip(region_ptrs.iter()) {
            let seg_ptr = buf.len() as u32;
            segment_ptrs.push((sip.octets()[0] as usize, sip.octets()[1] as usize, seg_ptr));
            buf.extend_from_slice(&u32::from(*sip).to_le_bytes());
            buf.extend_from_slice(&u32::from(*eip).to_le_bytes());
            buf.extend_from_slice(&data_len.to_le_bytes());
            buf.extend_from_slice(&data_ptr.to_le_bytes());
        }
        let end_index_ptr = (buf.len() - XDB_V4_SEGMENT_SIZE) as u32;

        buf[8..12].copy_from_slice(&start_index_ptr.to_le_bytes());
        buf[12..16].copy_from_slice(&end_index_ptr.to_le_bytes());

        // Populate vector index for each (il0, il1)
        for &(il0, il1, seg_ptr) in &segment_ptrs {
            let v_idx =
                XDB_HEADER_LEN + (il0 * XDB_VECTOR_INDEX_COLS + il1) * XDB_VECTOR_INDEX_ENTRY_SIZE;
            let cur_s = u32::from_le_bytes(buf[v_idx..v_idx + 4].try_into().unwrap());
            if cur_s == 0 || seg_ptr < cur_s {
                buf[v_idx..v_idx + 4].copy_from_slice(&seg_ptr.to_le_bytes());
            }
            let cur_e = u32::from_le_bytes(buf[v_idx + 4..v_idx + 8].try_into().unwrap());
            if seg_ptr > cur_e {
                buf[v_idx + 4..v_idx + 8].copy_from_slice(&seg_ptr.to_le_bytes());
            }
        }
        buf
    }

    #[test]
    fn xdb_v4_reader_parses_and_translates_offline_regions() {
        let xdb_bytes = build_synthetic_xdb_v4(&[
            (
                Ipv4Addr::new(114, 80, 0, 0),
                Ipv4Addr::new(114, 80, 255, 255),
                "中国|0|上海市|上海市|电信",
            ),
            (
                Ipv4Addr::new(202, 106, 0, 0),
                Ipv4Addr::new(202, 106, 255, 255),
                "中国|0|北京市|北京市|联通",
            ),
        ]);
        let reader = XdbReader::from_bytes(xdb_bytes).unwrap();
        let sh = reader.search(IpAddr::V4(Ipv4Addr::new(114, 80, 1, 2))).unwrap();
        assert_eq!(sh, "中国|0|上海市|上海市|电信");

        let geo = parse_ip2region_record("114.80.1.2", &sh).unwrap();
        assert_eq!(geo.country.as_deref(), Some("China"));
        assert_eq!(geo.country_code.as_deref(), Some("CN"));
        assert_eq!(geo.region.as_deref(), Some("Shanghai"));
        assert_eq!(geo.city.as_deref(), Some("Shanghai"));
        assert_eq!(geo.org.as_deref(), Some("China Telecom"));

        // Also test new v3/v4 ip2region_v4.xdb format: `Country|Province|City|ISP|ISO`
        let v3_sh = parse_ip2region_record("114.80.1.1", "中国|上海市|0|电信|CN").unwrap();
        assert_eq!(v3_sh.country.as_deref(), Some("China"));
        assert_eq!(v3_sh.country_code.as_deref(), Some("CN"));
        assert_eq!(v3_sh.region.as_deref(), Some("Shanghai"));
        assert_eq!(v3_sh.city.as_deref(), Some("Shanghai"));
        assert_eq!(v3_sh.org.as_deref(), Some("China Telecom"));

        let v3_sz = parse_ip2region_record("113.87.1.1", "中国|广东省|深圳市|电信|CN").unwrap();
        assert_eq!(v3_sz.region.as_deref(), Some("Guangdong"));
        assert_eq!(v3_sz.city.as_deref(), Some("Shenzhen"));
        assert_eq!(v3_sz.adcode.as_deref(), Some("440300"));
        assert_eq!(v3_sz.org.as_deref(), Some("China Telecom"));
        assert_eq!(v3_sz.country_code.as_deref(), Some("CN"));
        assert_eq!(geo.adcode.as_deref(), Some("310000"));
        assert!(geo.matches_region("310000"));
        assert!(geo.matches_region("CN"));
        assert!(!geo.matches_region("110000"));
        assert!(!geo.matches_region("US"));
        assert!(!geo.matches_region("上海"));
        assert!(!geo.matches_region("Shanghai"));
    }

    #[test]
    fn disabled_ip_geo_skips_region_checks_while_enabled_enforces_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let xdb_path = dir.path().join("ip2region_v4.xdb");
        std::fs::write(
            &xdb_path,
            build_synthetic_xdb_v4(&[(
                Ipv4Addr::new(114, 80, 0, 0),
                Ipv4Addr::new(114, 80, 255, 255),
                "中国|0|上海市|上海市|电信",
            )]),
        )
        .unwrap();

        let service = IpGeoService::new();
        assert!(!service.is_enabled());

        let region_only = CompiledSourceIpWhitelist::compile(SourceIpWhitelistConfig {
            cidrs: vec![],
            regions: vec!["310000".to_string()],
        })
        .unwrap();

        // Free-text Chinese/English region names are rejected.
        assert!(
            SourceIpWhitelistConfig {
                cidrs: vec![],
                regions: vec!["上海".to_string()],
            }
            .validate()
            .is_err()
        );
        assert!(
            SourceIpWhitelistConfig {
                cidrs: vec![],
                regions: vec!["Shanghai".to_string()],
            }
            .validate()
            .is_err()
        );
        // Invalid adcode prefix is rejected.
        assert!(
            SourceIpWhitelistConfig {
                cidrs: vec![],
                regions: vec!["990000".to_string()],
            }
            .validate()
            .is_err()
        );
        // Lowercase ISO country code is normalized to uppercase.
        assert_eq!(
            SourceIpWhitelistConfig {
                cidrs: vec![],
                regions: vec!["jp".to_string()],
            }
            .validate()
            .unwrap()
            .regions,
            vec!["JP".to_string()]
        );

        // When ip_geo is disabled (default), region restriction is NOT active.
        assert!(
            region_only
                .evaluate("8.8.8.8".parse().unwrap(), &service)
                .is_ok()
        );

        // Enable ip_geo with our offline xdb file.
        let status = service
            .apply_config(IpGeoConfig {
                enabled: true,
                ip2region_path: xdb_path.to_string_lossy().into_owned(),
                ip2region_url: String::new(),
                update_interval_hours: 0,
                geolite2_path: String::new(),
                tencent_lbs_key: String::new(),
            })
            .unwrap();
        assert!(status.ready);
        assert!(status.ip2region_loaded);

        // Private IP always allowed.
        assert!(
            region_only
                .evaluate("192.168.1.9".parse().unwrap(), &service)
                .is_ok()
        );
        // Shanghai IP allowed by offline xdb.
        let matched = region_only
            .evaluate("114.80.1.9".parse().unwrap(), &service)
            .unwrap();
        assert_eq!(matched.unwrap().city.as_deref(), Some("Shanghai"));
        // Unknown IP denied (fail-closed).
        assert!(
            region_only
                .evaluate("8.8.8.8".parse().unwrap(), &service)
                .is_err()
        );
    }

    #[test]
    fn normalizes_ipv4_mapped_ipv6_and_detects_private() {
        let mapped: IpAddr = "::ffff:192.168.1.10".parse().unwrap();
        assert_eq!(
            normalize_ip(mapped),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))
        );
        assert!(is_local_or_private_ip(mapped));
        assert!(is_local_or_private_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_local_or_private_ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn parses_tencent_lbs_json_response() {
        let body = r#"{
            "status": 0,
            "message": "query ok",
            "result": {
                "ip": "111.206.145.41",
                "location": { "lat": 39.90469, "lng": 116.40717 },
                "ad_info": {
                    "nation": "中国",
                    "nation_code": 156,
                    "province": "北京市",
                    "city": "北京市",
                    "district": "东城区",
                    "adcode": 110101
                }
            }
        }"#;
        let info = parse_tencent_lbs_json("111.206.145.41", body).unwrap();
        assert_eq!(info.country.as_deref(), Some("China"));
        assert_eq!(info.country_code.as_deref(), Some("CN"));
        assert_eq!(info.region.as_deref(), Some("Beijing"));
        assert_eq!(info.city.as_deref(), Some("Beijing"));
        assert_eq!(info.adcode.as_deref(), Some("110101"));
        assert_eq!(info.provider, "tencent-lbs");
        assert!(info.matches_region("110000"));
        assert!(info.matches_region("110100"));
        assert!(info.matches_region("110101"));
        assert!(info.matches_region("CN"));
        assert!(!info.matches_region("310000"));
        assert!(!info.matches_region("北京"));

        let xian = IpGeoInfo {
            ip: "1.2.3.4".to_string(),
            country: Some("China".to_string()),
            country_code: Some("CN".to_string()),
            region: Some("Shaanxi".to_string()),
            city: Some("Xi'an".to_string()),
            adcode: Some("610100".to_string()),
            org: None,
            timezone: None,
            raw_location: Some("中国 陕西省 西安市".to_string()),
            provider: "ip2region".to_string(),
        };
        assert!(xian.matches_region("610000"));
        assert!(xian.matches_region("610100"));
        assert!(!xian.matches_region("140000"));

        let err_body = r#"{"status": 120, "message": "此key每秒请求量已达到上限"}"#;
        assert!(parse_tencent_lbs_json("111.206.145.41", err_body).is_err());
    }

    #[tokio::test]
    async fn evaluate_async_falls_back_to_tencent_lbs_when_local_check_fails() {
        let dir = tempfile::tempdir().unwrap();
        let xdb_path = dir.path().join("ip2region_v4.xdb");
        std::fs::write(
            &xdb_path,
            build_synthetic_xdb_v4(&[(
                Ipv4Addr::new(114, 80, 0, 0),
                Ipv4Addr::new(114, 80, 255, 255),
                "中国|0|北京市|北京市|联通",
            )]),
        )
        .unwrap();

        let service = IpGeoService::new();
        service
            .apply_config(IpGeoConfig {
                enabled: true,
                ip2region_path: xdb_path.to_string_lossy().into_owned(),
                ip2region_url: String::new(),
                update_interval_hours: 0,
                geolite2_path: String::new(),
                tencent_lbs_key: "TEST-KEY".to_string(),
            })
            .unwrap();

        let whitelist = CompiledSourceIpWhitelist::compile(SourceIpWhitelistConfig {
            cidrs: vec![],
            regions: vec!["310000".to_string()],
        })
        .unwrap();

        // Local ip2region says Beijing (fails Shanghai rule), Tencent LBS says Shanghai -> allowed!
        service.inject_test_tencent_geo(
            "114.80.1.9".parse().unwrap(),
            Some(IpGeoInfo {
                ip: "114.80.1.9".to_string(),
                country: Some("China".to_string()),
                country_code: Some("CN".to_string()),
                region: Some("Shanghai".to_string()),
                city: Some("Shanghai".to_string()),
                adcode: Some("310115".to_string()),
                org: None,
                timezone: None,
                raw_location: Some("中国 上海市 上海市 浦东新区".to_string()),
                provider: "tencent-lbs".to_string(),
            }),
        );
        let geo = whitelist
            .evaluate_async("114.80.1.9".parse().unwrap(), &service)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(geo.provider, "tencent-lbs");
        assert_eq!(geo.city.as_deref(), Some("Shanghai"));
        assert_eq!(geo.org, None);

        // Local misses AND Tencent LBS says Beijing -> still rejected!
        service.inject_test_tencent_geo(
            "202.106.0.1".parse().unwrap(),
            Some(IpGeoInfo {
                ip: "202.106.0.1".to_string(),
                country: Some("China".to_string()),
                country_code: Some("CN".to_string()),
                region: Some("Beijing".to_string()),
                city: Some("Beijing".to_string()),
                adcode: Some("110000".to_string()),
                org: None,
                timezone: None,
                raw_location: Some("中国 北京市 北京市".to_string()),
                provider: "tencent-lbs".to_string(),
            }),
        );
        assert!(
            whitelist
                .evaluate_async("202.106.0.1".parse().unwrap(), &service)
                .await
                .is_err()
        );
    }

    #[test]
    fn apply_config_disabled_does_not_deadlock_and_clears_state() {
        let dir = tempfile::tempdir().unwrap();
        let xdb_path = dir.path().join("test.xdb");
        std::fs::write(
            &xdb_path,
            build_synthetic_xdb_v4(&[(
                Ipv4Addr::new(114, 80, 0, 0),
                Ipv4Addr::new(114, 80, 255, 255),
                "中国|0|上海市|上海市|电信",
            )]),
        )
        .unwrap();

        let service = IpGeoService::new();

        let disabled_cfg = IpGeoConfig {
            enabled: false,
            ..IpGeoConfig::default()
        };

        // Explicitly disabled config must not deadlock.
        let disabled = service.apply_config(disabled_cfg.clone()).unwrap();
        assert!(!disabled.enabled);
        assert!(!disabled.ready);
        assert!(!disabled.ip2region_loaded);

        // Enable, verify loaded, then disable again.
        let enabled = service
            .apply_config(IpGeoConfig {
                enabled: true,
                ip2region_path: xdb_path.to_string_lossy().into_owned(),
                ip2region_url: String::new(),
                update_interval_hours: 0,
                geolite2_path: String::new(),
                tencent_lbs_key: String::new(),
            })
            .unwrap();
        assert!(enabled.enabled);
        assert!(enabled.ready);
        assert!(enabled.ip2region_loaded);

        let disabled_again = service.apply_config(disabled_cfg).unwrap();
        assert!(!disabled_again.enabled);
        assert!(!disabled_again.ready);
        assert!(!disabled_again.ip2region_loaded);
        assert_eq!(disabled_again.ip2region_size_bytes, 0);
        assert!(disabled_again.ip2region_updated_at.is_none());
        assert!(disabled_again.last_error.is_none());
    }

    #[test]
    fn province_rule_matches_any_city_and_multi_region_whitelist_allows_any_selected() {
        let dir = tempfile::tempdir().unwrap();
        let xdb_path = dir.path().join("province-test.xdb");
        std::fs::write(
            &xdb_path,
            build_synthetic_xdb_v4(&[
                (
                    Ipv4Addr::new(113, 87, 0, 0),
                    Ipv4Addr::new(113, 87, 255, 255),
                    "中国|广东省|深圳市|电信|CN",
                ),
                (
                    Ipv4Addr::new(113, 88, 0, 0),
                    Ipv4Addr::new(113, 88, 255, 255),
                    "中国|广东省|湛江市|电信|CN",
                ),
                (
                    Ipv4Addr::new(115, 236, 0, 0),
                    Ipv4Addr::new(115, 236, 255, 255),
                    "中国|浙江省|杭州市|电信|CN",
                ),
                (
                    Ipv4Addr::new(202, 106, 0, 0),
                    Ipv4Addr::new(202, 106, 255, 255),
                    "中国|北京市|北京市|联通|CN",
                ),
            ]),
        )
        .unwrap();

        let service = IpGeoService::new();
        service
            .apply_config(IpGeoConfig {
                enabled: true,
                ip2region_path: xdb_path.to_string_lossy().into_owned(),
                ip2region_url: String::new(),
                update_interval_hours: 0,
                geolite2_path: String::new(),
                tencent_lbs_key: String::new(),
            })
            .unwrap();

        // Selecting multiple province adcodes (440000 Guangdong, 330000 Zhejiang) allows any city in either province.
        let whitelist = CompiledSourceIpWhitelist::compile(SourceIpWhitelistConfig {
            cidrs: vec![],
            regions: vec!["440000".to_string(), "330000".to_string()],
        })
        .unwrap();

        // Shenzhen (in Guangdong) -> allowed
        assert!(
            whitelist
                .evaluate("113.87.1.1".parse().unwrap(), &service)
                .is_ok()
        );
        // Zhanjiang (another city in Guangdong, not even in city alias list) -> allowed
        assert!(
            whitelist
                .evaluate("113.88.1.1".parse().unwrap(), &service)
                .is_ok()
        );
        // Hangzhou (in Zhejiang) -> allowed
        assert!(
            whitelist
                .evaluate("115.236.1.1".parse().unwrap(), &service)
                .is_ok()
        );
        // Beijing (not in selected provinces) -> rejected
        assert!(
            whitelist
                .evaluate("202.106.0.1".parse().unwrap(), &service)
                .is_err()
        );
    }

    #[test]
    fn adcode_rules_match_province_prefixes_and_disambiguate_homonym_cities() {
        let dir = tempfile::tempdir().unwrap();
        let xdb_path = dir.path().join("adcode-test.xdb");
        std::fs::write(
            &xdb_path,
            build_synthetic_xdb_v4(&[
                (
                    Ipv4Addr::new(113, 87, 0, 0),
                    Ipv4Addr::new(113, 87, 255, 255),
                    "中国|广东省|湛江市|电信|CN",
                ),
                (
                    Ipv4Addr::new(115, 236, 0, 0),
                    Ipv4Addr::new(115, 236, 255, 255),
                    "中国|浙江省|台州市|电信|CN",
                ),
                (
                    Ipv4Addr::new(115, 237, 0, 0),
                    Ipv4Addr::new(115, 237, 255, 255),
                    "中国|江苏省|泰州市|电信|CN",
                ),
                (
                    Ipv4Addr::new(115, 238, 0, 0),
                    Ipv4Addr::new(115, 238, 255, 255),
                    "中国|青海省|海南藏族自治州|电信|CN",
                ),
                (
                    Ipv4Addr::new(115, 239, 0, 0),
                    Ipv4Addr::new(115, 239, 255, 255),
                    "中国|海南省|海口市|电信|CN",
                ),
            ]),
        )
        .unwrap();

        let service = IpGeoService::new();
        service
            .apply_config(IpGeoConfig {
                enabled: true,
                ip2region_path: xdb_path.to_string_lossy().into_owned(),
                ip2region_url: String::new(),
                update_interval_hours: 0,
                geolite2_path: String::new(),
                tencent_lbs_key: String::new(),
            })
            .unwrap();

        assert_eq!(
            service.lookup("113.87.1.1".parse().unwrap()).and_then(|g| g.adcode).as_deref(),
            Some("440800")
        );
        assert_eq!(
            service.lookup("115.236.1.1".parse().unwrap()).and_then(|g| g.adcode).as_deref(),
            Some("331000")
        );
        assert_eq!(
            service.lookup("115.237.1.1".parse().unwrap()).and_then(|g| g.adcode).as_deref(),
            Some("321200")
        );
        assert_eq!(
            service.lookup("115.238.1.1".parse().unwrap()).and_then(|g| g.adcode).as_deref(),
            Some("632500")
        );
        assert_eq!(
            service.lookup("115.239.1.1".parse().unwrap()).and_then(|g| g.adcode).as_deref(),
            Some("460100")
        );

        // Mixed multi-select: Guangdong whole province (440000) + Zhejiang Taizhou city (331000) + Hainan whole province (460000).
        let whitelist = CompiledSourceIpWhitelist::compile(SourceIpWhitelistConfig {
            cidrs: vec![],
            regions: vec![
                "440000".to_string(),
                "331000".to_string(),
                "460000".to_string(),
            ],
        })
        .unwrap();

        // Zhanjiang (440800) matches Guangdong province (440000)
        assert!(whitelist.evaluate("113.87.1.1".parse().unwrap(), &service).is_ok());
        // Taizhou, Zhejiang (331000) matches 331000
        assert!(whitelist.evaluate("115.236.1.1".parse().unwrap(), &service).is_ok());
        // Taizhou, Jiangsu (321200) must NOT match Zhejiang Taizhou (331000)
        assert!(whitelist.evaluate("115.237.1.1".parse().unwrap(), &service).is_err());
        // Hainan Tibetan Autonomous Prefecture in Qinghai (632500) must NOT match Hainan province (460000)
        assert!(whitelist.evaluate("115.238.1.1".parse().unwrap(), &service).is_err());
        // Haikou in Hainan province (460100) matches Hainan province (460000)
        assert!(whitelist.evaluate("115.239.1.1".parse().unwrap(), &service).is_ok());
    }

    #[test]
    fn shared_tls_connector_includes_bundled_webpki_roots() {
        assert!(!webpki_roots::TLS_SERVER_ROOTS.is_empty());
        assert!(shared_tls_connector().is_ok());
    }

    #[tokio::test]
    #[ignore = "live network smoke test; run with TEST_TENCENT_LBS_KEY=... cargo test -- --ignored --nocapture"]
    async fn live_smoke_test_ip2region_and_tencent_lbs() {
        let key = std::env::var("TEST_TENCENT_LBS_KEY").unwrap_or_default();
        let dir = tempfile::tempdir().unwrap();
        let xdb_path = dir.path().join("ip2region_v4.xdb");

        let service = IpGeoService::new();
        service
            .apply_config(IpGeoConfig {
                enabled: true,
                ip2region_path: xdb_path.to_string_lossy().into_owned(),
                ip2region_url: DEFAULT_IP2REGION_URL.to_string(),
                update_interval_hours: 0,
                geolite2_path: String::new(),
                tencent_lbs_key: key.clone(),
            })
            .unwrap();

        let status = service.update_ip2region_now().await.unwrap();
        assert!(status.ready);
        assert!(status.ip2region_loaded);
        assert!(status.ip2region_size_bytes > 1_000_000);
        let xdb_geo = service
            .lookup("114.80.1.1".parse().unwrap())
            .expect("ip2region lookup for 114.80.1.1");
        println!("ip2region 114.80.1.1 => {:?}", xdb_geo);
        assert_eq!(xdb_geo.country.as_deref(), Some("China"));
        assert_eq!(xdb_geo.region.as_deref(), Some("Shanghai"));
        assert_eq!(xdb_geo.city.as_deref(), Some("Shanghai"));
        assert_eq!(xdb_geo.org.as_deref(), Some("China Telecom"));
        assert!(xdb_geo.matches_region("310000"));
        assert!(xdb_geo.matches_region("CN"));

        let xdb_sz = service
            .lookup("113.87.1.1".parse().unwrap())
            .expect("ip2region lookup for 113.87.1.1");
        println!("ip2region 113.87.1.1 => {:?}", xdb_sz);
        assert!(xdb_sz.matches_region("440000"));
        assert!(xdb_sz.matches_region("440300"));

        if !key.is_empty() {
            match fetch_tencent_lbs_ip("114.80.1.1".parse().unwrap(), &key).await {
                Ok(tencent_sh) => {
                    println!("tencent-lbs 114.80.1.1 => {:?}", tencent_sh);
                    assert_eq!(tencent_sh.provider, "tencent-lbs");
                    assert!(tencent_sh.matches_region("310000"));
                }
                Err(err) => {
                    println!("tencent-lbs live response error: {err:#}");
                    // Quota errors (status=120/121) still prove HTTPS transport + JSON parsing work.
                    assert!(
                        err.to_string().contains("Tencent LBS API error status="),
                        "unexpected transport/parse failure: {err:#}"
                    );
                }
            }
        }
    }
}
