//! Per-server capacity accounting. Public interfaces must exclude private
//! inter-server traffic. Missing/reset counters stop admission, never forwarding.
use crate::bandwidth_wire::{Request, Response, Status, VERSION};
use crate::server::network_state_provider::NetworkStateProvider;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BandwidthConfig {
    pub enabled: bool,
    pub automatic: bool,
    pub inbound_mbps: u64,
    pub outbound_mbps: u64,
    pub public_interfaces: Vec<String>,
    pub safety_percent: u64,
    /// Keep recent interface peaks charged while deciding whether to admit work.
    pub load_hold_seconds: u64,
}

impl Default for BandwidthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            automatic: false,
            inbound_mbps: 0,
            outbound_mbps: 0,
            public_interfaces: vec![],
            safety_percent: 10,
            load_hold_seconds: 30,
        }
    }
}

impl BandwidthConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.safety_percent < 100,
            "bandwidth.safety_percent must be < 100"
        );
        anyhow::ensure!(
            (5..=300).contains(&self.load_hold_seconds),
            "bandwidth.load_hold_seconds must be between 5 and 300"
        );
        if self.enabled {
            anyhow::ensure!(
                self.inbound_mbps > 0 && self.outbound_mbps > 0,
                "bandwidth requires separate positive inbound_mbps and outbound_mbps"
            );
            anyhow::ensure!(
                self.inbound_mbps <= u64::MAX / 1_000_000
                    && self.outbound_mbps <= u64::MAX / 1_000_000,
                "bandwidth capacity overflows"
            );
            anyhow::ensure!(
                !self.public_interfaces.is_empty(),
                "bandwidth.public_interfaces is required"
            );
        }
        let mut seen = HashSet::new();
        for name in &self.public_interfaces {
            anyhow::ensure!(
                !name.is_empty()
                    && name != "."
                    && name != ".."
                    && name.len() <= 128
                    && name.trim() == name
                    && !name.chars().any(char::is_control)
                    && !name.contains(['/', '\\'])
                    && seen.insert(name),
                "invalid or duplicate bandwidth public interface"
            );
            #[cfg(target_os = "linux")]
            anyhow::ensure!(
                name.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b)),
                "invalid Linux bandwidth public interface"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct ClientKey {
    pub network: String,
    pub ip: Ipv4Addr,
    pub instance: Vec<u8>,
}

#[derive(Default, Clone, Copy)]
struct Rate {
    up: u64,
    down: u64,
}

#[derive(Clone)]
struct Reservation {
    key: ClientKey,
    id: String,
    epoch: u64,
    budget: Rate,
    baseline: Rate,
    approved: bool,
    committed: bool,
    select_egress: bool,
    deadline: Instant,
}

struct State {
    config: BandwidthConfig,
    instance: Vec<u8>,
    rate: Rate,
    recent_rates: VecDeque<(Instant, Rate)>,
    sampled: Option<Instant>,
    clients: HashMap<(String, Ipv4Addr), Rate>,
    reservations: VecDeque<Reservation>,
    // Routing state outlives temporary capacity reservations.
    egress: HashMap<(String, Ipv4Addr), (Vec<u8>, u64)>,
    epochs: HashMap<ClientKey, u64>,
    source_permit: Option<(ClientKey, String, Instant)>,
}

impl State {
    fn expire_load_samples(&mut self, now: Instant) {
        let hold = Duration::from_secs(self.config.load_hold_seconds);
        while self
            .recent_rates
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) >= hold)
        {
            self.recent_rates.pop_front();
        }
    }

    fn record_load(&mut self, rate: Rate, now: Instant) {
        self.rate = if self.sampled.is_none() {
            rate
        } else {
            smooth(self.rate, rate)
        };
        self.expire_load_samples(now);
        self.recent_rates.push_back((now, rate));
        self.sampled = Some(now);
    }

    fn admission_load(&self) -> Rate {
        self.recent_rates
            .iter()
            .fold(self.rate, |load, (_, sample)| Rate {
                up: load.up.max(sample.up),
                down: load.down.max(sample.down),
            })
    }
}

#[derive(Clone)]
pub struct BandwidthMonitor(Arc<Mutex<State>>);

impl BandwidthMonitor {
    pub fn new(instance: Vec<u8>) -> Self {
        Self(Arc::new(Mutex::new(State {
            config: BandwidthConfig::default(),
            instance,
            rate: Rate::default(),
            recent_rates: VecDeque::new(),
            sampled: None,
            clients: HashMap::new(),
            reservations: VecDeque::new(),
            egress: HashMap::new(),
            epochs: HashMap::new(),
            source_permit: None,
        })))
    }

    pub fn set_instance(&self, instance: Vec<u8>) {
        self.0.lock().instance = instance;
    }

    pub fn start(&self, config: BandwidthConfig, provider: NetworkStateProvider) {
        let enabled = config.enabled;
        self.0.lock().config = config;
        if !enabled {
            return;
        }
        let weak = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            let mut previous: Option<(Instant, Rate)> = None;
            let mut client_previous = HashMap::<(String, Ipv4Addr), Rate>::new();
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Some(shared) = weak.upgrade() else { break };
                let interfaces = shared.lock().config.public_interfaces.clone();
                let total = tokio::task::spawn_blocking(move || interface_totals(&interfaces))
                    .await
                    .ok()
                    .flatten();
                let now = Instant::now();
                let mut state = shared.lock();
                let Some(total) = total else {
                    state.sampled = None;
                    previous = None;
                    client_previous.clear();
                    continue;
                };
                let mut totals = HashMap::new();
                for network in provider.get_network_codes() {
                    if let Some(net) = provider.get_network_state(&network) {
                        for sender in net.sender_map().iter() {
                            let ip = *sender.key();
                            if let Some(device) = net.get_device_entry_by_ip(ip) {
                                totals.insert(
                                    (network.clone(), ip),
                                    Rate {
                                        up: device.traffic_stats.get_tx(),
                                        down: device.traffic_stats.get_rx(),
                                    },
                                );
                            }
                        }
                    }
                }
                if let Some((at, old)) = previous {
                    let elapsed = now.duration_since(at).as_secs_f64();
                    // A long gap averages away bursts. Wait for a new short
                    // interval before admitting migrations again.
                    if let Some(rate) = delta(total, old, elapsed).filter(|_| elapsed <= 5.0) {
                        state.record_load(rate, now);
                        let mut clients = HashMap::new();
                        for (key, total) in &totals {
                            let value = client_previous
                                .get(key)
                                .and_then(|old| delta(*total, *old, elapsed))
                                .unwrap_or_default();
                            clients.insert(
                                key.clone(),
                                smooth(state.clients.get(key).copied().unwrap_or_default(), value),
                            );
                        }
                        state.clients = clients;
                    } else {
                        state.sampled = None;
                    }
                }
                previous = Some((now, total));
                client_previous = totals;
                // A disconnected/replaced client cannot retain an egress policy.
                state.egress.retain(|(network, ip), (instance, _)| {
                    provider.get_network_state(network).is_some_and(|net| {
                        net.sender_map()
                            .get(ip)
                            .is_some_and(|sender| sender.same_instance(instance))
                    })
                });
                state.reservations.retain(|r| now < r.deadline);
                state
                    .epochs
                    .retain(|key, _| client_previous.contains_key(&(key.network.clone(), key.ip)));
            }
        });
    }

    pub fn egress_epoch(&self, network: &str, ip: Ipv4Addr) -> u64 {
        self.0
            .lock()
            .egress
            .get(&(network.to_owned(), ip))
            .map_or(0, |(_, epoch)| *epoch)
    }

    pub fn handle(&self, key: ClientKey, request: Request) -> Response {
        self.handle_at(key, request, Instant::now())
    }

    fn handle_at(&self, key: ClientKey, request: Request, now: Instant) -> Response {
        let mut state = self.0.lock();
        state.expire_load_samples(now);
        state.reservations.retain(|r| now < r.deadline);
        if state
            .source_permit
            .as_ref()
            .is_some_and(|(_, _, until)| now >= *until)
        {
            state.source_permit = None;
        }
        let route_key = (key.network.clone(), key.ip);
        state.epochs.retain(|old, _| {
            old.network != key.network || old.ip != key.ip || old.instance == key.instance
        });
        state.reservations.retain(|r| {
            r.key.network != key.network || r.key.ip != key.ip || r.key.instance == key.instance
        });
        if state
            .egress
            .get(&route_key)
            .is_some_and(|(instance, _)| instance != &key.instance)
        {
            state.egress.remove(&route_key);
        }
        let mut result = "status";
        let mut response_id = String::new();
        if !state.config.enabled {
            result = "disabled";
        } else {
            match request {
                Request::Status => {}
                Request::Permit { id } => {
                    response_id = id.clone();
                    if !state.config.automatic
                        || !fresh(&state, now)
                        || id.is_empty()
                        || id.len() > 96
                    {
                        result = "rejected";
                    } else if let Some((owner, existing, _)) = &state.source_permit {
                        result = if owner == &key && existing == &id {
                            "permitted"
                        } else {
                            "queued"
                        };
                    } else {
                        state.source_permit =
                            Some((key.clone(), id, now + Duration::from_secs(90)));
                        result = "permitted";
                    }
                }
                Request::ReleasePermit { id } => {
                    response_id = id.clone();
                    if state
                        .source_permit
                        .as_ref()
                        .is_some_and(|(owner, existing, _)| owner == &key && existing == &id)
                    {
                        state.source_permit = None;
                    }
                    result = "released";
                }
                Request::Reserve {
                    id,
                    epoch,
                    upload_bps,
                    download_bps,
                    select_egress,
                } => {
                    response_id = id.clone();
                    if !state.config.automatic
                        || !fresh(&state, now)
                        || id.is_empty()
                        || id.len() > 96
                        || key.instance.len() != 32
                        || epoch == 0
                        || (upload_bps == 0 && download_bps == 0)
                    {
                        result = "rejected";
                    } else if let Some(existing) = state
                        .reservations
                        .iter()
                        .find(|r| r.key == key && r.id == id)
                    {
                        result = if existing.epoch != epoch
                            || existing.budget.up != upload_bps
                            || existing.budget.down != download_bps
                            || existing.select_egress != select_egress
                        {
                            "rejected"
                        } else if existing.committed {
                            "committed"
                        } else if existing.approved {
                            "approved"
                        } else {
                            "queued"
                        };
                    } else if state.epochs.get(&key).is_some_and(|last| epoch <= *last)
                        || state
                            .reservations
                            .iter()
                            .any(|r| r.key == key && !r.committed)
                        || state.reservations.len() >= 1024
                    {
                        result = "rejected";
                    } else {
                        let baseline = state.clients.get(&route_key).copied().unwrap_or_default();
                        state.epochs.insert(key.clone(), epoch);
                        state.reservations.push_back(Reservation {
                            key: key.clone(),
                            id: id.clone(),
                            epoch,
                            budget: Rate {
                                up: upload_bps,
                                down: download_bps,
                            },
                            baseline,
                            approved: false,
                            committed: false,
                            select_egress,
                            deadline: now + Duration::from_secs(30),
                        });
                        result = "queued";
                    }
                    // Strict FIFO among requests still waiting; approved work is
                    // charged immediately, including before its traffic appears.
                    while !state.reservations.iter().any(|r| r.approved) {
                        let Some(index) = state.reservations.iter().position(|r| !r.approved)
                        else {
                            break;
                        };
                        let available = available(&state);
                        let budget = state.reservations[index].budget;
                        if !fits(available.up, budget.up) || !fits(available.down, budget.down) {
                            break;
                        }
                        state.reservations[index].approved = true;
                    }
                    if result == "queued"
                        && state
                            .reservations
                            .iter()
                            .any(|r| r.key == key && r.id == id && r.approved)
                    {
                        result = "approved";
                    }
                }
                Request::Commit { id } => {
                    response_id = id.clone();
                    let index = state
                        .reservations
                        .iter()
                        .position(|r| r.key == key && r.id == id);
                    if let Some(index) = index {
                        if state.reservations[index].committed {
                            result = "committed";
                        } else if state.reservations[index].approved && fresh(&state, now) {
                            // Existing clients (including clients without any
                            // alternative server) may have grown since approval.
                            // Exclude only this grant to avoid charging it twice.
                            let room = available_excluding(&state, Some(index));
                            let budget = state.reservations[index].budget;
                            if !fits(room.up, budget.up) || !fits(room.down, budget.down) {
                                state.reservations.remove(index);
                                log::info!(
                                    "bandwidth admission rejected before commit: load changed id={id}"
                                );
                                result = "rejected";
                                return response(&state, &route_key, result, response_id, now);
                            }
                            let reservation = &mut state.reservations[index];
                            reservation.committed = true;
                            reservation.deadline = now + Duration::from_secs(90);
                            let epoch = reservation.epoch;
                            if reservation.select_egress {
                                state
                                    .egress
                                    .insert(route_key.clone(), (key.instance.clone(), epoch));
                            }
                            result = "committed";
                        } else {
                            result = "rejected";
                        }
                    } else {
                        result = "expired";
                    }
                }
                Request::Cancel { id } => {
                    response_id = id.clone();
                    // A late cancel cannot undo a committed route/capacity handoff.
                    state
                        .reservations
                        .retain(|r| r.key != key || r.id != id || r.committed);
                    result = "cancelled";
                }
            }
        }
        response(&state, &route_key, result, response_id, now)
    }
}

fn response(
    state: &State,
    route_key: &(String, Ipv4Addr),
    result: &str,
    response_id: String,
    now: Instant,
) -> Response {
    let available = available(state);
    let client = state.clients.get(route_key).copied().unwrap_or_default();
    Response {
        result: result.into(),
        id: response_id,
        status: Status {
            version: VERSION,
            instance: state.instance.clone(),
            automatic: state.config.automatic,
            fresh: fresh(state, now),
            inbound_capacity_bps: state.config.inbound_mbps * 1_000_000,
            outbound_capacity_bps: state.config.outbound_mbps * 1_000_000,
            inbound_bps: state.rate.up,
            outbound_bps: state.rate.down,
            inbound_available_bps: available.up,
            outbound_available_bps: available.down,
            client_upload_bps: client.up,
            client_download_bps: client.down,
            egress_epoch: state.egress.get(route_key).map_or(0, |(_, epoch)| *epoch),
            pending: state.reservations.len(),
        },
    }
}

fn fresh(state: &State, now: Instant) -> bool {
    state
        .sampled
        .is_some_and(|at| now.duration_since(at) < Duration::from_secs(5))
}

fn fits(available: u64, demand: u64) -> bool {
    demand == 0 || (available as u128) * 2 > (demand as u128) * 3
}

fn available(state: &State) -> Rate {
    available_excluding(state, None)
}

fn available_excluding(state: &State, excluded: Option<usize>) -> Rate {
    // Real interface traffic is the common baseline. Do not subtract fixed
    // clients, or assign a hard quota according to their server count.
    let mut used = state.admission_load();
    for (index, reservation) in state.reservations.iter().enumerate() {
        if !reservation.approved || excluded == Some(index) {
            continue;
        }
        let actual = state
            .clients
            .get(&(reservation.key.network.clone(), reservation.key.ip))
            .copied()
            .unwrap_or_default();
        // Use the same EWMA for interface totals and this client's contribution.
        // Never release on a global traffic increase or on the first new packet.
        let reflected = if reservation.committed {
            Rate {
                up: actual.up.saturating_sub(reservation.baseline.up),
                down: actual.down.saturating_sub(reservation.baseline.down),
            }
        } else {
            Rate::default()
        };
        used.up = used
            .up
            .saturating_add(reservation.budget.up.saturating_sub(reflected.up));
        used.down = used
            .down
            .saturating_add(reservation.budget.down.saturating_sub(reflected.down));
    }
    let factor = 100 - state.config.safety_percent;
    Rate {
        up: (state.config.inbound_mbps * 1_000_000 / 100 * factor).saturating_sub(used.up),
        down: (state.config.outbound_mbps * 1_000_000 / 100 * factor).saturating_sub(used.down),
    }
}

fn smooth(old: Rate, next: Rate) -> Rate {
    Rate {
        up: ((old.up as u128 * 3 + next.up as u128) / 4) as u64,
        down: ((old.down as u128 * 3 + next.down as u128) / 4) as u64,
    }
}

fn delta(next: Rate, old: Rate, seconds: f64) -> Option<Rate> {
    if seconds <= 0.0 {
        return None;
    }
    Some(Rate {
        up: (next.up.checked_sub(old.up)? as f64 * 8.0 / seconds) as u64,
        down: (next.down.checked_sub(old.down)? as f64 * 8.0 / seconds) as u64,
    })
}

fn interface_totals(names: &[String]) -> Option<Rate> {
    #[cfg(target_os = "linux")]
    {
        let mut total = Rate::default();
        for name in names {
            let read = |counter| {
                std::fs::read_to_string(format!("/sys/class/net/{name}/statistics/{counter}"))
                    .ok()?
                    .trim()
                    .parse::<u64>()
                    .ok()
            };
            total.up = total.up.checked_add(read("rx_bytes")?)?;
            total.down = total.down.checked_add(read("tx_bytes")?)?;
        }
        Some(total)
    }
    #[cfg(target_os = "windows")]
    {
        let expected = names.len();
        let names = names
            .iter()
            .map(|name| format!("'{}'", name.replace("'", "''")))
            .collect::<Vec<_>>()
            .join(",");
        let script = format!(
            "$ErrorActionPreference='Stop'; Get-NetAdapterStatistics -Name {names} | Select-Object ReceivedBytes,SentBytes | ConvertTo-Json -Compress"
        );
        let output = std::process::Command::new("powershell.exe")
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &script,
            ])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
        let values = value.as_array().cloned().unwrap_or_else(|| vec![value]);
        if values.len() != expected {
            return None;
        }
        let mut total = Rate::default();
        for value in values {
            total.up = total
                .up
                .checked_add(value.get("ReceivedBytes")?.as_u64()?)?;
            total.down = total.down.checked_add(value.get("SentBytes")?.as_u64()?)?;
        }
        Some(total)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = names;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(ip: u8) -> ClientKey {
        ClientKey {
            network: "test".into(),
            ip: Ipv4Addr::new(10, 0, 0, ip),
            instance: vec![ip; 32],
        }
    }
    fn monitor(now: Instant) -> BandwidthMonitor {
        let monitor = BandwidthMonitor::new(vec![1; 32]);
        let mut state = monitor.0.lock();
        state.config = BandwidthConfig {
            enabled: true,
            automatic: true,
            inbound_mbps: 100,
            outbound_mbps: 20,
            public_interfaces: vec!["eth0".into()],
            safety_percent: 0,
            load_hold_seconds: 30,
        };
        state.sampled = Some(now);
        drop(state);
        monitor
    }
    fn reserve(id: &str, up: u64, down: u64) -> Request {
        Request::Reserve {
            id: id.into(),
            epoch: 1,
            upload_bps: up,
            download_bps: down,
            select_egress: down > 0,
        }
    }

    #[test]
    fn fixed_background_counts_even_without_any_migration_requests() {
        let now = Instant::now();
        let monitor = monitor(now);
        monitor.0.lock().record_load(
            Rate {
                up: 80_000_000,
                down: 15_000_000,
            },
            now,
        );
        // The fixed/background users never call the migration API. Their
        // interface usage still reduces both independently supplied capacities.
        let status = monitor.handle_at(key(2), Request::Status, now).status;
        assert_eq!(status.inbound_available_bps, 20_000_000);
        assert_eq!(status.outbound_available_bps, 5_000_000);
        assert_eq!(
            monitor
                .handle_at(key(2), reserve("incoming", 15_000_000, 0), now)
                .result,
            "queued"
        );
    }

    #[test]
    fn background_peak_blocks_admission_immediately_and_recovers_after_hold() {
        let now = Instant::now();
        let monitor = monitor(now);
        monitor.0.lock().record_load(Rate::default(), now);
        monitor.0.lock().record_load(
            Rate {
                up: 90_000_000,
                down: 0,
            },
            now + Duration::from_secs(1),
        );
        let response = monitor.handle_at(key(2), Request::Status, now + Duration::from_secs(1));
        assert_eq!(response.status.inbound_bps, 22_500_000);
        assert_eq!(response.status.inbound_available_bps, 10_000_000);
        // A short idle period cannot invite work back into a recent burst.
        for second in 2..=31 {
            let at = now + Duration::from_secs(second);
            monitor.0.lock().record_load(Rate::default(), at);
            let status = monitor.handle_at(key(2), Request::Status, at).status;
            if second < 31 {
                assert_eq!(status.inbound_available_bps, 10_000_000);
            } else {
                assert!(status.inbound_available_bps > 99_000_000);
            }
            assert_eq!(status.outbound_available_bps, 20_000_000);
        }
    }

    #[test]
    fn background_growth_between_approval_and_commit_revokes_only_the_grant() {
        for rate in [
            Rate {
                up: 90_000_000,
                down: 0,
            },
            Rate {
                up: 0,
                down: 19_000_000,
            },
        ] {
            let now = Instant::now();
            let monitor = monitor(now);
            assert_eq!(
                monitor
                    .handle_at(key(2), reserve("incoming", 10_000_000, 2_000_000), now)
                    .result,
                "approved"
            );
            let later = now + Duration::from_secs(1);
            monitor.0.lock().record_load(rate, later);
            assert_eq!(
                monitor
                    .handle_at(
                        key(2),
                        Request::Commit {
                            id: "incoming".into()
                        },
                        later
                    )
                    .result,
                "rejected"
            );
            assert_eq!(monitor.egress_epoch("test", key(2).ip), 0);
            assert!(monitor.0.lock().reservations.is_empty());
        }
    }

    #[test]
    fn another_clients_growth_cannot_release_committed_reservation() {
        let now = Instant::now();
        let monitor = monitor(now);
        monitor.0.lock().record_load(
            Rate {
                up: 40_000_000,
                down: 0,
            },
            now,
        );
        assert_eq!(
            monitor
                .handle_at(key(2), reserve("incoming", 30_000_000, 0), now)
                .result,
            "approved"
        );
        assert_eq!(
            monitor
                .handle_at(
                    key(2),
                    Request::Commit {
                        id: "incoming".into()
                    },
                    now
                )
                .result,
            "committed"
        );
        {
            let mut state = monitor.0.lock();
            state.record_load(
                Rate {
                    up: 46_000_000,
                    down: 0,
                },
                now + Duration::from_secs(1),
            );
            state.clients.insert(
                ("test".into(), key(3).ip),
                Rate {
                    up: 6_000_000,
                    down: 0,
                },
            );
        }
        let status = monitor
            .handle_at(key(2), Request::Status, now + Duration::from_secs(1))
            .status;
        assert_eq!(status.inbound_available_bps, 24_000_000);
    }

    #[test]
    fn traffic_growth_after_commit_does_not_undo_a_live_route() {
        let now = Instant::now();
        let monitor = monitor(now);
        assert_eq!(
            monitor
                .handle_at(key(2), reserve("incoming", 0, 2_000_000), now)
                .result,
            "approved"
        );
        assert_eq!(
            monitor
                .handle_at(
                    key(2),
                    Request::Commit {
                        id: "incoming".into()
                    },
                    now
                )
                .result,
            "committed"
        );
        let later = now + Duration::from_secs(1);
        monitor.0.lock().record_load(
            Rate {
                up: 0,
                down: 20_000_000,
            },
            later,
        );
        let response = monitor.handle_at(
            key(2),
            Request::Commit {
                id: "incoming".into(),
            },
            later,
        );
        assert_eq!(response.result, "committed");
        assert_eq!(response.status.outbound_available_bps, 0);
        assert_eq!(monitor.egress_epoch("test", key(2).ip), 1);
    }

    #[test]
    fn existing_config_defaults_to_a_bounded_load_hold_window() {
        let mut config: BandwidthConfig = serde_json::from_str(
            r#"{"enabled":true,"inbound_mbps":100,"outbound_mbps":20,"public_interfaces":["eth0"]}"#,
        ).unwrap();
        assert_eq!(config.load_hold_seconds, 30);
        assert!(config.validate().is_ok());
        for seconds in [0, 4, 301, u64::MAX] {
            config.load_hold_seconds = seconds;
            assert!(config.validate().is_err());
        }
        for seconds in [5, 300] {
            config.load_hold_seconds = seconds;
            assert!(config.validate().is_ok());
        }
    }

    #[test]
    fn directions_are_independent_and_admission_is_atomic() {
        let now = Instant::now();
        let monitor = monitor(now);
        assert_eq!(
            monitor
                .handle_at(key(2), reserve("a", 60_000_000, 0), now)
                .result,
            "approved"
        );
        assert_eq!(
            monitor
                .handle_at(key(3), reserve("b", 30_000_000, 0), now)
                .result,
            "queued"
        );
        let status = monitor.handle_at(key(2), Request::Status, now).status;
        assert_eq!(status.inbound_available_bps, 40_000_000);
        assert_eq!(status.outbound_available_bps, 20_000_000);
        assert_eq!(
            monitor
                .handle_at(key(2), reserve("a", 60_000_000, 0), now)
                .result,
            "approved"
        );
        assert_eq!(
            monitor.handle_at(key(2), reserve("a", 1, 0), now).result,
            "rejected"
        );
    }
    #[test]
    fn ewma_handoff_keeps_unreflected_capacity_reserved() {
        let now = Instant::now();
        let monitor = monitor(now);
        monitor.0.lock().rate.up = 40_000_000;
        assert_eq!(
            monitor
                .handle_at(key(2), reserve("a", 30_000_000, 0), now)
                .result,
            "approved"
        );
        assert_eq!(
            monitor
                .handle_at(key(2), Request::Commit { id: "a".into() }, now)
                .result,
            "committed"
        );
        {
            let mut state = monitor.0.lock();
            state.rate.up = 46_000_000;
            state.clients.insert(
                ("test".into(), key(2).ip),
                Rate {
                    up: 6_000_000,
                    down: 0,
                },
            );
        }
        assert_eq!(
            monitor
                .handle_at(key(2), Request::Status, now)
                .status
                .inbound_available_bps,
            30_000_000
        );
    }
    #[test]
    fn stale_stats_expired_grants_and_late_cancels() {
        let now = Instant::now();
        let monitor = monitor(now);
        monitor.handle_at(key(2), reserve("a", 0, 5_000_000), now);
        assert_eq!(
            monitor
                .handle_at(key(2), Request::Commit { id: "a".into() }, now)
                .result,
            "committed"
        );
        monitor.handle_at(key(2), Request::Cancel { id: "a".into() }, now);
        assert_eq!(monitor.egress_epoch("test", key(2).ip), 1);
        assert_eq!(
            monitor
                .handle_at(key(2), Request::Commit { id: "a".into() }, now)
                .result,
            "committed"
        );
        assert_eq!(
            monitor
                .handle_at(key(3), reserve("b", 1, 0), now + Duration::from_secs(6))
                .result,
            "rejected"
        );
        assert_eq!(
            monitor
                .handle_at(
                    key(2),
                    Request::Commit { id: "a".into() },
                    now + Duration::from_secs(100)
                )
                .result,
            "expired"
        );
        assert_eq!(monitor.egress_epoch("test", key(2).ip), 1);
    }
    #[test]
    fn bad_capacity_and_interface_configuration_is_rejected() {
        let mut config = BandwidthConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(config.validate().is_err());
        config.inbound_mbps = 100;
        config.outbound_mbps = 20;
        config.public_interfaces = vec!["../eth0".into()];
        assert!(config.validate().is_err());
        config.public_interfaces = vec!["eth0".into()];
        assert!(config.validate().is_ok());
        assert!(delta(Rate { up: 1, down: 1 }, Rate { up: 2, down: 1 }, 1.0).is_none());
    }

    #[test]
    fn source_batches_and_target_batches_wait_for_settling() {
        let now = Instant::now();
        let monitor = monitor(now);
        assert_eq!(
            monitor
                .handle_at(key(2), Request::Permit { id: "a".into() }, now)
                .result,
            "permitted"
        );
        assert_eq!(
            monitor
                .handle_at(key(3), Request::Permit { id: "b".into() }, now)
                .result,
            "queued"
        );
        monitor.handle_at(key(3), Request::ReleasePermit { id: "a".into() }, now);
        assert_eq!(
            monitor
                .handle_at(key(3), Request::Permit { id: "b".into() }, now)
                .result,
            "queued"
        );
        monitor.handle_at(key(2), Request::ReleasePermit { id: "a".into() }, now);
        assert_eq!(
            monitor
                .handle_at(key(3), Request::Permit { id: "b".into() }, now)
                .result,
            "permitted"
        );
        assert_eq!(
            monitor.handle_at(key(2), reserve("a", 1, 0), now).result,
            "approved"
        );
        monitor.handle_at(key(2), Request::Commit { id: "a".into() }, now);
        assert_eq!(
            monitor.handle_at(key(3), reserve("b", 1, 0), now).result,
            "queued"
        );
    }
}
