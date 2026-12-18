use crate::protocol::ProtoToBytesMut;
use crate::protocol::control_message::NodeSubnetRoutes;
use crate::protocol::ip_packet_protocol::{MsgType, NetPacket};
use crate::protocol::server_message::{Payload, *};
use crate::server::control_server::db::{self, PeerServerRecord, PeerServerSource};
use crate::server::network_state_provider::NetworkStateProvider;
use crate::utils::config::{PeerRelayRule, PeerTransportMode};
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use dashmap::DashMap;
use futures::{SinkExt, StreamExt};
use prost::Message;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, RecvStream, SendStream};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};

const DEFAULT_CLIENT_LATENCY_MS: u32 = 10;
const DEFAULT_SERVER_LATENCY_MS: u32 = 10;
const PING_INTERVAL_SECS: u64 = 30;
const NETWORK_SYNC_INTERVAL_SECS: u64 = 30;
const MAX_ROUTES_PER_IP: usize = 5;
const PEER_KEEP_ALIVE_INTERVAL_SECS: u64 = 10;
const PEER_MAX_IDLE_TIMEOUT_SECS: u64 = 30;
// QUIC (RFC 9000) mandates a 1200-byte minimum UDP payload; disabling PMTU discovery
// prevents ramping up to 1452B and triggering double fragmentation over Hysteria2/tunnels.
const PEER_INITIAL_MTU: u16 = 1200;
// Cap QUIC datagram payloads within 1100-1150B; larger packets fall back to the QUIC stream
// instead of being silently dropped with SendDatagramError::TooLarge.
const PEER_MAX_DATAGRAM_PAYLOAD: usize = 1150;
const PEER_DATAGRAM_BUFFER_SIZE: usize = 4 * 1024 * 1024;
const PEER_STREAM_RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;
const PEER_SEND_WINDOW: u64 = 16 * 1024 * 1024;
const PEER_STREAM_WRITE_BATCH_LIMIT: usize = 32;

// Raw UDP peer transport framing:
// [0..2]  magic = b"VP"
// [2]     frame_type (DATA=1, FRAG=2, CONTROL=3)
// [3]     frag_count (0 for DATA/CONTROL, 2..=64 for FRAG)
// [4..12] session_id (u64 big-endian)
// [12..]  protobuf payload, or for FRAG: [msg_id:u32 BE][frag_idx:u8][chunk...]
const UDP_PEER_MAGIC: [u8; 2] = *b"VP";
const UDP_FRAME_DATA: u8 = 0x01;
const UDP_FRAME_FRAG: u8 = 0x02;
const UDP_FRAME_CONTROL: u8 = 0x03;
const UDP_HEADER_LEN: usize = 12;
const UDP_FRAG_META_LEN: usize = 5;
// Fits MSS=1020 TCP packets (~1140B protobuf + 12B header = 1152B) in one unfragmented
// datagram inside Hysteria2's outer QUIC datagram budget without triggering Hy2 fragmentation.
const UDP_PEER_MAX_SINGLE_PAYLOAD: usize = 1180;
const UDP_PEER_FRAG_CHUNK_SIZE: usize = 1100;
const UDP_PEER_MAX_FRAGS: usize = 64;
const UDP_PEER_REASSEMBLY_TTL: Duration = Duration::from_secs(2);
const UDP_PEER_MAX_PENDING_REASSEMBLIES: usize = 64;
const UDP_PEER_PING_INTERVAL_SECS: u64 = 10;
const UDP_PEER_IDLE_TIMEOUT_SECS: u64 = 30;
const UDP_PEER_AUTH_TIMEOUT_SECS: u64 = 5;
const TCP_PEER_CHANNEL_CAPACITY: usize = 4096;
const TCP_PEER_WRITE_BATCH_LIMIT: usize = 64;
const TCP_PEER_PING_INTERVAL_SECS: u64 = 6;
const TCP_POOL_SIZE: usize = 3;
const TCP_SWITCH_RTT_MS: u32 = 60;
const TCP_PROBE_TIMEOUT: Duration = Duration::from_secs(20);
const TCP_DRAIN_TIME: Duration = Duration::from_secs(1);
const TCP_PEER_IDLE_TIMEOUT_SECS: u64 = 30;

fn smooth_tcp_rtt(prev: Option<u32>, sample: u32) -> u32 {
    match prev {
        Some(prev) => ((u64::from(prev) * 3 + u64::from(sample) + 2) / 4) as u32,
        None => sample,
    }
}

enum PeerDatagramError {
    TooLarge,
    Other(anyhow::Error),
}

#[derive(Clone)]
struct UdpPeerSender {
    socket: Arc<UdpSocket>,
    target: Option<Arc<parking_lot::RwLock<SocketAddr>>>,
    session_id: u64,
    next_msg_id: Arc<AtomicU32>,
}

impl UdpPeerSender {
    fn new_connected(socket: Arc<UdpSocket>, session_id: u64) -> Self {
        Self {
            socket,
            target: None,
            session_id,
            next_msg_id: Arc::new(AtomicU32::new(1)),
        }
    }

    fn new_unconnected(socket: Arc<UdpSocket>, remote_addr: SocketAddr, session_id: u64) -> Self {
        Self {
            socket,
            target: Some(Arc::new(parking_lot::RwLock::new(remote_addr))),
            session_id,
            next_msg_id: Arc::new(AtomicU32::new(1)),
        }
    }

    fn update_target(&self, remote_addr: SocketAddr) {
        if let Some(target) = &self.target {
            let mut guard = target.write();
            if *guard != remote_addr {
                log::info!(
                    "UDP peer session {} migrated remote addr {} -> {}",
                    self.session_id,
                    *guard,
                    remote_addr
                );
                *guard = remote_addr;
            }
        }
    }

    async fn send_raw(&self, frame: &[u8]) -> Result<()> {
        if let Some(target) = &self.target {
            let addr = *target.read();
            match self.socket.try_send_to(frame, addr) {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    self.socket.send_to(frame, addr).await?;
                    Ok(())
                }
                Err(e) => Err(e.into()),
            }
        } else {
            match self.socket.try_send(frame) {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    self.socket.send(frame).await?;
                    Ok(())
                }
                Err(e) => Err(e.into()),
            }
        }
    }

    async fn send_payload(&self, frame_type: u8, payload: &[u8]) -> Result<()> {
        if payload.len() <= UDP_PEER_MAX_SINGLE_PAYLOAD {
            let mut frame = Vec::with_capacity(UDP_HEADER_LEN + payload.len());
            frame.extend_from_slice(&UDP_PEER_MAGIC);
            frame.push(frame_type);
            frame.push(0);
            frame.extend_from_slice(&self.session_id.to_be_bytes());
            frame.extend_from_slice(payload);
            return self.send_raw(&frame).await;
        }

        let frag_count = payload.len().div_ceil(UDP_PEER_FRAG_CHUNK_SIZE);
        if frag_count > UDP_PEER_MAX_FRAGS {
            bail!(
                "UDP peer payload too large ({} bytes, {} frags > max {})",
                payload.len(),
                frag_count,
                UDP_PEER_MAX_FRAGS
            );
        }
        let msg_id = self.next_msg_id.fetch_add(1, Ordering::Relaxed);
        let mut frame = Vec::with_capacity(UDP_HEADER_LEN + UDP_FRAG_META_LEN + UDP_PEER_FRAG_CHUNK_SIZE);
        for (idx, chunk) in payload.chunks(UDP_PEER_FRAG_CHUNK_SIZE).enumerate() {
            frame.clear();
            frame.extend_from_slice(&UDP_PEER_MAGIC);
            frame.push(UDP_FRAME_FRAG);
            frame.push(frag_count as u8);
            frame.extend_from_slice(&self.session_id.to_be_bytes());
            frame.extend_from_slice(&msg_id.to_be_bytes());
            frame.push(idx as u8);
            frame.extend_from_slice(chunk);
            self.send_raw(&frame).await?;
        }
        Ok(())
    }
}

struct PendingReassembly {
    created_at: Instant,
    frag_count: usize,
    received: usize,
    parts: Vec<Option<Vec<u8>>>,
}

#[derive(Default)]
struct UdpReassembler {
    pending: HashMap<u32, PendingReassembly>,
}

impl UdpReassembler {
    fn push(&mut self, frag_count: u8, body: &[u8]) -> Option<Bytes> {
        let frag_count = frag_count as usize;
        if frag_count < 2 || frag_count > UDP_PEER_MAX_FRAGS || body.len() <= UDP_FRAG_META_LEN {
            return None;
        }
        let msg_id = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        let frag_idx = body[4] as usize;
        if frag_idx >= frag_count {
            return None;
        }
        let chunk = &body[UDP_FRAG_META_LEN..];

        let now = Instant::now();
        if self.pending.len() >= UDP_PEER_MAX_PENDING_REASSEMBLIES {
            self.pending
                .retain(|_, entry| now.duration_since(entry.created_at) < UDP_PEER_REASSEMBLY_TTL);
            if self.pending.len() >= UDP_PEER_MAX_PENDING_REASSEMBLIES
                && let Some(&oldest_id) = self
                    .pending
                    .iter()
                    .min_by_key(|(_, entry)| entry.created_at)
                    .map(|(id, _)| id)
            {
                self.pending.remove(&oldest_id);
            }
        }

        let entry = self
            .pending
            .entry(msg_id)
            .or_insert_with(|| PendingReassembly {
                created_at: now,
                frag_count,
                received: 0,
                parts: vec![None; frag_count],
            });
        if entry.frag_count != frag_count {
            self.pending.remove(&msg_id);
            return None;
        }
        if entry.parts[frag_idx].is_none() {
            entry.parts[frag_idx] = Some(chunk.to_vec());
            entry.received += 1;
        }
        if entry.received < entry.frag_count {
            return None;
        }

        let completed = self.pending.remove(&msg_id)?;
        let total_len: usize = completed
            .parts
            .iter()
            .filter_map(|p| p.as_ref().map(Vec::len))
            .sum();
        let mut out = Vec::with_capacity(total_len);
        for part in completed.parts.into_iter().flatten() {
            out.extend_from_slice(&part);
        }
        Some(Bytes::from(out))
    }
}

struct ParsedUdpFrame<'a> {
    frame_type: u8,
    frag_count: u8,
    session_id: u64,
    body: &'a [u8],
}

fn parse_udp_frame(packet: &[u8]) -> Option<ParsedUdpFrame<'_>> {
    if packet.len() < UDP_HEADER_LEN || packet[0..2] != UDP_PEER_MAGIC {
        return None;
    }
    let frame_type = packet[2];
    let frag_count = packet[3];
    let session_id = u64::from_be_bytes([
        packet[4], packet[5], packet[6], packet[7], packet[8], packet[9], packet[10], packet[11],
    ]);
    if session_id == 0 {
        return None;
    }
    Some(ParsedUdpFrame {
        frame_type,
        frag_count,
        session_id,
        body: &packet[UDP_HEADER_LEN..],
    })
}

struct UdpInboundSession {
    peer_info: Arc<PeerServerInfo>,
    udp_sender: UdpPeerSender,
    last_recv: Arc<parking_lot::Mutex<Instant>>,
    network_codes: Arc<tokio::sync::Mutex<HashSet<String>>>,
    reassembler: parking_lot::Mutex<UdpReassembler>,
}

fn build_peer_transport_config() -> Result<Arc<quinn::TransportConfig>> {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(PEER_KEEP_ALIVE_INTERVAL_SECS)));
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(PEER_MAX_IDLE_TIMEOUT_SECS))
            .context("invalid peer max_idle_timeout")?,
    ));
    transport.initial_mtu(PEER_INITIAL_MTU);
    transport.mtu_discovery_config(None);
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    transport.datagram_receive_buffer_size(Some(PEER_DATAGRAM_BUFFER_SIZE));
    transport.datagram_send_buffer_size(PEER_DATAGRAM_BUFFER_SIZE);
    transport.stream_receive_window(PEER_STREAM_RECEIVE_WINDOW.into());
    transport.send_window(PEER_SEND_WINDOW);
    Ok(Arc::new(transport))
}

async fn resolve_peer_addr(peer_addr: &str) -> Result<SocketAddr> {
    if let Ok(addr) = peer_addr.parse::<SocketAddr>() {
        return Ok(addr);
    }

    let addrs = tokio::net::lookup_host(peer_addr)
        .await
        .with_context(|| format!("failed to resolve peer address '{}'", peer_addr))?;

    let mut first_v6 = None;
    for addr in addrs {
        if addr.is_ipv4() {
            return Ok(addr);
        }
        if first_v6.is_none() {
            first_v6 = Some(addr);
        }
    }

    first_v6.ok_or_else(|| anyhow::anyhow!("peer address '{}' resolved to no addresses", peer_addr))
}

fn extract_peer_server_name(peer_addr: &str) -> &str {
    peer_addr
        .rsplit_once(':')
        .map(|(host, _)| host.trim_matches(|c| c == '[' || c == ']'))
        .filter(|host| !host.is_empty() && host.parse::<std::net::IpAddr>().is_err())
        .filter(|host| ServerName::try_from(*host).is_ok())
        .unwrap_or("localhost")
}

type NetworkRouteMap = DashMap<String, Arc<DashMap<Ipv4Addr, Vec<IpRouteInfo>>>>;
type OutboundTask = (JoinHandle<()>, tokio::sync::oneshot::Sender<()>);

#[derive(Clone)]
pub struct PeerServerInfo {
    inner: Arc<parking_lot::RwLock<PeerServerInfoInner>>,
}

#[derive(serde::Serialize)]
pub struct TcpPoolConnectionStatus {
    slot: usize,
    role: &'static str,
    uptime_secs: Option<u64>,
    rtt_ms: Option<u32>,
}

struct TcpPoolMember {
    peer: Arc<PeerServerInfo>,
    retire: Arc<tokio::sync::Notify>,
    retiring: bool,
}

#[derive(Default)]
struct TcpPeerPool {
    members: [Option<TcpPoolMember>; TCP_POOL_SIZE],
    primary: Option<usize>,
}

struct PeerServerInfoInner {
    addr: String,
    latency_ms: u32,
    sender: Option<tokio::sync::mpsc::Sender<Bytes>>,
    connection: Option<quinn::Connection>,
    udp_sender: Option<UdpPeerSender>,
    tcp_sender: Option<tokio::sync::mpsc::Sender<Bytes>>,
    tcp_active: bool,
    tcp_connected_at: Option<Instant>,
    tcp_probe: Option<(u32, Instant)>,
    tcp_routes_synced: bool,
    connected: bool,
    is_outbound: bool,
}

impl PeerServerInfo {
    pub fn new(addr: String, is_outbound: bool) -> Self {
        Self {
            inner: Arc::new(parking_lot::RwLock::new(PeerServerInfoInner {
                addr,
                latency_ms: DEFAULT_SERVER_LATENCY_MS,
                sender: None,
                connection: None,
                udp_sender: None,
                tcp_sender: None,
                tcp_active: true,
                tcp_connected_at: None,
                tcp_probe: None,
                tcp_routes_synced: false,
                connected: false,
                is_outbound,
            })),
        }
    }

    pub fn set_connected(
        &self,
        sender: tokio::sync::mpsc::Sender<Bytes>,
        connection: quinn::Connection,
    ) {
        let mut inner = self.inner.write();
        inner.sender = Some(sender);
        inner.connection = Some(connection);
        inner.udp_sender = None;
        inner.tcp_sender = None;
        inner.connected = true;
    }

    fn set_connected_udp(&self, udp_sender: UdpPeerSender) {
        let mut inner = self.inner.write();
        inner.sender = None;
        inner.connection = None;
        inner.udp_sender = Some(udp_sender);
        inner.tcp_sender = None;
        inner.connected = true;
    }

    fn set_connected_tcp(&self, tcp_sender: tokio::sync::mpsc::Sender<Bytes>, active: bool) {
        let mut inner = self.inner.write();
        inner.sender = None;
        inner.connection = None;
        inner.udp_sender = None;
        inner.tcp_sender = Some(tcp_sender);
        inner.tcp_active = active;
        inner.tcp_connected_at = Some(Instant::now());
        inner.connected = true;
    }

    fn can_forward(&self) -> bool {
        let inner = self.inner.read();
        inner.connected
            && inner
                .tcp_sender
                .as_ref()
                .is_none_or(|sender| inner.tcp_active && !sender.is_closed())
    }

    fn tcp_ready_rtt(&self) -> Option<u32> {
        let inner = self.inner.read();
        let (rtt, observed) = inner.tcp_probe?;
        let sender = inner.tcp_sender.as_ref()?;
        (inner.tcp_routes_synced && !sender.is_closed() && observed.elapsed() < TCP_PROBE_TIMEOUT)
            .then_some(rtt)
    }

    fn tcp_probe_expired(&self) -> bool {
        let inner = self.inner.read();
        inner
            .tcp_probe
            .map(|(_, observed)| observed)
            .or(inner.tcp_connected_at)
            .is_some_and(|observed| observed.elapsed() >= TCP_PROBE_TIMEOUT)
    }

    fn set_tcp_relay_role(&self, active: bool) -> bool {
        let mut inner = self.inner.write();
        let Some(sender) = &inner.tcp_sender else {
            return false;
        };
        let message = ServerMessage {
            payload: Some(Payload::TcpRelayRole(ServerTcpRelayRole { active })),
        };
        if sender
            .try_send(message.encode_bytes_mut().freeze())
            .is_err()
        {
            return false;
        }
        inner.tcp_active = active;
        true
    }

    fn udp_sender(&self) -> Option<UdpPeerSender> {
        self.inner.read().udp_sender.clone()
    }

    fn tcp_sender(&self) -> Option<tokio::sync::mpsc::Sender<Bytes>> {
        self.inner.read().tcp_sender.clone()
    }

    pub fn set_disconnected(&self) {
        let mut inner = self.inner.write();
        inner.sender = None;
        inner.connection = None;
        inner.udp_sender = None;
        inner.tcp_sender = None;
        inner.connected = false;
    }

    pub fn update_latency(&self, latency: u32) {
        self.inner.write().latency_ms = latency;
    }

    pub fn get_latency(&self) -> u32 {
        self.inner.read().latency_ms
    }

    pub fn is_connected(&self) -> bool {
        self.inner.read().connected
    }

    pub fn get_addr(&self) -> String {
        self.inner.read().addr.clone()
    }

    pub fn is_outbound(&self) -> bool {
        self.inner.read().is_outbound
    }

    pub async fn send(&self, data: Bytes) -> Result<()> {
        let (sender, udp_sender, tcp_sender) = {
            let guard = self.inner.read();
            (
                guard.sender.clone(),
                guard.udp_sender.clone(),
                guard.tcp_sender.clone(),
            )
        };

        if let Some(tcp_sender) = tcp_sender {
            tokio::time::timeout(TCP_PROBE_TIMEOUT, tcp_sender.send(data)).await??;
            Ok(())
        } else if let Some(udp_sender) = udp_sender {
            udp_sender.send_payload(UDP_FRAME_CONTROL, &data).await
        } else if let Some(sender) = sender {
            sender.send(data).await?;
            Ok(())
        } else {
            bail!("Not connected")
        }
    }

    #[allow(dead_code)]
    pub fn send_datagram(&self, data: Bytes) -> Result<()> {
        let conn = {
            let guard = self.inner.read();
            guard.connection.clone()
        };

        if let Some(conn) = conn {
            conn.send_datagram(data)?;
            Ok(())
        } else {
            bail!("Not connected")
        }
    }

    pub fn max_datagram_size(&self) -> Option<usize> {
        let conn = {
            let guard = self.inner.read();
            guard.connection.clone()
        };
        conn.and_then(|c| c.max_datagram_size())
    }

    fn send_datagram_checked(&self, data: Bytes) -> Result<(), PeerDatagramError> {
        let conn = {
            let guard = self.inner.read();
            guard.connection.clone()
        };

        let Some(conn) = conn else {
            return Err(PeerDatagramError::Other(anyhow::anyhow!("Not connected")));
        };

        match conn.send_datagram(data) {
            Ok(()) => Ok(()),
            Err(quinn::SendDatagramError::TooLarge) => Err(PeerDatagramError::TooLarge),
            Err(e) => Err(PeerDatagramError::Other(e.into())),
        }
    }
}

#[derive(Clone)]
pub struct IpRouteInfo {
    pub peer_info: Arc<PeerServerInfo>,
    pub client_latency_ms: u32,
    pub advertised_subnets: Vec<ipnet::Ipv4Net>,
    pub client_type: crate::server::control_server::db::ClientType,
    pub identity: Option<crate::protocol::rpc_message::ClientInfo>,
}

impl IpRouteInfo {
    /// 服务器间延迟 + 客户端延迟
    pub fn total_latency(&self) -> u32 {
        self.peer_info.get_latency() + self.client_latency_ms + 2
    }
}

pub struct PeerServerManager {
    token_hash: String,
    transport_mode: PeerTransportMode,
    relay_allowlist: Arc<parking_lot::RwLock<Vec<PeerRelayRule>>>,
    network_state_provider: NetworkStateProvider,
    peer_servers: Arc<parking_lot::RwLock<Vec<Arc<PeerServerInfo>>>>,
    // network_code -> (ip -> 路由列表)，按延迟排序取 top N
    ip_to_routes: Arc<NetworkRouteMap>,
    outbound_tasks: Arc<DashMap<String, OutboundTask>>,
    tcp_pools: Arc<DashMap<String, Arc<parking_lot::Mutex<TcpPeerPool>>>>,
}

impl PeerServerManager {
    pub fn remote_client_infos(
        &self,
        network_code: &str,
    ) -> Vec<crate::protocol::rpc_message::ClientInfo> {
        self.ip_to_routes
            .get(network_code)
            .map(|ips| {
                ips.iter()
                    .filter_map(|routes| {
                        routes
                            .value()
                            .iter()
                            .find(|route| route.peer_info.is_connected())
                            .and_then(|r| r.identity.clone())
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
    #[allow(dead_code)]
    pub fn new(token: String, network_state_provider: NetworkStateProvider) -> Self {
        Self::new_with_transport(token, network_state_provider, PeerTransportMode::Quic)
    }

    pub fn new_with_transport(
        token: String,
        network_state_provider: NetworkStateProvider,
        transport_mode: PeerTransportMode,
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(token.as_bytes());
        let token_hash = hex::encode(hasher.finalize());

        Self {
            token_hash,
            transport_mode,
            relay_allowlist: Arc::default(),
            network_state_provider,
            peer_servers: Arc::new(parking_lot::RwLock::new(Vec::new())),
            ip_to_routes: Arc::new(DashMap::new()),
            outbound_tasks: Arc::new(DashMap::new()),
            tcp_pools: Arc::new(DashMap::new()),
        }
    }

    pub fn with_relay_allowlist(self, allowlist: Vec<PeerRelayRule>) -> Self {
        self.set_relay_allowlist(allowlist);
        self
    }

    pub fn relay_allowlist(&self) -> Vec<PeerRelayRule> {
        self.relay_allowlist.read().clone()
    }

    pub fn set_relay_allowlist(&self, rules: Vec<PeerRelayRule>) {
        *self.relay_allowlist.write() = rules;
    }

    fn allows_relay(&self, network_code: &str, data: &[u8], session_ip: Ipv4Addr) -> bool {
        let allowlist = self.relay_allowlist.read();
        let mut rules = allowlist
            .iter()
            .filter(|rule| rule.network_code == network_code)
            .peekable();
        if rules.peek().is_none() {
            return true;
        }
        let Ok(packet) = NetPacket::new(data) else {
            return false;
        };
        if Ipv4Addr::from(packet.src_id()) != session_ip {
            return false;
        }
        let (source, destination) = match packet.msg_type() {
            Ok(MsgType::Ikev2Relay | MsgType::WireGuardRelay) => {
                let Some(ipv4) = pnet_packet::ipv4::Ipv4Packet::new(packet.payload()) else {
                    return false;
                };
                if ipv4.get_version() != 4
                    || usize::from(ipv4.get_header_length()) * 4
                        < pnet_packet::ipv4::Ipv4Packet::minimum_packet_size()
                    || usize::from(ipv4.get_total_length()) != packet.payload().len()
                {
                    return false;
                }
                (ipv4.get_source(), ipv4.get_destination())
            }
            Ok(_) => (session_ip, Ipv4Addr::from(packet.dest_id())),
            Err(_) => return false,
        };
        rules.any(|rule| rule.source.contains(&source) && rule.destination.contains(&destination))
    }

    pub async fn start_udp_server(self: Arc<Self>, bind_addr: SocketAddr) -> Result<()> {
        self.start_udp_server_inner(bind_addr).await.map(|_| ())
    }

    pub async fn start_tcp_server(self: Arc<Self>, bind_addr: SocketAddr) -> Result<()> {
        self.start_tcp_server_inner(bind_addr).await.map(|_| ())
    }

    async fn start_tcp_server_inner(self: Arc<Self>, bind_addr: SocketAddr) -> Result<SocketAddr> {
        let std_listener = crate::utils::net::bind_tcp_listener(bind_addr)
            .with_context(|| format!("tcp peer server bind error: {}", bind_addr))?;
        let local_addr = std_listener.local_addr()?;
        let listener = TcpListener::from_std(std_listener)?;

        log::info!("Peer TCP server listening on: {}", local_addr);

        let manager = self.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, remote_addr)) => {
                        let _ = stream.set_nodelay(true);
                        log::info!("TCP peer connection from: {}", remote_addr);
                        let mgr = manager.clone();
                        tokio::spawn(async move {
                            if let Err(e) =
                                mgr.handle_tcp_peer_connection(stream, remote_addr).await
                            {
                                log::warn!(
                                    "handle_tcp_peer_connection error: {:?}, addr={}",
                                    e,
                                    remote_addr
                                );
                            }
                        });
                    }
                    Err(e) => {
                        log::error!("tcp peer accept error: {:?}", e);
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        });

        Ok(local_addr)
    }

    async fn handle_tcp_peer_connection(
        self: Arc<Self>,
        stream: TcpStream,
        addr: SocketAddr,
    ) -> Result<()> {
        let (read_half, write_half) = stream.into_split();
        let mut framed_read = FramedRead::new(read_half, LengthDelimitedCodec::new());
        let mut framed_write = FramedWrite::new(write_half, LengthDelimitedCodec::new());

        let first = tokio::time::timeout(Duration::from_secs(5), framed_read.next()).await;
        let Ok(first) = first else {
            bail!("tcp peer auth timeout");
        };
        let Some(first) = first else {
            bail!("tcp peer connection closed");
        };
        let buf = first?;

        let msg = ServerMessage::decode(&buf[..])?;
        let ServerMessage {
            payload: Some(Payload::AuthReq(auth_req)),
        } = msg
        else {
            bail!("expected tcp auth request");
        };

        if auth_req.token_hash != self.token_hash {
            let response = ServerMessage {
                payload: Some(Payload::AuthRes(ServerAuthResponse {
                    success: false,
                    message: "Invalid token".to_string(),
                })),
            };
            let _ = framed_write
                .send(response.encode_bytes_mut().freeze())
                .await;
            bail!("Invalid TCP token from peer");
        }

        log::info!("TCP peer server authenticated from: {}", addr);

        let response = ServerMessage {
            payload: Some(Payload::AuthRes(ServerAuthResponse {
                success: true,
                message: "OK".to_string(),
            })),
        };
        framed_write
            .send(response.encode_bytes_mut().freeze())
            .await?;

        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(TCP_PEER_CHANNEL_CAPACITY);
        let peer_info = Arc::new(PeerServerInfo::new(addr.to_string(), false));
        peer_info.set_connected_tcp(tx, !auth_req.tcp_standby);
        self.peer_servers.write().push(peer_info.clone());

        self.run_tcp_peer_loop(peer_info, framed_write, framed_read, rx)
            .await;

        Ok(())
    }

    async fn run_tcp_peer_loop(
        &self,
        peer_info: Arc<PeerServerInfo>,
        mut framed_write: FramedWrite<tokio::net::tcp::OwnedWriteHalf, LengthDelimitedCodec>,
        mut framed_read: FramedRead<tokio::net::tcp::OwnedReadHalf, LengthDelimitedCodec>,
        mut rx: tokio::sync::mpsc::Receiver<Bytes>,
    ) {
        let write_loop = async move {
            while let Some(data) = rx.recv().await {
                if let Err(e) = framed_write.feed(data).await {
                    log::warn!("tcp peer send error: {}", e);
                    break;
                }
                let mut send_failed = false;
                for _ in 1..TCP_PEER_WRITE_BATCH_LIMIT {
                    match rx.try_recv() {
                        Ok(next) => {
                            if let Err(e) = framed_write.feed(next).await {
                                log::warn!("tcp peer send error: {}", e);
                                send_failed = true;
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if send_failed {
                    break;
                }
                if let Err(e) = framed_write.flush().await {
                    log::warn!("tcp peer flush error: {}", e);
                    break;
                }
            }
        };
        tokio::pin!(write_loop);

        let mut network_codes = HashSet::<String>::new();
        let mut last_recv = Instant::now();

        let mut network_sync_interval =
            tokio::time::interval(Duration::from_secs(NETWORK_SYNC_INTERVAL_SECS));
        network_sync_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut ping_interval =
            tokio::time::interval(Duration::from_secs(TCP_PEER_PING_INTERVAL_SECS));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = &mut write_loop => break,
                rs = framed_read.next() => {
                    match rs {
                        Some(Ok(bytes)) => {
                            last_recv = Instant::now();
                            let frozen = bytes.freeze();
                            if let Ok(ServerMessage {
                                payload: Some(Payload::ForwardData(forward)),
                            }) = ServerMessage::decode(&frozen[..])
                            {
                                self.handle_forward_data(forward).await;
                            } else if let Err(e) = self
                                .handle_peer_message(&peer_info, &mut network_codes, frozen)
                                .await
                            {
                                log::error!("handle_tcp_peer_message error: {:?}", e);
                            }
                        }
                        Some(Err(e)) => {
                            log::warn!("tcp peer recv error: {}", e);
                            break;
                        }
                        None => break,
                    }
                }
                _ = network_sync_interval.tick() => {
                    if let Err(e) = self.pull_client_info_from_peer(&peer_info).await {
                        log::warn!(
                            "Failed to pull client info from TCP peer {}: {:?}",
                            peer_info.get_addr(),
                            e
                        );
                        break;
                    }
                }
                _ = ping_interval.tick() => {
                    if peer_info.is_outbound() && peer_info.tcp_probe_expired() {
                        log::warn!("TCP peer {} probe timeout", peer_info.get_addr());
                        break;
                    }
                    if last_recv.elapsed() > Duration::from_secs(TCP_PEER_IDLE_TIMEOUT_SECS) {
                        log::warn!(
                            "TCP peer {} idle timeout ({}s), closing",
                            peer_info.get_addr(),
                            TCP_PEER_IDLE_TIMEOUT_SECS
                        );
                        break;
                    }
                    if let Err(e) = self.ping_peer(&peer_info).await {
                        log::warn!("Failed to ping TCP peer {}: {:?}", peer_info.get_addr(), e);
                        break;
                    }
                }
            }
        }

        peer_info.set_disconnected();
        self.cleanup_routes(&peer_info, &network_codes);
        self.peer_servers
            .write()
            .retain(|p| !Arc::ptr_eq(p, &peer_info));
        log::info!("TCP peer connection closed: {}", peer_info.get_addr());
    }

    async fn start_udp_server_inner(self: Arc<Self>, bind_addr: SocketAddr) -> Result<SocketAddr> {
        let std_socket = crate::utils::net::bind_udp_socket(bind_addr)
            .with_context(|| format!("udp peer server bind error: {}", bind_addr))?;
        let local_addr = std_socket.local_addr()?;
        let socket = Arc::new(UdpSocket::from_std(std_socket)?);
        let sessions = Arc::new(DashMap::<u64, Arc<UdpInboundSession>>::new());

        log::info!("Peer UDP server listening on: {}", local_addr);

        let manager = self.clone();
        tokio::spawn(async move {
            manager.udp_accept_loop(socket, sessions).await;
        });

        Ok(local_addr)
    }

    async fn udp_accept_loop(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
        sessions: Arc<DashMap<u64, Arc<UdpInboundSession>>>,
    ) {
        let mut buf = vec![0u8; 65535];
        loop {
            let (len, remote_addr) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    log::warn!("udp peer recv_from error: {:?}", e);
                    continue;
                }
            };
            let Some(frame) = parse_udp_frame(&buf[..len]) else {
                continue;
            };

            if let Some(session) = sessions.get(&frame.session_id).map(|s| s.value().clone()) {
                session.udp_sender.update_target(remote_addr);
                *session.last_recv.lock() = Instant::now();

                let payload = match frame.frame_type {
                    UDP_FRAME_DATA | UDP_FRAME_CONTROL => Bytes::copy_from_slice(frame.body),
                    UDP_FRAME_FRAG => {
                        let Some(assembled) =
                            session.reassembler.lock().push(frame.frag_count, frame.body)
                        else {
                            continue;
                        };
                        assembled
                    }
                    _ => continue,
                };

                if frame.frame_type == UDP_FRAME_DATA
                    && let Ok(ServerMessage {
                        payload: Some(Payload::ForwardData(forward)),
                    }) = ServerMessage::decode(&payload[..])
                {
                    self.handle_forward_data(forward).await;
                    continue;
                }

                match ServerMessage::decode(&payload[..]) {
                    Ok(ServerMessage {
                        payload: Some(Payload::AuthReq(auth_req)),
                    }) => {
                        if auth_req.token_hash == self.token_hash {
                            let response = ServerMessage {
                                payload: Some(Payload::AuthRes(ServerAuthResponse {
                                    success: true,
                                    message: "OK".to_string(),
                                })),
                            };
                            let _ = session
                                .udp_sender
                                .send_payload(
                                    UDP_FRAME_CONTROL,
                                    &response.encode_bytes_mut().freeze(),
                                )
                                .await;
                        }
                    }
                    Ok(_) => {
                        let mut codes = session.network_codes.lock().await;
                        if let Err(e) = self
                            .handle_peer_message(&session.peer_info, &mut codes, payload)
                            .await
                        {
                            log::error!("handle_udp_peer_message error: {:?}", e);
                        }
                    }
                    Err(e) => {
                        log::debug!("udp peer decode error from {}: {:?}", remote_addr, e);
                    }
                }
                continue;
            }

            if frame.frame_type != UDP_FRAME_CONTROL {
                continue;
            }
            let Ok(ServerMessage {
                payload: Some(Payload::AuthReq(auth_req)),
            }) = ServerMessage::decode(frame.body)
            else {
                continue;
            };

            let udp_sender =
                UdpPeerSender::new_unconnected(socket.clone(), remote_addr, frame.session_id);
            if auth_req.token_hash != self.token_hash {
                let response = ServerMessage {
                    payload: Some(Payload::AuthRes(ServerAuthResponse {
                        success: false,
                        message: "Invalid token".to_string(),
                    })),
                };
                let _ = udp_sender
                    .send_payload(UDP_FRAME_CONTROL, &response.encode_bytes_mut().freeze())
                    .await;
                log::warn!("Invalid UDP peer token from: {}", remote_addr);
                continue;
            }

            log::info!(
                "UDP peer server authenticated from: {} (session={})",
                remote_addr,
                frame.session_id
            );
            let response = ServerMessage {
                payload: Some(Payload::AuthRes(ServerAuthResponse {
                    success: true,
                    message: "OK".to_string(),
                })),
            };
            if let Err(e) = udp_sender
                .send_payload(UDP_FRAME_CONTROL, &response.encode_bytes_mut().freeze())
                .await
            {
                log::warn!("Failed to send UDP AuthRes to {}: {:?}", remote_addr, e);
                continue;
            }

            let peer_info = Arc::new(PeerServerInfo::new(remote_addr.to_string(), false));
            peer_info.set_connected_udp(udp_sender.clone());
            self.peer_servers.write().push(peer_info.clone());

            let session = Arc::new(UdpInboundSession {
                peer_info: peer_info.clone(),
                udp_sender,
                last_recv: Arc::new(parking_lot::Mutex::new(Instant::now())),
                network_codes: Arc::new(tokio::sync::Mutex::new(HashSet::new())),
                reassembler: parking_lot::Mutex::new(UdpReassembler::default()),
            });
            sessions.insert(frame.session_id, session.clone());

            let manager = self.clone();
            let sessions_ref = sessions.clone();
            let session_id = frame.session_id;
            tokio::spawn(async move {
                manager
                    .run_udp_inbound_maintenance(session_id, session, sessions_ref)
                    .await;
            });
        }
    }

    async fn run_udp_inbound_maintenance(
        self: Arc<Self>,
        session_id: u64,
        session: Arc<UdpInboundSession>,
        sessions: Arc<DashMap<u64, Arc<UdpInboundSession>>>,
    ) {
        let mut ping_interval =
            tokio::time::interval(Duration::from_secs(UDP_PEER_PING_INTERVAL_SECS));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut network_sync_interval =
            tokio::time::interval(Duration::from_secs(NETWORK_SYNC_INTERVAL_SECS));
        network_sync_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = ping_interval.tick() => {
                    if session.last_recv.lock().elapsed() > Duration::from_secs(UDP_PEER_IDLE_TIMEOUT_SECS) {
                        log::info!(
                            "UDP peer session {} ({}) idle timeout, closing",
                            session_id,
                            session.peer_info.get_addr()
                        );
                        break;
                    }
                    if let Err(e) = self.ping_peer(&session.peer_info).await {
                        log::warn!("Failed to ping UDP peer {}: {:?}", session.peer_info.get_addr(), e);
                    }
                }
                _ = network_sync_interval.tick() => {
                    if let Err(e) = self.pull_client_info_from_peer(&session.peer_info).await {
                        log::warn!(
                            "Failed to pull client info from UDP peer {}: {:?}",
                            session.peer_info.get_addr(),
                            e
                        );
                    }
                }
            }
        }

        sessions.remove(&session_id);
        session.peer_info.set_disconnected();
        let codes = session.network_codes.lock().await;
        self.cleanup_routes(&session.peer_info, &codes);
        self.peer_servers
            .write()
            .retain(|p| !Arc::ptr_eq(p, &session.peer_info));
        log::info!(
            "UDP peer connection closed: {} (session={})",
            session.peer_info.get_addr(),
            session_id
        );
    }

    pub async fn start_server(
        self: Arc<Self>,
        bind_addr: SocketAddr,
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<()> {
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("TLS config error")?;

        let server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(config)
            .map_err(|e| anyhow::anyhow!("QUIC TLS config error: {:?}", e))?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
        server_config.transport_config(build_peer_transport_config()?);
        let runtime = quinn::default_runtime().context("no QUIC async runtime found")?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            crate::utils::net::bind_udp_socket(bind_addr)?,
            runtime,
        )
        .context(format!("peer server error:{}", bind_addr))?;

        log::info!("Peer server listening on: {}", bind_addr);

        tokio::spawn(async move {
            if let Err(e) = self.accept_loop(endpoint).await {
                log::error!("peer server accept_loop error: {:?}", e);
            }
        });

        Ok(())
    }

    async fn accept_loop(self: Arc<Self>, endpoint: Endpoint) -> Result<()> {
        loop {
            let connecting = endpoint.accept().await.context("peer accept error")?;
            let remote_addr = connecting.remote_address();
            let manager = self.clone();

            tokio::spawn(async move {
                match connecting.await {
                    Ok(connection) => {
                        log::info!("Peer connection from: {}", remote_addr);
                        match tokio::time::timeout(Duration::from_secs(10), connection.accept_bi())
                            .await
                        {
                            Ok(Ok((send_stream, recv_stream))) => {
                                if let Err(e) = manager
                                    .handle_peer_connection(
                                        connection,
                                        send_stream,
                                        recv_stream,
                                        remote_addr,
                                    )
                                    .await
                                {
                                    log::error!(
                                        "handle_peer_connection error: {:?}, addr={}",
                                        e,
                                        remote_addr
                                    );
                                }
                            }
                            Ok(Err(e)) => {
                                log::info!("peer connection closed: {}, {:?}", remote_addr, e);
                            }
                            Err(_) => {
                                log::error!("peer accept_bi timeout: {}", remote_addr);
                            }
                        }
                    }
                    Err(e) => {
                        log::error!("peer connect error: {:?}, addr={}", e, remote_addr);
                    }
                }
            });
        }
    }

    async fn run_peer_communication_loop(
        &self,
        peer_info: Arc<PeerServerInfo>,
        connection: quinn::Connection,
        mut framed_write: FramedWrite<SendStream, LengthDelimitedCodec>,
        mut framed_read: FramedRead<RecvStream, LengthDelimitedCodec>,
        mut rx: tokio::sync::mpsc::Receiver<Bytes>,
    ) {
        let manager = self.clone();
        let mut network_codes = std::collections::HashSet::<String>::new();

        let mut network_sync_interval =
            tokio::time::interval(Duration::from_secs(NETWORK_SYNC_INTERVAL_SECS));
        network_sync_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut ping_interval = tokio::time::interval(Duration::from_secs(PING_INTERVAL_SECS));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                Some(data) = rx.recv() => {
                    if let Err(e) = framed_write.feed(data).await {
                        log::warn!("peer send error: {}", e);
                        break;
                    }
                    let mut send_failed = false;
                    for _ in 1..PEER_STREAM_WRITE_BATCH_LIMIT {
                        match rx.try_recv() {
                            Ok(next) => {
                                if let Err(e) = framed_write.feed(next).await {
                                    log::warn!("peer send error: {}", e);
                                    send_failed = true;
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    if send_failed {
                        break;
                    }
                    if let Err(e) = framed_write.flush().await {
                        log::warn!("peer send flush error: {}", e);
                        break;
                    }
                }
                Some(rs) = framed_read.next() => {
                    match rs {
                        Ok(bytes) => {
                            if let Err(e) = manager.handle_peer_message(&peer_info, &mut network_codes, bytes.freeze()).await {
                                log::error!("handle_peer_message error: {:?}", e);
                            }
                        }
                        Err(e) => {
                            log::warn!("peer recv error: {}", e);
                            break;
                        }
                    }
                }
                datagram = connection.read_datagram() => {
                    match datagram {
                        Ok(bytes) => {
                            if let Err(e) = manager.handle_peer_message(&peer_info, &mut network_codes, bytes).await {
                                log::error!("handle peer datagram error: {:?}", e);
                            }
                        }
                        Err(e) => {
                            log::warn!("peer datagram recv error: {}", e);
                            break;
                        }
                    }
                }
                _ = network_sync_interval.tick() => {
                    if let Err(e) = manager.pull_client_info_from_peer(&peer_info).await {
                        log::warn!("Failed to pull client info from peer {}: {:?}", peer_info.get_addr(), e);
                    }
                }
                _ = ping_interval.tick() => {
                    if let Err(e) = manager.ping_peer(&peer_info).await {
                        log::warn!("Failed to ping peer {}: {:?}", peer_info.get_addr(), e);
                    }
                }
                else => break,
            }
        }

        peer_info.set_disconnected();
        manager.cleanup_routes(&peer_info, &network_codes);
        manager
            .peer_servers
            .write()
            .retain(|p| !Arc::ptr_eq(p, &peer_info));

        log::info!("Peer connection closed: {}", peer_info.get_addr());
    }

    async fn handle_peer_connection(
        &self,
        connection: quinn::Connection,
        send_stream: SendStream,
        recv_stream: RecvStream,
        addr: SocketAddr,
    ) -> Result<()> {
        let mut framed_write = FramedWrite::new(send_stream, LengthDelimitedCodec::new());
        let mut framed_read = FramedRead::new(recv_stream, LengthDelimitedCodec::new());

        let first = tokio::time::timeout(Duration::from_secs(5), framed_read.next()).await;
        let Ok(first) = first else {
            bail!("peer auth timeout");
        };
        let Some(first) = first else {
            bail!("peer connection closed");
        };
        let buf = first?;

        let msg = ServerMessage::decode(&buf[..])?;
        let ServerMessage {
            payload: Some(Payload::AuthReq(auth_req)),
        } = msg
        else {
            bail!("expected auth request");
        };

        if auth_req.token_hash != self.token_hash {
            let response = ServerMessage {
                payload: Some(Payload::AuthRes(ServerAuthResponse {
                    success: false,
                    message: "Invalid token".to_string(),
                })),
            };
            let _ = framed_write
                .send(response.encode_bytes_mut().freeze())
                .await;
            bail!("Invalid token from peer");
        }

        log::info!("Peer server authenticated from: {}", addr);

        let response = ServerMessage {
            payload: Some(Payload::AuthRes(ServerAuthResponse {
                success: true,
                message: "OK".to_string(),
            })),
        };
        framed_write
            .send(response.encode_bytes_mut().freeze())
            .await?;

        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1024);
        let peer_info = Arc::new(PeerServerInfo::new(addr.to_string(), false));
        peer_info.set_connected(tx, connection.clone());
        self.peer_servers.write().push(peer_info.clone());

        let manager = self.clone();
        tokio::spawn(async move {
            manager
                .run_peer_communication_loop(peer_info, connection, framed_write, framed_read, rx)
                .await;
        });

        Ok(())
    }

    /// 连接到对端，断线后自动重连
    pub fn connect_to_peer(
        self: Arc<Self>,
        peer_addr: String,
    ) -> (JoinHandle<()>, tokio::sync::oneshot::Sender<()>) {
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

        if self.transport_mode == PeerTransportMode::Tcp {
            let pool = Arc::new(parking_lot::Mutex::new(TcpPeerPool::default()));
            self.tcp_pools.insert(peer_addr.clone(), pool.clone());
            let handle = tokio::spawn(async move {
                self.run_tcp_pool(peer_addr, pool, stop_rx).await;
            });
            return (handle, stop_tx);
        }

        let handle = tokio::spawn(async move {
            loop {
                log::info!("Connecting to peer server: {}", peer_addr);

                tokio::select! {
                    result = self.clone().connect_to_peer_once(peer_addr.clone()) => {
                        match result {
                            Ok(_) => {
                                log::info!("Peer connection closed: {}, will reconnect...", peer_addr);
                            }
                            Err(e) => {
                                log::warn!(
                                    "Failed to connect to peer {}: {:?}, will retry...",
                                    peer_addr,
                                    e
                                );
                            }
                        }
                    }
                    _ = &mut stop_rx => {
                        log::info!("Stop signal received for peer: {}", peer_addr);
                        break;
                    }
                }

                let delay_secs = rand::random::<u64>() % 8 + 3;
                log::info!("Reconnecting to {} in {} seconds...", peer_addr, delay_secs);

                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(delay_secs)) => {}
                    _ = &mut stop_rx => {
                        log::info!("Stop signal received during reconnect delay for peer: {}", peer_addr);
                        break;
                    }
                }
            }
            log::info!("Connection task stopped for peer: {}", peer_addr);
        });

        (handle, stop_tx)
    }

    async fn connect_to_peer_once(self: Arc<Self>, peer_addr: String) -> Result<()> {
        match self.transport_mode {
            PeerTransportMode::Quic => self.connect_to_peer_once_quic(peer_addr).await,
            PeerTransportMode::Udp => self.connect_to_peer_once_udp(peer_addr).await,
            PeerTransportMode::Tcp => unreachable!("TCP peers use the connection pool"),
        }
    }

    async fn run_tcp_pool(
        self: Arc<Self>,
        addr: String,
        pool: Arc<parking_lot::Mutex<TcpPeerPool>>,
        mut stop: tokio::sync::oneshot::Receiver<()>,
    ) {
        let mut slots = tokio::task::JoinSet::new();
        for slot in 0..TCP_POOL_SIZE {
            let (manager, addr, pool) = (self.clone(), addr.clone(), pool.clone());
            slots.spawn(async move {
                loop {
                    let peer = Arc::new(PeerServerInfo::new(addr.clone(), true));
                    let retire = Arc::new(tokio::sync::Notify::new());
                    pool.lock().members[slot] = Some(TcpPoolMember {
                        peer: peer.clone(),
                        retire: retire.clone(),
                        retiring: false,
                    });
                    let connection = manager.clone().connect_to_peer_once_tcp(&addr, peer);
                    tokio::pin!(connection);
                    let rolling = tokio::select! {
                        result = &mut connection => {
                            if let Err(error) = result {
                                log::warn!("TCP peer {addr} slot {}: {error:#}", slot + 1);
                            }
                            false
                        }
                        _ = retire.notified() => {
                            tokio::select! {
                                _ = &mut connection => {}
                                _ = tokio::time::sleep(TCP_DRAIN_TIME) => {}
                            }
                            true
                        }
                    };
                    manager.remove_tcp_pool_member(&pool, slot);
                    if !rolling {
                        tokio::time::sleep(Duration::from_secs(1 + rand::random::<u64>() % 3))
                            .await;
                    }
                }
            });
        }

        let mut check = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                _ = &mut stop => break,
                _ = check.tick() => self.select_tcp_primary(&pool),
                result = slots.join_next() => {
                    log::error!("TCP connection pool for {addr} exited unexpectedly: {result:?}");
                    break;
                }
            }
        }
        slots.shutdown().await;
        for slot in 0..TCP_POOL_SIZE {
            self.remove_tcp_pool_member(&pool, slot);
        }
        self.tcp_pools
            .remove_if(&addr, |_, current| Arc::ptr_eq(current, &pool));
    }

    fn remove_tcp_pool_member(&self, pool: &parking_lot::Mutex<TcpPeerPool>, slot: usize) {
        let mut pool = pool.lock();
        if let Some(member) = pool.members[slot].take() {
            member.peer.set_disconnected();
            if pool.primary == Some(slot) {
                pool.primary = None;
            }
            self.cleanup_all_routes(&member.peer);
            self.peer_servers
                .write()
                .retain(|peer| !Arc::ptr_eq(peer, &member.peer));
        }
    }

    fn select_tcp_primary(&self, pool: &parking_lot::Mutex<TcpPeerPool>) {
        let mut pool = pool.lock();
        let current = pool.primary;
        let current_rtt =
            current.and_then(|slot| pool.members[slot].as_ref()?.peer.tcp_ready_rtt());
        let candidates = pool
            .members
            .iter()
            .enumerate()
            .filter_map(|(slot, member)| {
                let member = member.as_ref().filter(|member| !member.retiring)?;
                Some((member.peer.tcp_ready_rtt()?, slot))
            });
        let Some((best_rtt, best)) = candidates.min() else {
            return;
        };
        if current == Some(best)
            || current_rtt.is_some_and(|rtt| rtt.saturating_sub(best_rtt) < TCP_SWITCH_RTT_MS)
        {
            return;
        }
        let Some(next) = &pool.members[best] else {
            return;
        };
        if !next.peer.set_tcp_relay_role(true) {
            return;
        }
        if let Some(old) = current.and_then(|slot| pool.members[slot].as_mut()) {
            old.retiring = true;
            old.peer.set_tcp_relay_role(false);
            old.peer.inner.write().tcp_active = false;
            old.retire.notify_one();
        }
        pool.primary = Some(best);
    }

    async fn connect_to_peer_once_tcp(
        self: Arc<Self>,
        peer_addr: &str,
        peer_info: Arc<PeerServerInfo>,
    ) -> Result<()> {
        let addr = resolve_peer_addr(peer_addr).await?;
        let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
            .await
            .with_context(|| format!("tcp peer connect timeout: {}", peer_addr))?
            .with_context(|| format!("tcp peer connect error: {}", peer_addr))?;
        let _ = stream.set_nodelay(true);

        let (read_half, write_half) = stream.into_split();
        let mut framed_read = FramedRead::new(read_half, LengthDelimitedCodec::new());
        let mut framed_write = FramedWrite::new(write_half, LengthDelimitedCodec::new());

        let auth_req = ServerMessage {
            payload: Some(Payload::AuthReq(ServerAuthRequest {
                token_hash: self.token_hash.clone(),
                tcp_standby: true,
            })),
        };
        framed_write
            .send(auth_req.encode_bytes_mut().freeze())
            .await?;

        let response = tokio::time::timeout(Duration::from_secs(5), framed_read.next()).await;
        let Ok(Some(Ok(buf))) = response else {
            bail!("TCP peer auth response timeout or error");
        };

        let msg = ServerMessage::decode(&buf[..])?;
        let ServerMessage {
            payload: Some(Payload::AuthRes(auth_res)),
        } = msg
        else {
            bail!("expected TCP auth response");
        };

        if !auth_res.success {
            bail!("TCP peer auth failed: {}", auth_res.message);
        }

        log::info!("Connected to peer server via raw TCP: {}", peer_addr);

        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(TCP_PEER_CHANNEL_CAPACITY);
        peer_info.set_connected_tcp(tx, false);
        self.peer_servers.write().push(peer_info.clone());

        self.run_tcp_peer_loop(peer_info, framed_write, framed_read, rx)
            .await;

        Ok(())
    }

    async fn connect_to_peer_once_udp(self: Arc<Self>, peer_addr: String) -> Result<()> {
        let addr = resolve_peer_addr(&peer_addr).await?;
        let bind_addr: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse()?
        } else {
            "0.0.0.0:0".parse()?
        };
        let std_socket = crate::utils::net::bind_udp_socket(bind_addr)?;
        let socket = Arc::new(UdpSocket::from_std(std_socket)?);
        socket.connect(addr).await?;

        let mut session_id = rand::random::<u64>();
        if session_id == 0 {
            session_id = 1;
        }
        let udp_sender = UdpPeerSender::new_connected(socket.clone(), session_id);

        let auth_req = ServerMessage {
            payload: Some(Payload::AuthReq(ServerAuthRequest {
                token_hash: self.token_hash.clone(),
                tcp_standby: false,
            })),
        };
        let auth_bytes = auth_req.encode_bytes_mut().freeze();

        let mut recv_buf = vec![0u8; 65535];
        let auth_deadline = Instant::now() + Duration::from_secs(UDP_PEER_AUTH_TIMEOUT_SECS);
        let mut authed = false;
        while Instant::now() < auth_deadline {
            udp_sender.send_payload(UDP_FRAME_CONTROL, &auth_bytes).await?;
            let remaining = auth_deadline.saturating_duration_since(Instant::now());
            let wait = remaining.min(Duration::from_secs(1));
            match tokio::time::timeout(wait, socket.recv(&mut recv_buf)).await {
                Ok(Ok(len)) => {
                    let Some(frame) = parse_udp_frame(&recv_buf[..len]) else {
                        continue;
                    };
                    if frame.session_id != session_id || frame.frame_type != UDP_FRAME_CONTROL {
                        continue;
                    }
                    if let Ok(ServerMessage {
                        payload: Some(Payload::AuthRes(auth_res)),
                    }) = ServerMessage::decode(frame.body)
                    {
                        if !auth_res.success {
                            bail!("UDP peer auth failed: {}", auth_res.message);
                        }
                        authed = true;
                        break;
                    }
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => continue,
            }
        }
        if !authed {
            bail!("UDP peer auth response timeout");
        }

        log::info!(
            "Connected to peer server via raw UDP: {} (session={})",
            peer_addr,
            session_id
        );

        let peer_info = Arc::new(PeerServerInfo::new(peer_addr.clone(), true));
        peer_info.set_connected_udp(udp_sender);
        self.peer_servers.write().push(peer_info.clone());

        let mut network_codes = HashSet::<String>::new();
        let mut reassembler = UdpReassembler::default();
        let mut last_recv = Instant::now();

        let mut network_sync_interval =
            tokio::time::interval(Duration::from_secs(NETWORK_SYNC_INTERVAL_SECS));
        network_sync_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut ping_interval =
            tokio::time::interval(Duration::from_secs(UDP_PEER_PING_INTERVAL_SECS));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                res = socket.recv(&mut recv_buf) => {
                    match res {
                        Ok(len) => {
                            let Some(frame) = parse_udp_frame(&recv_buf[..len]) else {
                                continue;
                            };
                            if frame.session_id != session_id {
                                continue;
                            }
                            last_recv = Instant::now();
                            let payload = match frame.frame_type {
                                UDP_FRAME_DATA | UDP_FRAME_CONTROL => Bytes::copy_from_slice(frame.body),
                                UDP_FRAME_FRAG => {
                                    let Some(assembled) = reassembler.push(frame.frag_count, frame.body) else {
                                        continue;
                                    };
                                    assembled
                                }
                                _ => continue,
                            };
                            if frame.frame_type == UDP_FRAME_DATA
                                && let Ok(ServerMessage {
                                    payload: Some(Payload::ForwardData(forward)),
                                }) = ServerMessage::decode(&payload[..])
                            {
                                self.handle_forward_data(forward).await;
                                continue;
                            }
                            if let Err(e) = self
                                .handle_peer_message(&peer_info, &mut network_codes, payload)
                                .await
                            {
                                log::error!("handle_udp_peer_message error: {:?}", e);
                            }
                        }
                        Err(e) => {
                            log::warn!("UDP peer recv error: {:?}", e);
                            break;
                        }
                    }
                }
                _ = network_sync_interval.tick() => {
                    if let Err(e) = self.pull_client_info_from_peer(&peer_info).await {
                        log::warn!("Failed to pull client info from UDP peer {}: {:?}", peer_addr, e);
                    }
                }
                _ = ping_interval.tick() => {
                    if last_recv.elapsed() > Duration::from_secs(UDP_PEER_IDLE_TIMEOUT_SECS) {
                        log::warn!("UDP peer {} idle timeout ({}s), reconnecting", peer_addr, UDP_PEER_IDLE_TIMEOUT_SECS);
                        break;
                    }
                    if let Err(e) = self.ping_peer(&peer_info).await {
                        log::warn!("Failed to ping UDP peer {}: {:?}", peer_addr, e);
                    }
                }
            }
        }

        peer_info.set_disconnected();
        self.cleanup_routes(&peer_info, &network_codes);
        self.peer_servers
            .write()
            .retain(|p| !Arc::ptr_eq(p, &peer_info));
        log::info!("UDP peer connection closed: {}", peer_addr);
        Ok(())
    }

    async fn connect_to_peer_once_quic(self: Arc<Self>, peer_addr: String) -> Result<()> {
        let client_crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
            .with_no_client_auth();

        let mut client_config = ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(client_crypto)
                .map_err(|e| anyhow::anyhow!("QUIC client config error: {:?}", e))?,
        ));
        client_config.transport_config(build_peer_transport_config()?);

        let addr = resolve_peer_addr(&peer_addr).await?;
        let bind_addr: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse()?
        } else {
            "0.0.0.0:0".parse()?
        };
        let runtime = quinn::default_runtime().context("no QUIC async runtime found")?;
        let mut endpoint = Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            crate::utils::net::bind_udp_socket(bind_addr)?,
            runtime,
        )?;
        endpoint.set_default_client_config(client_config);

        let server_name = extract_peer_server_name(&peer_addr);
        let connection = endpoint.connect(addr, server_name)?.await?;
        let (send_stream, recv_stream) = connection.open_bi().await?;

        let mut framed_write = FramedWrite::new(send_stream, LengthDelimitedCodec::new());
        let mut framed_read = FramedRead::new(recv_stream, LengthDelimitedCodec::new());

        let auth_req = ServerMessage {
            payload: Some(Payload::AuthReq(ServerAuthRequest {
                token_hash: self.token_hash.clone(),
                tcp_standby: false,
            })),
        };
        framed_write
            .send(auth_req.encode_bytes_mut().freeze())
            .await?;

        let response = tokio::time::timeout(Duration::from_secs(5), framed_read.next()).await;
        let Ok(Some(Ok(buf))) = response else {
            bail!("auth response timeout or error");
        };

        let msg = ServerMessage::decode(&buf[..])?;
        let ServerMessage {
            payload: Some(Payload::AuthRes(auth_res)),
        } = msg
        else {
            bail!("expected auth response");
        };

        if !auth_res.success {
            bail!("auth failed: {}", auth_res.message);
        }

        log::info!("Connected to peer server: {}", peer_addr);

        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(1024);
        let peer_info = Arc::new(PeerServerInfo::new(peer_addr.clone(), true));
        peer_info.set_connected(tx, connection.clone());
        self.peer_servers.write().push(peer_info.clone());

        self.run_peer_communication_loop(peer_info, connection, framed_write, framed_read, rx)
            .await;

        Ok(())
    }

    async fn handle_peer_message(
        &self,
        peer_info: &Arc<PeerServerInfo>,
        network_codes: &mut std::collections::HashSet<String>,
        data: Bytes,
    ) -> Result<()> {
        let msg = ServerMessage::decode(&data[..])?;

        match msg.payload {
            Some(Payload::PingReq(ping)) => {
                self.handle_ping_request(peer_info, ping).await?;
            }
            Some(Payload::PingRes(pong)) => {
                self.handle_ping_response(peer_info, pong).await;
            }
            Some(Payload::ForwardData(forward)) => {
                self.handle_forward_data(forward).await;
            }
            Some(Payload::ClientInfoReq(req)) => {
                self.handle_client_info_request_msg(peer_info, req).await?;
            }
            Some(Payload::ClientInfoRes(res)) => {
                self.handle_client_info_response(peer_info, network_codes, res)
                    .await;
                peer_info.inner.write().tcp_routes_synced = true;
            }
            Some(Payload::TcpRelayRole(role)) if !peer_info.is_outbound() => {
                let mut inner = peer_info.inner.write();
                if inner.tcp_sender.is_some() {
                    inner.tcp_active = role.active;
                }
            }
            _ => {
                log::warn!("unexpected message from peer: {}", peer_info.get_addr());
            }
        }

        Ok(())
    }

    async fn handle_forward_data(&self, forward: ServerForwardData) {
        if let Some(state) = self
            .network_state_provider
            .get_network_state(&forward.network_code)
        {
            use crate::protocol::ip_packet_protocol::{MsgType, NetPacket};
            if let Ok(packet) = NetPacket::new(forward.data) {
                if matches!(packet.msg_type(), Ok(MsgType::ReverseProxy)) {
                    return;
                }
                let dest = Ipv4Addr::from(packet.dest_id());
                if packet.msg_type().ok()
                    == Some(crate::protocol::ip_packet_protocol::MsgType::Application)
                {
                    let source = Ipv4Addr::from(packet.src_id());
                    if state.group_type()
                        != crate::server::control_server::db::GroupType::RemoteDesktop
                        || self.remote_client_type(&forward.network_code, source)
                            != Some(crate::server::control_server::db::ClientType::RemoteDesktop)
                        || state.get_device_entry_by_ip(dest).is_none_or(|d| {
                            d.client_type
                                != crate::server::control_server::db::ClientType::RemoteDesktop
                        })
                    {
                        return;
                    }
                }

                if matches!(
                    packet.msg_type().ok(),
                    Some(crate::protocol::ip_packet_protocol::MsgType::Ikev2Relay)
                        | Some(crate::protocol::ip_packet_protocol::MsgType::WireGuardRelay)
                ) {
                    let Some(device) = state.get_device_entry_by_ip(dest) else {
                        return;
                    };
                    let allowed = match packet.msg_type().ok() {
                        Some(crate::protocol::ip_packet_protocol::MsgType::Ikev2Relay) => {
                            device.client_type
                                == crate::server::control_server::db::ClientType::Ikev2
                                || (device.client_type
                                    == crate::server::control_server::db::ClientType::Vnt
                                    && packet.is_gateway()
                                    && device.allow_ikev2)
                        }
                        Some(crate::protocol::ip_packet_protocol::MsgType::WireGuardRelay) => {
                            device.client_type
                                == crate::server::control_server::db::ClientType::Wireguard
                                || (device.client_type
                                    == crate::server::control_server::db::ClientType::Vnt
                                    && packet.is_gateway()
                                    && device.allow_wireguard)
                        }
                        _ => false,
                    };
                    let Some(ipv4) = pnet_packet::ipv4::Ipv4Packet::new(packet.payload()) else {
                        return;
                    };
                    let source = Ipv4Addr::from(packet.src_id());
                    let header_length = ipv4.get_header_length() as usize * 4;
                    if !allowed
                        || ipv4.get_version() != 4
                        || header_length < pnet_packet::ipv4::Ipv4Packet::minimum_packet_size()
                        || ipv4.get_total_length() as usize != packet.payload().len()
                        || (ipv4.get_source() != source
                            && state.network_contains(ipv4.get_source()))
                        || !self.remote_address_owned_by(
                            &forward.network_code,
                            source,
                            ipv4.get_source(),
                        )
                        || !(ipv4.get_destination() == dest
                            || (device.subnet_advertisement_active
                                && device
                                    .advertised_subnets
                                    .iter()
                                    .any(|subnet| subnet.contains(&ipv4.get_destination()))))
                    {
                        return;
                    }
                }
                if let Some(sender) = state.sender_map().get(&dest) {
                    let data = Bytes::from(packet.into_buffer());
                    state.record_rx_traffic(dest, data.len());
                    _ = sender.try_send(data);
                    log::debug!("Forwarded data to local client: {}", dest);
                }
            }
        }
    }

    async fn handle_ping_request(
        &self,
        peer_info: &Arc<PeerServerInfo>,
        ping: ServerPingRequest,
    ) -> Result<()> {
        let response = ServerMessage {
            payload: Some(Payload::PingRes(ServerPingResponse {
                request_timestamp: ping.timestamp,
                response_timestamp: SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis()
                    as u64,
            })),
        };
        peer_info.send(response.encode_bytes_mut().freeze()).await?;
        Ok(())
    }

    async fn handle_ping_response(
        &self,
        peer_info: &Arc<PeerServerInfo>,
        pong: ServerPingResponse,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let rtt = now.saturating_sub(pong.request_timestamp);

        let latency = (rtt / 2) as u32; // 单向延迟
        peer_info.update_latency(latency);
        let mut inner = peer_info.inner.write();
        if inner.tcp_sender.is_some() {
            let sample = rtt.min(u64::from(u32::MAX)) as u32;
            let smoothed = smooth_tcp_rtt(inner.tcp_probe.map(|(prev, _)| prev), sample);
            inner.tcp_probe = Some((smoothed, Instant::now()));
        }
        log::debug!("Peer {} latency: {} ms", peer_info.get_addr(), latency);
    }

    async fn handle_client_info_request_msg(
        &self,
        peer_info: &Arc<PeerServerInfo>,
        req: ServerClientInfoRequest,
    ) -> Result<()> {
        let response = self.handle_client_info_request(req.network_codes).await;

        let response_msg = ServerMessage {
            payload: Some(Payload::ClientInfoRes(response)),
        };

        peer_info
            .send(response_msg.encode_bytes_mut().freeze())
            .await?;
        Ok(())
    }

    /// 收到对端的客户端列表后更新路由表
    async fn handle_client_info_response(
        &self,
        peer_info: &Arc<PeerServerInfo>,
        network_codes: &mut std::collections::HashSet<String>,
        res: ServerClientInfoResponse,
    ) {
        for net_info in res.networks {
            let network_code = net_info.network_code.clone();
            network_codes.insert(network_code.clone());

            let ip_map = self
                .ip_to_routes
                .entry(network_code.clone())
                .or_default()
                .value()
                .clone();

            let mut synced_ips = std::collections::HashSet::new();

            if self
                .network_state_provider
                .get(&net_info.network_code)
                .is_some_and(|state| state.group_type() as u32 != net_info.group_type)
            {
                continue;
            }
            for client in net_info.clients {
                let ip = Ipv4Addr::from(client.ip);
                synced_ips.insert(ip);

                let client_type = match client.client_type() {
                    crate::protocol::server_message::ClientType::Ikev2 => {
                        crate::server::control_server::db::ClientType::Ikev2
                    }
                    crate::protocol::server_message::ClientType::RemoteDesktop => {
                        crate::server::control_server::db::ClientType::RemoteDesktop
                    }
                    crate::protocol::server_message::ClientType::Vnt => {
                        crate::server::control_server::db::ClientType::Vnt
                    }
                    crate::protocol::server_message::ClientType::Wireguard => {
                        crate::server::control_server::db::ClientType::Wireguard
                    }
                };

                let mut advertised_subnets = client
                    .advertised_subnets
                    .into_iter()
                    .filter_map(server_subnet_from_proto)
                    .collect::<Vec<_>>();
                advertised_subnets.sort_by_key(|net| (u32::from(net.network()), net.prefix_len()));
                advertised_subnets.dedup();

                let route_info = IpRouteInfo {
                    peer_info: peer_info.clone(),
                    client_latency_ms: client.latency_ms,
                    advertised_subnets,
                    client_type,
                    identity: (!client.device_id.is_empty()).then_some({
                        crate::protocol::rpc_message::ClientInfo {
                            id: client.device_id,
                            name: client.name,
                            version: client.version,
                            key_sign: client.key_sign,
                            ip: client.ip,
                            online: true,
                            last_connected_time: 0,
                            client_type: client_type as i32,
                        }
                    }),
                };

                ip_map
                    .entry(ip)
                    .and_modify(|routes| {
                        if let Some(existing) = routes
                            .iter_mut()
                            .find(|r| Arc::ptr_eq(&r.peer_info, peer_info))
                        {
                            existing.client_latency_ms = client.latency_ms;
                            existing.advertised_subnets = route_info.advertised_subnets.clone();
                            existing.client_type = route_info.client_type;
                            existing.identity = route_info.identity.clone();
                        } else {
                            routes.push(route_info.clone());
                        }
                        routes.sort_by_key(|r| r.total_latency());
                        let mut other_routes = 0;
                        routes.retain(|route| {
                            if route.peer_info.tcp_sender().is_some() {
                                return true;
                            }
                            other_routes += 1;
                            other_routes <= MAX_ROUTES_PER_IP
                        });
                    })
                    .or_insert_with(|| vec![route_info]);
            }

            // 不在同步列表中的 IP，移除该 peer 的路由
            ip_map.retain(|ip, routes| {
                if !synced_ips.contains(ip) {
                    routes.retain(|route| !Arc::ptr_eq(&route.peer_info, peer_info));
                }
                !routes.is_empty()
            });
        }

        log::debug!("Updated network routes from peer: {}", peer_info.get_addr());
    }

    fn cleanup_routes(
        &self,
        peer_info: &Arc<PeerServerInfo>,
        network_codes: &std::collections::HashSet<String>,
    ) {
        for network_code in network_codes {
            if let Some(ip_map) = self
                .ip_to_routes
                .get(network_code)
                .map(|v| v.value().clone())
            {
                ip_map.retain(|_ip, routes| {
                    routes.retain(|route| !Arc::ptr_eq(&route.peer_info, peer_info));
                    !routes.is_empty()
                });
            }
        }
        log::debug!("Cleaned up routes for peer: {}", peer_info.get_addr());
    }

    fn cleanup_all_routes(&self, peer_info: &Arc<PeerServerInfo>) {
        self.ip_to_routes.retain(|_, ip_map| {
            ip_map.retain(|_, routes| {
                routes.retain(|route| !Arc::ptr_eq(&route.peer_info, peer_info));
                !routes.is_empty()
            });
            !ip_map.is_empty()
        });
        log::debug!("Cleaned up all routes for peer: {}", peer_info.get_addr());
    }

    async fn pull_client_info_from_peer(&self, peer_info: &Arc<PeerServerInfo>) -> Result<()> {
        let network_codes = self.network_state_provider.get_network_codes();

        if network_codes.is_empty() {
            return Ok(());
        }

        let request_msg = ServerMessage {
            payload: Some(Payload::ClientInfoReq(ServerClientInfoRequest {
                network_codes,
            })),
        };
        let data = request_msg.encode_bytes_mut().freeze();

        peer_info.send(data).await?;
        Ok(())
    }

    pub async fn handle_client_info_request(
        &self,
        network_codes: Vec<String>,
    ) -> ServerClientInfoResponse {
        let progress = crate::utils::diagnostics::Operation::new(
            "peer_client_info",
            format!("networks={}", network_codes.len()),
        );
        let mut networks = Vec::new();

        for network_code in network_codes {
            let network_progress = crate::utils::diagnostics::Operation::new(
                "peer_client_info_network",
                format!("network_code={network_code}"),
            );
            network_progress.stage("snapshot_senders_and_inspect_devices");
            progress.stage("build_network_info");
            let clients =
                if let Some(state) = self.network_state_provider.get_network_state(&network_code) {
                    let clients: Vec<ClientLatencyInfo> = state
                        .sender_snapshot()
                        .into_iter()
                        .map(|(ip, _sender)| {
                            let latency_ms = state
                                .get_device_entry_by_ip(ip)
                                .and_then(|device| device.latency_ms)
                                .unwrap_or(DEFAULT_CLIENT_LATENCY_MS);

                            ClientLatencyInfo {
                            device_id: state
                                .get_device_entry_by_ip(ip)
                                .map(|d| d.device_id)
                                .unwrap_or_default(),
                            name: state
                                .get_device_entry_by_ip(ip)
                                .map(|d| d.runtime_device_name.unwrap_or(d.device_name))
                                .unwrap_or_default(),
                            version: state
                                .get_device_entry_by_ip(ip)
                                .map(|d| d.device_version)
                                .unwrap_or_default(),
                            key_sign: state.get_device_entry_by_ip(ip).and_then(|d| d.key_sign),
                            ip: u32::from(ip),
                            latency_ms,
                            advertised_subnets: state
                                .get_device_entry_by_ip(ip)
                                .filter(|device| device.subnet_advertisement_active)
                                .map(|device| {
                                    device
                                        .advertised_subnets
                                        .into_iter()
                                        .map(server_subnet_to_proto)
                                        .collect()
                                })
                                .unwrap_or_default(),
                            client_type: match state
                                .get_device_entry_by_ip(ip)
                                .map(|device| device.client_type)
                            {
                                Some(
                                    crate::server::control_server::db::ClientType::RemoteDesktop,
                                ) => {
                                    crate::protocol::server_message::ClientType::RemoteDesktop
                                        as i32
                                }
                                Some(crate::server::control_server::db::ClientType::Ikev2) => {
                                    crate::protocol::server_message::ClientType::Ikev2 as i32
                                }
                                Some(crate::server::control_server::db::ClientType::Wireguard) => {
                                    crate::protocol::server_message::ClientType::Wireguard as i32
                                }
                                _ => crate::protocol::server_message::ClientType::Vnt as i32,
                            },
                        }
                        })
                        .collect();
                    clients
                } else {
                    Vec::new()
                };
            networks.push(NetworkInfo {
                group_type: self
                    .network_state_provider
                    .get(&network_code)
                    .map(|s| s.group_type() as u32)
                    .unwrap_or(0),
                network_code,
                clients,
            });
        }

        ServerClientInfoResponse { networks }
    }

    pub fn subnet_snapshot(
        &self,
        network_code: &str,
        exclude_ip: Ipv4Addr,
    ) -> (Vec<u8>, Vec<NodeSubnetRoutes>) {
        let mut by_ip = std::collections::BTreeMap::<Ipv4Addr, Vec<ipnet::Ipv4Net>>::new();

        if let Some(state) = self.network_state_provider.get_network_state(network_code) {
            for (ip, subnets) in state.online_advertised_subnets() {
                if ip != exclude_ip {
                    by_ip.entry(ip).or_default().extend(subnets);
                }
            }
        }

        if let Some(ip_map) = self.ip_to_routes.get(network_code) {
            for entry in ip_map.iter() {
                let ip = *entry.key();
                if ip == exclude_ip {
                    continue;
                }
                for route in entry.value() {
                    if route.peer_info.is_connected() {
                        by_ip
                            .entry(ip)
                            .or_default()
                            .extend(route.advertised_subnets.iter().copied());
                    }
                }
            }
        }

        canonical_subnet_snapshot(by_ip)
    }

    async fn ping_peer(&self, peer_info: &Arc<PeerServerInfo>) -> Result<()> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        let ping_msg = ServerMessage {
            payload: Some(Payload::PingReq(ServerPingRequest { timestamp })),
        };
        let data = ping_msg.encode_bytes_mut().freeze();

        peer_info.send(data).await?;
        Ok(())
    }

    /// 返回 (最优peer, 远程总延迟, 本地延迟)，None 表示不可达
    pub fn find_best_route(
        &self,
        network_code: &str,
        target_ip: Ipv4Addr,
    ) -> Option<(Arc<PeerServerInfo>, u32, Option<u32>)> {
        let local_latency = self
            .network_state_provider
            .get_network_state(network_code)
            .and_then(|state| state.get_device_entry_by_ip(target_ip))
            .and_then(|device| device.latency_ms);

        if let Some(ip_map) = self.ip_to_routes.get(network_code)
            && let Some(routes) = ip_map.get(&target_ip)
        {
            let mut best_route: Option<(Arc<PeerServerInfo>, u32)> = None;

            for route in routes.value() {
                if !route.peer_info.can_forward() {
                    continue;
                }

                let total_latency = route.total_latency();

                match &best_route {
                    None => {
                        best_route = Some((route.peer_info.clone(), total_latency));
                    }
                    Some((_, current_best)) => {
                        if total_latency < *current_best {
                            best_route = Some((route.peer_info.clone(), total_latency));
                        }
                    }
                }
            }

            if let Some((peer_info, total_latency)) = best_route {
                return Some((peer_info, total_latency, local_latency));
            }
        }

        None
    }

    pub fn get_peer_servers(&self) -> Vec<Arc<PeerServerInfo>> {
        self.peer_servers.read().clone()
    }

    pub fn tcp_pool_status(&self) -> Vec<(String, Vec<TcpPoolConnectionStatus>, Option<u32>)> {
        self.tcp_pools
            .iter()
            .map(|entry| {
                let pool = entry.value().lock();
                let connections = pool
                    .members
                    .iter()
                    .enumerate()
                    .map(|(slot, member)| {
                        let ready = member
                            .as_ref()
                            .is_some_and(|member| member.peer.tcp_ready_rtt().is_some());
                        let inner = member.as_ref().map(|member| member.peer.inner.read());
                        let connected = inner.as_ref().is_some_and(|inner| inner.connected);
                        TcpPoolConnectionStatus {
                            slot: slot + 1,
                            role: if member.as_ref().is_some_and(|member| member.retiring) {
                                "draining"
                            } else if !connected {
                                "connecting"
                            } else if pool.primary == Some(slot) {
                                "primary"
                            } else if ready {
                                "standby"
                            } else {
                                "probing"
                            },
                            uptime_secs: inner
                                .as_ref()
                                .filter(|_| connected)
                                .and_then(|inner| inner.tcp_connected_at)
                                .map(|since| since.elapsed().as_secs()),
                            rtt_ms: inner
                                .as_ref()
                                .and_then(|inner| inner.tcp_probe)
                                .filter(|(_, observed)| observed.elapsed() < TCP_PROBE_TIMEOUT)
                                .map(|(rtt, _)| rtt),
                        }
                    })
                    .collect();
                let latency = pool.primary.and_then(|slot| {
                    let peer = &pool.members[slot].as_ref()?.peer;
                    peer.can_forward().then(|| peer.get_latency())
                });
                (entry.key().clone(), connections, latency)
            })
            .collect()
    }

    pub fn start_outbound_peer(self: &Arc<Self>, addr: String) {
        self.outbound_tasks
            .entry(addr.clone())
            .or_insert_with(|| self.clone().connect_to_peer(addr));
    }

    pub async fn load_and_start_outbound_peers(self: Arc<Self>) -> Result<()> {
        let records = db::load_all_peer_servers().await?;

        for record in records {
            let peer_addr = record.server_addr.clone();
            log::info!(
                "Starting outbound connection to: {} (source: {:?})",
                peer_addr,
                record.source
            );

            self.start_outbound_peer(peer_addr);
        }

        Ok(())
    }

    pub async fn add_outbound_peer(self: Arc<Self>, server_addr: String) -> Result<()> {
        if self.outbound_tasks.contains_key(&server_addr) {
            bail!("服务器 '{}' 已存在", server_addr);
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        let record = PeerServerRecord {
            server_addr: server_addr.clone(),
            source: PeerServerSource::Manual,
            created_at: now,
        };

        db::save_peer_server(&record).await?;

        self.start_outbound_peer(server_addr.clone());

        log::info!("Added outbound peer: {}", server_addr);
        Ok(())
    }

    pub async fn remove_outbound_peer(self: Arc<Self>, server_addr: &str) -> Result<()> {
        if let Some((_, (handle, stop_tx))) = self.outbound_tasks.remove(server_addr) {
            let _ = stop_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
            log::info!("Stopped connection task for: {}", server_addr);
        }

        let mut to_remove = Vec::new();
        {
            let peers = self.peer_servers.read();
            for peer in peers.iter() {
                if peer.get_addr() == server_addr && peer.is_outbound() {
                    peer.set_disconnected();
                    to_remove.push(peer.clone());
                }
            }
        }

        if !to_remove.is_empty() {
            for peer in &to_remove {
                self.cleanup_all_routes(peer);
            }
            let mut peers = self.peer_servers.write();
            for peer in &to_remove {
                peers.retain(|p| !Arc::ptr_eq(p, peer));
            }
        }

        db::delete_peer_server(server_addr).await?;

        log::info!("Removed outbound peer: {}", server_addr);
        Ok(())
    }

    pub async fn add_peer_server(self: Arc<Self>, server_addr: String) -> Result<()> {
        self.add_outbound_peer(server_addr).await
    }

    pub async fn remove_peer_server(self: Arc<Self>, server_addr: &str) -> Result<()> {
        self.remove_outbound_peer(server_addr).await
    }

    pub fn get_remote_devices(
        &self,
        network_code: &str,
    ) -> Vec<(
        Ipv4Addr,
        String,
        u32,
        Vec<ipnet::Ipv4Net>,
        crate::server::control_server::db::ClientType,
    )> {
        let mut result = Vec::new();

        if let Some(network_routes) = self.ip_to_routes.get(network_code) {
            for entry in network_routes.iter() {
                let ip = *entry.key();
                let routes = entry.value();
                for route in routes {
                    if !route.peer_info.can_forward() {
                        continue;
                    }
                    let server_addr = route.peer_info.get_addr();
                    let total_latency = route.total_latency();
                    result.push((
                        ip,
                        server_addr,
                        total_latency,
                        route.advertised_subnets.clone(),
                        route.client_type,
                    ));
                }
            }
        }

        result
    }

    pub fn remote_client_type(
        &self,
        network_code: &str,
        ip: Ipv4Addr,
    ) -> Option<crate::server::control_server::db::ClientType> {
        self.ip_to_routes
            .get(network_code)?
            .get(&ip)?
            .iter()
            .filter(|route| route.peer_info.is_connected())
            .min_by_key(|route| route.total_latency())
            .map(|route| route.client_type)
    }

    fn remote_address_owned_by(
        &self,
        network_code: &str,
        owner: Ipv4Addr,
        address: Ipv4Addr,
    ) -> bool {
        if owner == address {
            return true;
        }
        let Some(routes) = self.ip_to_routes.get(network_code) else {
            return false;
        };
        routes.get(&owner).is_some_and(|candidates| {
            candidates
                .iter()
                .filter(|route| route.peer_info.is_connected())
                .any(|route| {
                    route
                        .advertised_subnets
                        .iter()
                        .any(|subnet| subnet.contains(&address))
                })
        })
    }

    pub fn remote_advertised_subnets(
        &self,
        network_code: &str,
        ip: Ipv4Addr,
    ) -> Option<Vec<ipnet::Ipv4Net>> {
        self.ip_to_routes
            .get(network_code)?
            .get(&ip)?
            .iter()
            .filter(|route| route.peer_info.is_connected())
            .min_by_key(|route| route.total_latency())
            .map(|route| route.advertised_subnets.clone())
    }

    pub fn remote_online_ips(&self, network_code: &str) -> std::collections::HashSet<Ipv4Addr> {
        self.ip_to_routes
            .get(network_code)
            .map(|routes| {
                routes
                    .iter()
                    .filter(|entry| {
                        entry
                            .value()
                            .iter()
                            .any(|route| route.peer_info.is_connected())
                    })
                    .map(|entry| *entry.key())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// 转发到指定 peer：UDP 模式直接发送原始 UDP（超长自动分片）；QUIC 模式走 datagram + 超长回退 stream
    async fn forward_to_peer(
        &self,
        peer_info: &Arc<PeerServerInfo>,
        network_code: String,
        data: Bytes,
    ) -> bool {
        let forward_msg = ServerMessage {
            payload: Some(Payload::ForwardData(ServerForwardData {
                network_code,
                data: data.to_vec(),
            })),
        };

        let msg_bytes = forward_msg.encode_bytes_mut().freeze();

        {
            let inner = peer_info.inner.read();
            if let Some(tcp_sender) = &inner.tcp_sender {
                if !inner.tcp_active {
                    return false;
                }
                return match tcp_sender.try_send(msg_bytes) {
                    Ok(()) => {
                        log::debug!(
                            "Forwarded data via raw TCP to peer server: {}",
                            peer_info.get_addr()
                        );
                        true
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        log::debug!(
                            "TCP peer send queue full for {}, dropping packet",
                            peer_info.get_addr()
                        );
                        true
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
                };
            }
        }

        if let Some(udp_sender) = peer_info.udp_sender() {
            return match udp_sender.send_payload(UDP_FRAME_DATA, &msg_bytes).await {
                Ok(()) => {
                    log::debug!(
                        "Forwarded data via raw UDP to peer server: {}",
                        peer_info.get_addr()
                    );
                    true
                }
                Err(e) => {
                    log::warn!("Failed to send raw UDP packet to peer: {:?}", e);
                    false
                }
            };
        }

        let datagram_limit = peer_info
            .max_datagram_size()
            .map(|size| size.min(PEER_MAX_DATAGRAM_PAYLOAD))
            .unwrap_or(PEER_MAX_DATAGRAM_PAYLOAD);

        if msg_bytes.len() <= datagram_limit {
            match peer_info.send_datagram_checked(msg_bytes.clone()) {
                Ok(()) => {
                    log::debug!("Forwarded data to peer server: {}", peer_info.get_addr());
                    return true;
                }
                Err(PeerDatagramError::TooLarge) => {
                    log::debug!(
                        "Peer datagram too large ({} bytes) for {}, falling back to stream",
                        msg_bytes.len(),
                        peer_info.get_addr()
                    );
                }
                Err(PeerDatagramError::Other(e)) => {
                    log::warn!("Failed to send datagram to peer: {:?}", e);
                    return false;
                }
            }
        } else {
            log::debug!(
                "Payload {} bytes exceeds peer datagram MTU budget {} for {}, sending via stream",
                msg_bytes.len(),
                datagram_limit,
                peer_info.get_addr()
            );
        }

        if let Err(e) = peer_info.send(msg_bytes).await {
            log::warn!("Failed to send oversized packet via peer stream: {:?}", e);
            false
        } else {
            log::debug!(
                "Forwarded oversized data via stream to peer server: {}",
                peer_info.get_addr()
            );
            true
        }
    }

    /// 找到最优路径并转发，返回 true 表示已转发到远端
    pub async fn forward_with_best_route(
        &self,
        network_code: &str,
        target_ip: Ipv4Addr,
        session_ip: Ipv4Addr,
        data: Bytes,
    ) -> bool {
        if !self.allows_relay(network_code, &data, session_ip) {
            return false;
        }
        let local_has_client =
            if let Some(state) = self.network_state_provider.get_network_state(network_code) {
                state.sender_map().contains_key(&target_ip)
            } else {
                false
            };

        if let Some((peer_info, remote_latency, local_latency)) =
            self.find_best_route(network_code, target_ip)
        {
            let should_forward = if let Some(local_lat) = local_latency {
                if remote_latency < local_lat {
                    log::debug!(
                        "Remote path is faster: local={} ms, remote={} ms, forwarding to {}",
                        local_lat,
                        remote_latency,
                        peer_info.get_addr()
                    );
                    true
                } else {
                    log::debug!(
                        "Local path is faster: local={} ms, remote={} ms, using local",
                        local_lat,
                        remote_latency
                    );
                    false
                }
            } else if local_has_client {
                if remote_latency < DEFAULT_CLIENT_LATENCY_MS {
                    log::debug!(
                        "Remote path may be faster: local={}(default) ms, remote={} ms, forwarding to {}",
                        DEFAULT_CLIENT_LATENCY_MS,
                        remote_latency,
                        peer_info.get_addr()
                    );
                    true
                } else {
                    false
                }
            } else {
                true
            };

            if should_forward {
                log::debug!(
                    "Forwarding to peer server {} for {}, total latency: {} ms",
                    peer_info.get_addr(),
                    target_ip,
                    remote_latency
                );
                return self
                    .forward_to_peer(&peer_info, network_code.to_string(), data)
                    .await;
            }
        }

        false
    }
}

pub(crate) fn canonical_subnet_snapshot(
    mut by_ip: std::collections::BTreeMap<Ipv4Addr, Vec<ipnet::Ipv4Net>>,
) -> (Vec<u8>, Vec<NodeSubnetRoutes>) {
    for subnets in by_ip.values_mut() {
        subnets.sort_by_key(|net| (u32::from(net.network()), net.prefix_len()));
        subnets.dedup();
    }

    let mut filtered = std::collections::BTreeMap::<Ipv4Addr, Vec<ipnet::Ipv4Net>>::new();
    let mut claimed = std::collections::HashSet::<ipnet::Ipv4Net>::new();
    // by_ip is ordered, so an identical CIDR is owned by the smallest node IP.
    // Different (including overlapping) CIDRs are all retained for LPM routing.
    for (ip, subnets) in by_ip {
        for subnet in subnets {
            if claimed.insert(subnet) {
                filtered.entry(ip).or_default().push(subnet);
            }
        }
    }
    let nodes = filtered
        .into_iter()
        .filter_map(|(ip, subnets)| {
            (!subnets.is_empty()).then_some(NodeSubnetRoutes { ip, subnets })
        })
        .collect::<Vec<_>>();

    let mut hasher = Sha256::new();
    hasher.update((nodes.len() as u32).to_be_bytes());
    for node in &nodes {
        hasher.update(node.ip.octets());
        hasher.update((node.subnets.len() as u32).to_be_bytes());
        for subnet in &node.subnets {
            hasher.update(subnet.network().octets());
            hasher.update([subnet.prefix_len()]);
        }
    }
    (hasher.finalize().to_vec(), nodes)
}

fn server_subnet_from_proto(subnet: ServerIpv4Subnet) -> Option<ipnet::Ipv4Net> {
    let prefix_len = u8::try_from(subnet.prefix_len).ok()?;
    ipnet::Ipv4Net::new(Ipv4Addr::from(subnet.network), prefix_len)
        .ok()
        .map(|net| net.trunc())
}

fn server_subnet_to_proto(subnet: ipnet::Ipv4Net) -> ServerIpv4Subnet {
    ServerIpv4Subnet {
        network: subnet.network().into(),
        prefix_len: subnet.prefix_len().into(),
    }
}

impl Clone for PeerServerManager {
    fn clone(&self) -> Self {
        Self {
            token_hash: self.token_hash.clone(),
            transport_mode: self.transport_mode,
            relay_allowlist: self.relay_allowlist.clone(),
            network_state_provider: self.network_state_provider.clone(),
            peer_servers: self.peer_servers.clone(),
            ip_to_routes: self.ip_to_routes.clone(),
            outbound_tasks: self.outbound_tasks.clone(),
            tcp_pools: self.tcp_pools.clone(),
        }
    }
}

// 自签名证书，跳过验证
#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::{
        IpRouteInfo, PEER_MAX_DATAGRAM_PAYLOAD, PeerServerInfo, PeerServerManager,
        SkipServerVerification, build_peer_transport_config, canonical_subnet_snapshot,
        extract_peer_server_name, resolve_peer_addr,
    };
    use crate::protocol::ProtoToBytesMut;
    use crate::protocol::control_message::{RegRequestMsg, RegistrationMode};
    use crate::protocol::ip_packet_protocol::{HEAD_LENGTH, MsgType, NetPacket};
    use crate::protocol::server_message::{
        Payload, ServerAuthRequest, ServerForwardData, ServerMessage,
    };
    use crate::server::network_state_provider::NetworkState;
    use crate::server::network_state_provider::NetworkStateProvider;
    use bytes::BytesMut;
    use dashmap::DashMap;
    use futures::{SinkExt, StreamExt};
    use ipnet::Ipv4Net;
    use quinn::crypto::rustls::QuicClientConfig;
    use quinn::{ClientConfig, Endpoint};
    use rustls::pki_types::PrivateKeyDer;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};

    fn manager() -> PeerServerManager {
        PeerServerManager::new(
            "test-token".to_string(),
            NetworkStateProvider::new(Arc::new(DashMap::new())),
        )
    }

    #[test]
    fn relay_allowlist_checks_source_and_destination_in_the_same_rule() {
        let client: Ipv4Addr = "10.26.0.10".parse().unwrap();
        let other_client: Ipv4Addr = "10.26.0.11".parse().unwrap();
        let mut data = vec![0; HEAD_LENGTH + 20];
        let mut packet = NetPacket::new(&mut data).unwrap();
        packet.set_src_id(client.into());
        packet.set_dest_id(u32::from(Ipv4Addr::new(10, 26, 0, 20)));
        packet.set_msg_type(MsgType::Turn);

        let open = manager();
        let filtered = manager()
            .with_relay_allowlist(vec![
                super::PeerRelayRule {
                    network_code: "office".into(),
                    source: "10.26.0.10/32".parse().unwrap(),
                    destination: "10.26.0.20/32".parse().unwrap(),
                },
                super::PeerRelayRule {
                    network_code: "office".into(),
                    source: "192.168.10.0/24".parse().unwrap(),
                    destination: "192.168.20.0/24".parse().unwrap(),
                },
                super::PeerRelayRule {
                    network_code: "lab".into(),
                    source: "10.26.0.10/32".parse().unwrap(),
                    destination: "192.168.20.42/32".parse().unwrap(),
                },
            ])
            .clone();
        assert!(open.allows_relay("office", &data, other_client));
        assert!(filtered.allows_relay("other", &data, other_client));
        assert!(filtered.allows_relay("office", &data, client));
        assert!(!filtered.allows_relay("office", &data, other_client));

        let mut packet = NetPacket::new(&mut data).unwrap();
        packet.set_dest_id(u32::from(Ipv4Addr::new(192, 168, 20, 42)));
        assert!(!filtered.allows_relay("office", &data, client));
        assert!(filtered.allows_relay("lab", &data, client));

        let mut packet = NetPacket::new(&mut data).unwrap();
        packet.set_src_id(other_client.into());
        assert!(!filtered.allows_relay("office", &data, other_client));

        for kind in [MsgType::Ikev2Relay, MsgType::WireGuardRelay] {
            let mut packet = NetPacket::new(&mut data).unwrap();
            packet.set_msg_type(kind);
            let mut ipv4 = pnet_packet::ipv4::MutableIpv4Packet::new(packet.payload_mut()).unwrap();
            ipv4.set_version(4);
            ipv4.set_header_length(5);
            ipv4.set_total_length(20);
            ipv4.set_source("192.168.10.42".parse().unwrap());
            ipv4.set_destination("192.168.20.42".parse().unwrap());
            assert!(filtered.allows_relay("office", &data, other_client));

            let mut packet = NetPacket::new(&mut data).unwrap();
            let mut ipv4 = pnet_packet::ipv4::MutableIpv4Packet::new(packet.payload_mut()).unwrap();
            ipv4.set_destination("10.26.0.20".parse().unwrap());
            assert!(!filtered.allows_relay("office", &data, other_client));
        }
        filtered.clone().set_relay_allowlist(Vec::new());
        assert!(filtered.allows_relay("office", &data, other_client));
    }

    #[test]
    fn subnet_snapshot_keeps_overlaps_and_assigns_duplicates_to_smallest_ip() {
        let mut by_ip = std::collections::BTreeMap::new();
        by_ip.insert(
            "10.26.0.2".parse().unwrap(),
            vec![
                "192.168.0.0/24".parse().unwrap(),
                "172.16.0.0/24".parse().unwrap(),
            ],
        );
        by_ip.insert(
            "10.26.0.3".parse().unwrap(),
            vec![
                "192.168.0.0/25".parse().unwrap(),
                "172.16.0.0/24".parse().unwrap(),
            ],
        );
        let (hash, nodes) = canonical_subnet_snapshot(by_ip);
        assert_eq!(hash.len(), 32);
        assert_eq!(nodes.len(), 2);
        assert_eq!(
            nodes[0].ip,
            "10.26.0.2".parse::<std::net::Ipv4Addr>().unwrap()
        );
        assert_eq!(
            nodes[0].subnets,
            vec![
                "172.16.0.0/24".parse().unwrap(),
                "192.168.0.0/24".parse().unwrap(),
            ]
        );
        assert_eq!(nodes[1].subnets, vec!["192.168.0.0/25".parse().unwrap()]);
    }

    #[test]
    fn cleanup_all_routes_removes_only_target_peer() {
        let manager = manager();
        let removed_peer = Arc::new(PeerServerInfo::new("peer-a".to_string(), true));
        let retained_peer = Arc::new(PeerServerInfo::new("peer-b".to_string(), true));
        let ip = Ipv4Addr::new(10, 0, 0, 2);
        let routes = Arc::new(DashMap::new());
        routes.insert(
            ip,
            vec![
                IpRouteInfo {
                    identity: None,
                    peer_info: removed_peer.clone(),
                    client_latency_ms: 10,
                    advertised_subnets: Vec::new(),
                    client_type: crate::server::control_server::db::ClientType::Vnt,
                },
                IpRouteInfo {
                    identity: None,
                    peer_info: retained_peer.clone(),
                    client_latency_ms: 20,
                    advertised_subnets: Vec::new(),
                    client_type: crate::server::control_server::db::ClientType::Vnt,
                },
            ],
        );
        manager.ip_to_routes.insert("net-a".to_string(), routes);

        manager.cleanup_all_routes(&removed_peer);

        let network_routes = manager.ip_to_routes.get("net-a").expect("network routes");
        let ip_routes = network_routes.get(&ip).expect("ip routes");
        assert_eq!(ip_routes.len(), 1);
        assert!(Arc::ptr_eq(&ip_routes[0].peer_info, &retained_peer));
    }

    #[test]
    fn cleanup_all_routes_removes_empty_network_maps() {
        let manager = manager();
        let removed_peer = Arc::new(PeerServerInfo::new("peer-a".to_string(), true));
        let routes = Arc::new(DashMap::new());
        routes.insert(
            Ipv4Addr::new(10, 0, 0, 2),
            vec![IpRouteInfo {
                identity: None,
                peer_info: removed_peer.clone(),
                client_latency_ms: 10,
                advertised_subnets: Vec::new(),
                client_type: crate::server::control_server::db::ClientType::Vnt,
            }],
        );
        manager.ip_to_routes.insert("net-a".to_string(), routes);

        manager.cleanup_all_routes(&removed_peer);

        assert!(!manager.ip_to_routes.contains_key("net-a"));
    }

    #[tokio::test]
    async fn quic_datagram_is_delivered_to_local_client() {
        let manager = Arc::new(manager());
        let net = "10.30.0.0/24".parse::<Ipv4Net>().unwrap();
        let gateway = Ipv4Addr::new(10, 30, 0, 1);
        let target_ip = Ipv4Addr::new(10, 30, 0, 2);
        let state = Arc::new(
            NetworkState::new_from_db("net-a".to_string(), net, gateway, Duration::from_secs(60))
                .await,
        );
        let (client_tx, mut client_rx) = tokio::sync::mpsc::channel(4);
        state
            .allocate_ip_and_get_entry(
                RegRequestMsg {
                    client_type: crate::protocol::control_message::ClientType::Vnt,
                    network_code: "net-a".to_string(),
                    device_id: "device-a".to_string(),
                    ip: Some(target_ip),
                    name: "device-a".to_string(),
                    version: "1".to_string(),
                    key_sign: None,
                    ip_variable: false,
                    server_id: 0,
                    registration_mode: RegistrationMode::Normal,
                    advertised_subnets: Vec::new(),
                    allow_ikev2: false,
                    allow_wireguard: false,
                    subscription: None,
                    client_instance_id: Vec::new(),
                },
                1,
                client_tx,
            )
            .unwrap();
        manager
            .network_state_provider
            .insert("net-a".to_string(), state);

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = probe.local_addr().unwrap();
        drop(probe);
        manager
            .clone()
            .start_server(server_addr, vec![cert], key)
            .await
            .unwrap();

        let client_crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
            .with_no_client_auth();
        let client_config =
            ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto).unwrap()));
        let mut endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(client_config);
        let connection = endpoint
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (send_stream, recv_stream) = connection.open_bi().await.unwrap();
        let mut framed_write = FramedWrite::new(send_stream, LengthDelimitedCodec::new());
        let mut framed_read = FramedRead::new(recv_stream, LengthDelimitedCodec::new());

        let auth = ServerMessage {
            payload: Some(Payload::AuthReq(ServerAuthRequest {
                token_hash: manager.token_hash.clone(),
                tcp_standby: false,
            })),
        };
        framed_write
            .send(auth.encode_bytes_mut().freeze())
            .await
            .unwrap();
        let _auth_response = tokio::time::timeout(Duration::from_secs(2), framed_read.next())
            .await
            .unwrap()
            .expect("auth response")
            .unwrap();

        let mut packet_bytes = BytesMut::zeroed(HEAD_LENGTH);
        let mut packet = NetPacket::new(&mut packet_bytes).unwrap();
        packet.set_msg_type(MsgType::Turn);
        packet.set_ttl(2);
        packet.set_src_id(u32::from(Ipv4Addr::new(10, 30, 0, 3)));
        packet.set_dest_id(u32::from(target_ip));
        let forwarded_packet = packet_bytes.freeze();
        let forward = ServerMessage {
            payload: Some(Payload::ForwardData(ServerForwardData {
                network_code: "net-a".to_string(),
                data: forwarded_packet.to_vec(),
            })),
        };
        connection
            .send_datagram(forward.encode_bytes_mut().freeze())
            .unwrap();

        let received = tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
            .await
            .unwrap()
            .expect("forwarded packet");
        assert_eq!(received, forwarded_packet);

        connection.close(0u32.into(), b"test complete");
        endpoint.close(0u32.into(), b"test complete");
    }

    #[tokio::test]
    async fn peer_client_sync_preserves_ikev2_client_type() {
        let manager = manager();
        let peer = Arc::new(PeerServerInfo::new("127.0.0.1:40000".to_string(), true));
        let mut network_codes = std::collections::HashSet::new();
        let ip = Ipv4Addr::new(10, 44, 0, 9);
        manager
            .handle_client_info_response(
                &peer,
                &mut network_codes,
                crate::protocol::server_message::ServerClientInfoResponse {
                    networks: vec![crate::protocol::server_message::NetworkInfo {
                        group_type: 0,
                        network_code: "ike-peer".to_string(),
                        clients: vec![crate::protocol::server_message::ClientLatencyInfo {
                            device_id: String::new(),
                            name: String::new(),
                            version: String::new(),
                            key_sign: None,
                            ip: ip.into(),
                            latency_ms: 10,
                            advertised_subnets: Vec::new(),
                            client_type: crate::protocol::server_message::ClientType::Ikev2 as i32,
                        }],
                    }],
                },
            )
            .await;
        let routes = manager.ip_to_routes.get("ike-peer").unwrap();
        let route = routes.get(&ip).unwrap();
        assert_eq!(
            route[0].client_type,
            crate::server::control_server::db::ClientType::Ikev2
        );
    }
    #[tokio::test]
    async fn remote_peer_inventory_preserves_identity_and_group_purpose() {
        let manager = manager();
        let state = Arc::new(
            NetworkState::new_from_db(
                "remote-peer".into(),
                "10.234.29.0/24".parse().unwrap(),
                "10.234.29.1".parse().unwrap(),
                Duration::from_secs(3600),
            )
            .await,
        );
        state.set_group_type(crate::server::control_server::db::GroupType::RemoteDesktop);
        manager
            .network_state_provider
            .insert("remote-peer".into(), state);
        let peer = Arc::new(PeerServerInfo::new("127.0.0.1:40001".into(), true));
        peer.inner.write().connected = true;
        let mut networks = std::collections::HashSet::new();
        let snapshot = |kind| crate::protocol::server_message::ServerClientInfoResponse {
            networks: vec![crate::protocol::server_message::NetworkInfo {
                group_type: kind,
                network_code: "remote-peer".into(),
                clients: vec![crate::protocol::server_message::ClientLatencyInfo {
                    device_id: "remote-host".into(),
                    name: "Remote Host".into(),
                    version: "test".into(),
                    key_sign: Some("key-sign".into()),
                    ip: 1001,
                    latency_ms: 10,
                    advertised_subnets: Vec::new(),
                    client_type: crate::protocol::server_message::ClientType::RemoteDesktop as i32,
                }],
            }],
        };
        manager
            .handle_client_info_response(&peer, &mut networks, snapshot(0))
            .await;
        assert!(manager.remote_client_infos("remote-peer").is_empty());
        manager
            .handle_client_info_response(&peer, &mut networks, snapshot(1))
            .await;
        let devices = manager.remote_client_infos("remote-peer");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id, "remote-host");
        assert_eq!(devices[0].name, "Remote Host");
        assert_eq!(devices[0].client_type, 3);
        assert_eq!(
            manager.remote_client_type("remote-peer", Ipv4Addr::from(1001)),
            Some(crate::server::control_server::db::ClientType::RemoteDesktop)
        );
        let service = crate::server::control_server::service::ControlService::new(
            "10.26.0.0/24".parse().unwrap(),
            Default::default(),
            Default::default(),
            Duration::ZERO,
        )
        .await
        .unwrap();
        service.set_peer_manager(Arc::new(manager));
        let request = |device: &str, id: &str| RegRequestMsg {
            client_type: crate::protocol::control_message::ClientType::RemoteDesktop,
            network_code: "remote-peer".into(),
            device_id: device.into(),
            ip: Some(
                id.parse::<crate::connection_id::ConnectionId>()
                    .unwrap()
                    .transport_key(),
            ),
            name: device.into(),
            version: "test".into(),
            key_sign: None,
            ip_variable: true,
            server_id: 0,
            registration_mode: RegistrationMode::Normal,
            advertised_subnets: Vec::new(),
            allow_ikev2: false,
            allow_wireguard: false,
            subscription: None,
            client_instance_id: Vec::new(),
        };
        let (tx, _rx) = tokio::sync::mpsc::channel(128);
        assert!(
            service
                .register(request("intruder", "001"), tx.clone())
                .await
                .is_err()
        );
        let same = service
            .register(request("remote-host", "001"), tx.clone())
            .await
            .unwrap();
        let distinct = service
            .register(request("distinct", "0001"), tx)
            .await
            .unwrap();
        assert_ne!(same.ip, distinct.ip);
    }

    #[test]
    fn peer_transport_config_and_server_name_extraction_work() {
        assert!(build_peer_transport_config().is_ok());
        assert_eq!(extract_peer_server_name("sing-box:29873"), "sing-box");
        assert_eq!(
            extract_peer_server_name("yc.example.com:29873"),
            "yc.example.com"
        );
        assert_eq!(extract_peer_server_name("127.0.0.1:29873"), "localhost");
        assert_eq!(extract_peer_server_name("[::1]:29873"), "localhost");
    }

    #[tokio::test]
    async fn resolve_peer_addr_supports_ip_and_hostname() {
        let ip_resolved = resolve_peer_addr("127.0.0.1:29873").await.unwrap();
        assert_eq!(ip_resolved, "127.0.0.1:29873".parse().unwrap());

        let host_resolved = resolve_peer_addr("localhost:29873").await.unwrap();
        assert_eq!(host_resolved.port(), 29873);
        assert!(host_resolved.ip().is_loopback());
    }

    #[tokio::test]
    async fn forward_to_peer_delivers_small_and_oversized_packets_via_hostname() {
        let server_manager = Arc::new(manager());
        let client_manager = Arc::new(manager());

        let net = "10.31.0.0/24".parse::<Ipv4Net>().unwrap();
        let gateway = Ipv4Addr::new(10, 31, 0, 1);
        let target_ip = Ipv4Addr::new(10, 31, 0, 2);
        let state = Arc::new(
            NetworkState::new_from_db("net-mtu".to_string(), net, gateway, Duration::from_secs(60))
                .await,
        );
        let (client_tx, mut client_rx) = tokio::sync::mpsc::channel(8);
        state
            .allocate_ip_and_get_entry(
                RegRequestMsg {
                    client_type: crate::protocol::control_message::ClientType::Vnt,
                    network_code: "net-mtu".to_string(),
                    device_id: "device-mtu".to_string(),
                    ip: Some(target_ip),
                    name: "device-mtu".to_string(),
                    version: "1".to_string(),
                    key_sign: None,
                    ip_variable: false,
                    server_id: 0,
                    registration_mode: RegistrationMode::Normal,
                    advertised_subnets: Vec::new(),
                    allow_ikev2: false,
                    allow_wireguard: false,
                    subscription: None,
                    client_instance_id: Vec::new(),
                },
                1,
                client_tx,
            )
            .unwrap();
        server_manager
            .network_state_provider
            .insert("net-mtu".to_string(), state);

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).unwrap();
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_port = probe.local_addr().unwrap().port();
        drop(probe);
        server_manager
            .clone()
            .start_server(
                format!("127.0.0.1:{server_port}").parse().unwrap(),
                vec![cert],
                key,
            )
            .await
            .unwrap();

        let (_handle, stop_tx) = client_manager
            .clone()
            .connect_to_peer(format!("localhost:{server_port}"));

        let peer = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(peer) = client_manager
                    .get_peer_servers()
                    .into_iter()
                    .find(|p| p.is_connected())
                {
                    return peer;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("peer connected via hostname");

        // 1. Small packet within datagram MTU budget
        let mut small_bytes = BytesMut::zeroed(HEAD_LENGTH + 64);
        {
            let mut packet = NetPacket::new(&mut small_bytes).unwrap();
            packet.set_msg_type(MsgType::Turn);
            packet.set_ttl(2);
            packet.set_src_id(u32::from(Ipv4Addr::new(10, 31, 0, 3)));
            packet.set_dest_id(u32::from(target_ip));
        }
        let small_packet = small_bytes.freeze();
        assert!(
            client_manager
                .forward_to_peer(&peer, "net-mtu".to_string(), small_packet.clone())
                .await
        );
        let received_small = tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
            .await
            .unwrap()
            .expect("small packet received");
        assert_eq!(received_small, small_packet);

        // 2. Oversized packet (> PEER_MAX_DATAGRAM_PAYLOAD) falls back to QUIC stream without drop
        let mut large_bytes = BytesMut::zeroed(PEER_MAX_DATAGRAM_PAYLOAD + 250);
        {
            let mut packet = NetPacket::new(&mut large_bytes).unwrap();
            packet.set_msg_type(MsgType::Turn);
            packet.set_ttl(2);
            packet.set_src_id(u32::from(Ipv4Addr::new(10, 31, 0, 3)));
            packet.set_dest_id(u32::from(target_ip));
        }
        let large_packet = large_bytes.freeze();
        assert!(
            client_manager
                .forward_to_peer(&peer, "net-mtu".to_string(), large_packet.clone())
                .await
        );
        let received_large = tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
            .await
            .unwrap()
            .expect("oversized packet received via stream fallback");
        assert_eq!(received_large, large_packet);

        let _ = stop_tx.send(());
    }

    #[tokio::test]
    async fn udp_peer_delivers_small_and_fragmented_packets_and_rejects_bad_token() {
        let server_provider = NetworkStateProvider::new(Arc::new(DashMap::new()));
        let net = "10.32.0.0/24".parse::<Ipv4Net>().unwrap();
        let gateway = Ipv4Addr::new(10, 32, 0, 1);
        let target_ip = Ipv4Addr::new(10, 32, 0, 2);
        let state = Arc::new(
            NetworkState::new_from_db("net-udp".to_string(), net, gateway, Duration::from_secs(60))
                .await,
        );
        let (client_tx, mut client_rx) = tokio::sync::mpsc::channel(8);
        state
            .allocate_ip_and_get_entry(
                RegRequestMsg {
                    client_type: crate::protocol::control_message::ClientType::Vnt,
                    network_code: "net-udp".to_string(),
                    device_id: "device-udp".to_string(),
                    ip: Some(target_ip),
                    name: "device-udp".to_string(),
                    version: "1".to_string(),
                    key_sign: None,
                    ip_variable: false,
                    server_id: 0,
                    registration_mode: RegistrationMode::Normal,
                    advertised_subnets: Vec::new(),
                    allow_wireguard: false,
                    allow_ikev2: false,
                    subscription: None,
                    client_instance_id: Vec::new(),
                },
                1,
                client_tx,
            )
            .unwrap();
        server_provider.insert("net-udp".to_string(), state);

        let server_manager = Arc::new(PeerServerManager::new_with_transport(
            "udp-secret".to_string(),
            server_provider,
            crate::utils::config::PeerTransportMode::Udp,
        ));
        let server_addr = server_manager
            .clone()
            .start_udp_server_inner("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        // 1. Bad token must be rejected
        let bad_client = Arc::new(PeerServerManager::new_with_transport(
            "wrong-secret".to_string(),
            NetworkStateProvider::new(Arc::new(DashMap::new())),
            crate::utils::config::PeerTransportMode::Udp,
        ));
        let err = bad_client
            .connect_to_peer_once(format!("127.0.0.1:{}", server_addr.port()))
            .await
            .expect_err("bad UDP token should fail auth");
        assert!(err.to_string().contains("auth failed"));

        // 2. Valid token connects via hostname and delivers both single-frame and fragmented packets
        let client_provider = NetworkStateProvider::new(Arc::new(DashMap::new()));
        let client_state = Arc::new(
            NetworkState::new_from_db("net-udp".to_string(), net, gateway, Duration::from_secs(60))
                .await,
        );
        client_provider.insert("net-udp".to_string(), client_state);
        let client_manager = Arc::new(PeerServerManager::new_with_transport(
            "udp-secret".to_string(),
            client_provider,
            crate::utils::config::PeerTransportMode::Udp,
        ));
        let (_handle, stop_tx) = client_manager
            .clone()
            .connect_to_peer(format!("localhost:{}", server_addr.port()));

        let peer = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(peer) = client_manager
                    .get_peer_servers()
                    .into_iter()
                    .find(|p| p.is_connected())
                {
                    return peer;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("UDP peer connected via hostname");

        // Small single-frame packet
        let mut small_bytes = BytesMut::zeroed(HEAD_LENGTH + 128);
        {
            let mut packet = NetPacket::new(&mut small_bytes).unwrap();
            packet.set_msg_type(MsgType::Turn);
            packet.set_ttl(2);
            packet.set_src_id(u32::from(Ipv4Addr::new(10, 32, 0, 3)));
            packet.set_dest_id(u32::from(target_ip));
        }
        let small_packet = small_bytes.freeze();
        assert!(
            client_manager
                .forward_to_peer(&peer, "net-udp".to_string(), small_packet.clone())
                .await
        );
        let received_small = tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
            .await
            .unwrap()
            .expect("small UDP packet received");
        assert_eq!(received_small, small_packet);

        // Oversized fragmented packet (> UDP_PEER_MAX_SINGLE_PAYLOAD)
        let mut large_bytes = BytesMut::zeroed(super::UDP_PEER_MAX_SINGLE_PAYLOAD + 1500);
        {
            let mut packet = NetPacket::new(&mut large_bytes).unwrap();
            packet.set_msg_type(MsgType::Turn);
            packet.set_ttl(2);
            packet.set_src_id(u32::from(Ipv4Addr::new(10, 32, 0, 3)));
            packet.set_dest_id(u32::from(target_ip));
        }
        let large_packet = large_bytes.freeze();
        assert!(
            client_manager
                .forward_to_peer(&peer, "net-udp".to_string(), large_packet.clone())
                .await
        );
        let received_large = tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
            .await
            .unwrap()
            .expect("fragmented UDP packet reassembled and received");
        assert_eq!(received_large, large_packet);

        // Verify peer route sync also works over raw UDP
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if client_manager
                    .find_best_route("net-udp", target_ip)
                    .is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("UDP peer synced remote client routes");

        let _ = stop_tx.send(());
    }

    #[tokio::test]
    async fn tcp_peer_delivers_packets_and_rejects_bad_token() {
        let server_provider = NetworkStateProvider::new(Arc::new(DashMap::new()));
        let net = "10.33.0.0/24".parse::<Ipv4Net>().unwrap();
        let gateway = Ipv4Addr::new(10, 33, 0, 1);
        let target_ip = Ipv4Addr::new(10, 33, 0, 2);
        let state = Arc::new(
            NetworkState::new_from_db("net-tcp".to_string(), net, gateway, Duration::from_secs(60))
                .await,
        );
        let (client_tx, mut client_rx) = tokio::sync::mpsc::channel(8);
        state
            .allocate_ip_and_get_entry(
                RegRequestMsg {
                    client_type: crate::protocol::control_message::ClientType::Vnt,
                    network_code: "net-tcp".to_string(),
                    device_id: "device-tcp".to_string(),
                    ip: Some(target_ip),
                    name: "device-tcp".to_string(),
                    version: "1".to_string(),
                    key_sign: None,
                    ip_variable: false,
                    server_id: 0,
                    registration_mode: RegistrationMode::Normal,
                    advertised_subnets: Vec::new(),
                    allow_wireguard: false,
                    allow_ikev2: false,
                    subscription: None,
                    client_instance_id: Vec::new(),
                },
                1,
                client_tx,
            )
            .unwrap();
        server_provider.insert("net-tcp".to_string(), state);

        let server_manager = Arc::new(PeerServerManager::new_with_transport(
            "tcp-secret".to_string(),
            server_provider,
            crate::utils::config::PeerTransportMode::Tcp,
        ));
        let server_addr = server_manager
            .clone()
            .start_tcp_server_inner("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let bad_client = Arc::new(PeerServerManager::new_with_transport(
            "wrong-secret".to_string(),
            NetworkStateProvider::new(Arc::new(DashMap::new())),
            crate::utils::config::PeerTransportMode::Tcp,
        ));
        let err = bad_client
            .connect_to_peer_once_tcp(
                &format!("127.0.0.1:{}", server_addr.port()),
                Arc::new(PeerServerInfo::new("auth-test".into(), true)),
            )
            .await
            .expect_err("bad TCP token should fail auth");
        assert!(err.to_string().contains("auth failed"));

        let client_provider = NetworkStateProvider::new(Arc::new(DashMap::new()));
        let client_state = Arc::new(
            NetworkState::new_from_db("net-tcp".to_string(), net, gateway, Duration::from_secs(60))
                .await,
        );
        client_provider.insert("net-tcp".to_string(), client_state);
        let client_manager = Arc::new(PeerServerManager::new_with_transport(
            "tcp-secret".to_string(),
            client_provider,
            crate::utils::config::PeerTransportMode::Tcp,
        ));
        let (handle, stop_tx) = client_manager
            .clone()
            .connect_to_peer(format!("localhost:{}", server_addr.port()));

        let peer = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(peer) = client_manager
                    .get_peer_servers()
                    .into_iter()
                    .find(|p| p.can_forward())
                {
                    return peer;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("TCP peer connected via hostname");

        let mut payload_bytes = BytesMut::zeroed(HEAD_LENGTH + 1340);
        {
            let mut packet = NetPacket::new(&mut payload_bytes).unwrap();
            packet.set_msg_type(MsgType::Turn);
            packet.set_ttl(2);
            packet.set_src_id(u32::from(Ipv4Addr::new(10, 33, 0, 3)));
            packet.set_dest_id(u32::from(target_ip));
        }
        let packet = payload_bytes.freeze();
        assert!(
            client_manager
                .forward_to_peer(&peer, "net-tcp".to_string(), packet.clone())
                .await
        );
        let received = tokio::time::timeout(Duration::from_secs(2), client_rx.recv())
            .await
            .unwrap()
            .expect("TCP peer packet received");
        assert_eq!(received, packet);

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if client_manager
                    .find_best_route("net-tcp", target_ip)
                    .is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("TCP peer synced remote client routes");

        let pool = client_manager
            .tcp_pools
            .get(&peer.get_addr())
            .unwrap()
            .value()
            .clone();
        let (original, standby, standby_slot) =
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    {
                        let pool = pool.lock();
                        if let Some(primary) = pool.primary
                            && pool.members.iter().all(|member| {
                                member
                                    .as_ref()
                                    .is_some_and(|member| member.peer.tcp_ready_rtt().is_some())
                            })
                        {
                            let standby = (primary + 1) % super::TCP_POOL_SIZE;
                            break (
                                primary,
                                pool.members[standby].as_ref().unwrap().peer.clone(),
                                standby,
                            );
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("all TCP slots became ready");

        let set_rtts = |primary_rtt, standby_rtt| {
            let state = pool.lock();
            for (slot, member) in state.members.iter().enumerate() {
                let rtt = if slot == original {
                    primary_rtt
                } else if slot == standby_slot {
                    standby_rtt
                } else {
                    primary_rtt
                };
                member.as_ref().unwrap().peer.inner.write().tcp_probe =
                    Some((rtt, std::time::Instant::now()));
            }
        };
        set_rtts(159, 100);
        client_manager.select_tcp_primary(&pool);
        assert_eq!(pool.lock().primary, Some(original));
        set_rtts(160, 100);
        client_manager.select_tcp_primary(&pool);
        assert_eq!(pool.lock().primary, Some(standby_slot));
        assert!(Arc::ptr_eq(
            &client_manager
                .find_best_route("net-tcp", target_ip)
                .unwrap()
                .0,
            &standby
        ));
        let retired = pool.lock().members[original].as_ref().unwrap().peer.clone();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let (_, links, _) = client_manager.tcp_pool_status().pop().unwrap();
                if !retired.is_connected()
                    && links
                        .iter()
                        .all(|link| matches!(link.role, "primary" | "standby"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("old primary closed and the pool returned to three ready slots");

        let _ = stop_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
        assert!(client_manager.get_peer_servers().is_empty());
        assert!(client_manager.tcp_pool_status().is_empty());
    }

    #[test]
    fn smooth_tcp_rtt_damps_single_spike_and_tracks_sustained_shift() {
        let mut rtt = super::smooth_tcp_rtt(None, 100);
        assert_eq!(rtt, 100);

        // A single +100ms spike should not cross the 60ms switch threshold.
        let spiked = super::smooth_tcp_rtt(Some(rtt), 200);
        assert_eq!(spiked, 125);
        assert!(spiked - 100 < super::TCP_SWITCH_RTT_MS);

        // Sustained +100ms degradation converges past the 60ms threshold.
        for _ in 0..4 {
            rtt = super::smooth_tcp_rtt(Some(rtt), 200);
        }
        assert!(rtt - 100 >= super::TCP_SWITCH_RTT_MS);
    }
}
