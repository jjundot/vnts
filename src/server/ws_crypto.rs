use anyhow::{Context, bail, ensure};
use bytes::{BufMut, Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::digest::{Context as DigestContext, SHA256};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::SignatureScheme;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::SigningKey;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::{WebSocketStream, accept_hdr_async_with_config};
use tungstenite::Message;
use tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tungstenite::http::StatusCode;
use tungstenite::protocol::WebSocketConfig as TungsteniteWebSocketConfig;

#[allow(dead_code)]
pub const DEFAULT_WS_PATH: &str = "/speed/doAnalsLoad.do";
pub const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_WS_MESSAGE_SIZE: usize = 1024 * 1024;
pub const MAX_WS_FRAME_SIZE: usize = 1024 * 1024;
pub const MAX_WS_WRITE_BUFFER_SIZE: usize = 2 * 1024 * 1024;
pub const MAX_CONCURRENT_CONNECTIONS: usize = 4096;
pub const MAX_CONCURRENT_WS_HANDSHAKES: usize = 256;

const MAX_HTTP_UPGRADE_HEADER_LEN: usize = 8 * 1024;
const DISGUISED_NOT_FOUND_BODY: &str = "<html>\r\n\
<head><title>404 Not Found</title></head>\r\n\
<body>\r\n\
<center><h1>404 Not Found</h1></center>\r\n\
<hr><center>nginx</center>\r\n\
</body>\r\n\
</html>\r\n";

pub fn ws_protocol_config() -> TungsteniteWebSocketConfig {
    let mut config = TungsteniteWebSocketConfig::default();
    config.max_message_size = Some(MAX_WS_MESSAGE_SIZE);
    config.max_frame_size = Some(MAX_WS_FRAME_SIZE);
    config.max_write_buffer_size = MAX_WS_WRITE_BUFFER_SIZE;
    config
}

const PROTOCOL_VERSION: u8 = 0x01;
const TRANSCRIPT_LABEL: &[u8] = b"vnt-ws-aead-v1";
const SERVER_VERIFY_LABEL: &[u8] = b"vnt-ws-server-verify-v1";
const INFO_C2S_KEY: &[u8] = b"vnt-ws-c2s-key";
const INFO_S2C_KEY: &[u8] = b"vnt-ws-s2c-key";
const INFO_C2S_IV: &[u8] = b"vnt-ws-c2s-iv";
const INFO_S2C_IV: &[u8] = b"vnt-ws-s2c-iv";
const MAX_HANDSHAKE_FRAME_LEN: usize = 64 * 1024;
const MAX_OFFERED_SCHEMES: usize = 64;
const AEAD_TAG_LEN: usize = 16;

struct HkdfLen(usize);

impl KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

#[derive(Clone)]
pub struct WsServerCrypto {
    certs: Arc<Vec<CertificateDer<'static>>>,
    signing_key: Arc<dyn SigningKey>,
}

impl WsServerCrypto {
    pub fn new(
        certs: Vec<CertificateDer<'static>>,
        key: &PrivateKeyDer<'static>,
    ) -> anyhow::Result<Self> {
        ensure!(!certs.is_empty(), "TLS certificate chain is empty");
        let signing_key = rustls::crypto::ring::sign::any_supported_type(key)
            .map_err(|error| anyhow::anyhow!("unsupported server signing key: {error}"))?;
        Ok(Self {
            certs: Arc::new(certs),
            signing_key,
        })
    }
}

const SEND_SCRATCH_SLAB_CAP: usize = 16 * 1024;

pub struct FrameCipher {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
    scratch: BytesMut,
}

impl FrameCipher {
    fn new(raw_key: &[u8; 32], iv: [u8; 12], initial_seq: u64) -> anyhow::Result<Self> {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, raw_key)
            .map_err(|_| anyhow::anyhow!("failed to initialize ChaCha20-Poly1305 key"))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq: initial_seq,
            scratch: BytesMut::new(),
        })
    }

    fn seal_with_aad(&self, seq: u64, aad: &[u8], plaintext: &[u8]) -> anyhow::Result<Bytes> {
        let mut out = BytesMut::with_capacity(plaintext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(plaintext);
        let tag = self
            .key
            .seal_in_place_separate_tag(make_nonce(&self.iv, seq), Aad::from(aad), &mut out)
            .map_err(|_| anyhow::anyhow!("ws frame encryption failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(out.freeze())
    }

    fn open_with_aad(&self, seq: u64, aad: &[u8], ciphertext: &[u8]) -> anyhow::Result<Bytes> {
        ensure!(
            ciphertext.len() >= AEAD_TAG_LEN,
            "encrypted ws frame too short"
        );
        let mut buf = BytesMut::from(ciphertext);
        let plain_len = self
            .key
            .open_in_place(make_nonce(&self.iv, seq), Aad::from(aad), &mut buf)
            .map_err(|_| anyhow::anyhow!("ws frame decryption failed"))?
            .len();
        buf.truncate(plain_len);
        Ok(buf.freeze())
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> anyhow::Result<Bytes> {
        ensure!(self.seq < u64::MAX, "ws cipher sequence exhausted");
        let seq = self.seq;
        let aad = seq.to_be_bytes();
        let needed = plaintext.len() + AEAD_TAG_LEN;
        self.scratch.clear();
        if self.scratch.capacity() < needed {
            self.scratch.reserve(needed.max(SEND_SCRATCH_SLAB_CAP));
        }
        self.scratch.extend_from_slice(plaintext);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                make_nonce(&self.iv, seq),
                Aad::from(&aad),
                &mut self.scratch,
            )
            .map_err(|_| anyhow::anyhow!("ws frame encryption failed"))?;
        self.scratch.extend_from_slice(tag.as_ref());
        self.seq += 1;
        Ok(self.scratch.split().freeze())
    }

    #[cfg(test)]
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> anyhow::Result<Bytes> {
        ensure!(self.seq < u64::MAX, "ws cipher sequence exhausted");
        let seq = self.seq;
        let aad = seq.to_be_bytes();
        let plain = self.open_with_aad(seq, &aad, ciphertext)?;
        self.seq += 1;
        Ok(plain)
    }

    pub fn decrypt_bytes(&mut self, ciphertext: Bytes) -> anyhow::Result<Bytes> {
        ensure!(self.seq < u64::MAX, "ws cipher sequence exhausted");
        ensure!(
            ciphertext.len() >= AEAD_TAG_LEN,
            "encrypted ws frame too short"
        );
        let seq = self.seq;
        let aad = seq.to_be_bytes();
        let mut buf = match ciphertext.try_into_mut() {
            Ok(mut_buf) => mut_buf,
            Err(shared) => BytesMut::from(shared.as_ref()),
        };
        let plain_len = self
            .key
            .open_in_place(make_nonce(&self.iv, seq), Aad::from(&aad), &mut buf)
            .map_err(|_| anyhow::anyhow!("ws frame decryption failed"))?
            .len();
        buf.truncate(plain_len);
        self.seq += 1;
        Ok(buf.freeze())
    }
}

fn make_nonce(iv: &[u8; 12], seq: u64) -> Nonce {
    let mut nonce = *iv;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    Nonce::assume_unique_for_key(nonce)
}

fn compute_transcript_hash(
    client_pub: &[u8; 32],
    client_nonce: &[u8; 32],
    server_pub: &[u8; 32],
    server_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut ctx = DigestContext::new(&SHA256);
    ctx.update(TRANSCRIPT_LABEL);
    ctx.update(&[PROTOCOL_VERSION]);
    ctx.update(client_pub);
    ctx.update(client_nonce);
    ctx.update(server_pub);
    ctx.update(server_nonce);
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn derive_session_keys(
    shared_secret: &[u8],
    transcript_hash: &[u8; 32],
) -> anyhow::Result<([u8; 32], [u8; 32], [u8; 12], [u8; 12])> {
    let salt = Salt::new(HKDF_SHA256, transcript_hash);
    let prk = salt.extract(shared_secret);

    let mut c2s_key = [0u8; 32];
    prk.expand(&[INFO_C2S_KEY], HkdfLen(32))
        .map_err(|_| anyhow::anyhow!("hkdf expand c2s_key failed"))?
        .fill(&mut c2s_key)
        .map_err(|_| anyhow::anyhow!("hkdf fill c2s_key failed"))?;

    let mut s2c_key = [0u8; 32];
    prk.expand(&[INFO_S2C_KEY], HkdfLen(32))
        .map_err(|_| anyhow::anyhow!("hkdf expand s2c_key failed"))?
        .fill(&mut s2c_key)
        .map_err(|_| anyhow::anyhow!("hkdf fill s2c_key failed"))?;

    let mut c2s_iv = [0u8; 12];
    prk.expand(&[INFO_C2S_IV], HkdfLen(12))
        .map_err(|_| anyhow::anyhow!("hkdf expand c2s_iv failed"))?
        .fill(&mut c2s_iv)
        .map_err(|_| anyhow::anyhow!("hkdf fill c2s_iv failed"))?;

    let mut s2c_iv = [0u8; 12];
    prk.expand(&[INFO_S2C_IV], HkdfLen(12))
        .map_err(|_| anyhow::anyhow!("hkdf expand s2c_iv failed"))?
        .fill(&mut s2c_iv)
        .map_err(|_| anyhow::anyhow!("hkdf fill s2c_iv failed"))?;

    Ok((c2s_key, s2c_key, c2s_iv, s2c_iv))
}

fn build_server_verify_input(transcript_hash: &[u8; 32]) -> Vec<u8> {
    let mut input = Vec::with_capacity(SERVER_VERIFY_LABEL.len() + transcript_hash.len());
    input.extend_from_slice(SERVER_VERIFY_LABEL);
    input.extend_from_slice(transcript_hash);
    input
}

pub fn normalize_ws_path(path: &str) -> anyhow::Result<String> {
    let trimmed = path.trim();
    ensure!(
        trimmed.starts_with('/') && !trimmed.bytes().any(|b| b.is_ascii_whitespace()),
        "ws_path must start with '/' and contain no whitespace"
    );
    ensure!(
        !trimmed.contains(['?', '#']),
        "ws_path must not contain query or fragment"
    );
    Ok(trimmed.to_string())
}

pub fn normalize_ws_host(host: &str) -> anyhow::Result<String> {
    let trimmed = host.trim();
    ensure!(
        !trimmed.is_empty()
            && !trimmed
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            && !trimmed.contains(['/', '?', '#', '@']),
        "ws_host must be a valid host or host:port without whitespace or path characters"
    );
    ensure!(
        trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')),
        "ws_host contains invalid characters"
    );
    Ok(trimmed.to_ascii_lowercase())
}

pub struct PrefixedStream<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Bytes, inner: S) -> Self {
        Self { prefix, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let to_copy = self.prefix.len().min(buf.remaining());
            let chunk = self.prefix.split_to(to_copy);
            buf.put_slice(&chunk);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn disguised_not_found_bytes() -> Vec<u8> {
    format!(
        "HTTP/1.1 404 Not Found\r\n\
Content-Type: text/html; charset=utf-8\r\n\
Content-Length: {}\r\n\
Connection: close\r\n\
\r\n\
{}",
        DISGUISED_NOT_FOUND_BODY.len(),
        DISGUISED_NOT_FOUND_BODY
    )
    .into_bytes()
}

pub async fn send_disguised_not_found(stream: &mut TcpStream) {
    let response = disguised_not_found_bytes();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = stream.write_all(&response).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    })
    .await;
}

fn strip_optional_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &host[..=end + 1];
        }
        return host;
    }
    if host.bytes().filter(|&b| b == b':').count() == 1 {
        return host.split_once(':').map_or(host, |(h, _)| h);
    }
    host
}

fn host_matches(actual_host: &str, expected_host: &str) -> bool {
    let actual = actual_host.trim();
    let expected = expected_host.trim();
    if actual.eq_ignore_ascii_case(expected) {
        return true;
    }
    let expected_has_port = if let Some(rest) = expected.strip_prefix('[') {
        rest.find(']').is_some_and(|idx| rest[idx + 1..].starts_with(':'))
    } else {
        expected.contains(':')
    };
    if !expected_has_port {
        return strip_optional_port(actual).eq_ignore_ascii_case(expected);
    }
    false
}

fn validate_plain_ws_upgrade_headers(
    header_bytes: &[u8],
    expected_path: Option<&str>,
    expected_host: Option<&str>,
) -> bool {
    let Ok(header_text) = std::str::from_utf8(header_bytes) else {
        return false;
    };
    let mut lines = header_text.split("\r\n");
    let Some(request_line) = lines.next() else {
        return false;
    };
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if method != "GET" || version != "HTTP/1.1" || !target.starts_with('/') {
        return false;
    }
    let req_path = target.split_once('?').map_or(target, |(p, _)| p);
    if let Some(expected_path) = expected_path
        && req_path != expected_path
    {
        return false;
    }

    let mut has_upgrade_websocket = false;
    let mut has_connection_upgrade = false;
    let mut has_ws_key = false;
    let mut has_ws_version_13 = false;
    let mut seen_host: Option<&str> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            if value.eq_ignore_ascii_case("websocket") {
                has_upgrade_websocket = true;
            }
        } else if name.eq_ignore_ascii_case("connection") {
            if value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            {
                has_connection_upgrade = true;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            if !value.is_empty() {
                has_ws_key = true;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            if value == "13" {
                has_ws_version_13 = true;
            }
        } else if name.eq_ignore_ascii_case("host") {
            if seen_host.is_some() {
                return false;
            }
            seen_host = Some(value);
        }
    }

    if !(has_upgrade_websocket && has_connection_upgrade && has_ws_key && has_ws_version_13) {
        return false;
    }
    let Some(actual_host) = seen_host else {
        return false;
    };
    if let Some(expected_host) = expected_host
        && !host_matches(actual_host, expected_host)
    {
        return false;
    }
    true
}

async fn read_http_upgrade_headers(stream: &mut TcpStream) -> anyhow::Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let _ = pos;
            return Ok(Some(buf));
        }
        if buf.len() >= MAX_HTTP_UPGRADE_HEADER_LEN {
            return Ok(None);
        }
        let to_read = (MAX_HTTP_UPGRADE_HEADER_LEN - buf.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..to_read]).await?;
        if n == 0 {
            bail!("peer closed during plain WebSocket upgrade");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

pub async fn accept_plain_ws(
    mut stream: TcpStream,
    expected_path: Option<&str>,
    expected_host: Option<&str>,
) -> anyhow::Result<WebSocketStream<PrefixedStream<TcpStream>>> {
    let header_buf = match tokio::time::timeout(
        WS_HANDSHAKE_TIMEOUT,
        read_http_upgrade_headers(&mut stream),
    )
    .await
    .context("plain WebSocket upgrade read timed out")??
    {
        Some(buf) => buf,
        None => {
            send_disguised_not_found(&mut stream).await;
            bail!("plain WebSocket upgrade headers too large");
        }
    };

    let header_end = header_buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
        .unwrap_or(header_buf.len());

    if !validate_plain_ws_upgrade_headers(&header_buf[..header_end], expected_path, expected_host) {
        send_disguised_not_found(&mut stream).await;
        bail!("plain WebSocket upgrade rejected (disguised 404)");
    }

    let expected_path_owned = expected_path.map(str::to_owned);
    let expected_host_owned = expected_host.map(str::to_owned);
    let callback = move |req: &Request, response: Response| -> Result<Response, ErrorResponse> {
        let path_ok = expected_path_owned
            .as_deref()
            .is_none_or(|expected| req.uri().path() == expected);
        let host_ok = expected_host_owned.as_deref().is_none_or(|expected| {
            req.headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|actual| host_matches(actual, expected))
        });
        if !path_ok || !host_ok {
            let err = tungstenite::http::Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header("content-type", "text/html; charset=utf-8")
                .body(Some(DISGUISED_NOT_FOUND_BODY.to_string()))
                .unwrap_or_else(|_| ErrorResponse::new(Some(DISGUISED_NOT_FOUND_BODY.to_string())));
            return Err(err);
        }
        Ok(response)
    };
    let prefixed = PrefixedStream::new(Bytes::from(header_buf), stream);
    tokio::time::timeout(
        WS_HANDSHAKE_TIMEOUT,
        accept_hdr_async_with_config(prefixed, callback, Some(ws_protocol_config())),
    )
    .await
    .context("plain WebSocket upgrade timed out")?
    .context("plain WebSocket upgrade failed")
}

/// 完成 ws:// 握手后的 1-RTT X25519 + ChaCha20-Poly1305 内层会话加密握手。
/// 返回 `(send_cipher, recv_cipher)`：
/// - `send_cipher` 使用 `s2c` 密钥，初始 `seq = 1`（`seq = 0` 用于加密 ServerHello 证书与签名）
/// - `recv_cipher` 使用 `c2s` 密钥，初始 `seq = 0`
pub async fn server_handshake<S>(
    ws_stream: &mut WebSocketStream<S>,
    crypto: &WsServerCrypto,
) -> anyhow::Result<(FrameCipher, FrameCipher)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let client_hello = recv_binary_frame(ws_stream).await?;
    ensure!(
        client_hello.len() >= 67 && client_hello.len() <= MAX_HANDSHAKE_FRAME_LEN,
        "invalid ws ClientHello length: {}",
        client_hello.len()
    );
    ensure!(
        client_hello[0] == PROTOCOL_VERSION,
        "unsupported ws crypto version: {}",
        client_hello[0]
    );

    let client_pub: [u8; 32] = client_hello[1..33].try_into()?;
    let client_nonce: [u8; 32] = client_hello[33..65].try_into()?;
    let scheme_count = u16::from_be_bytes([client_hello[65], client_hello[66]]) as usize;
    ensure!(
        (1..=MAX_OFFERED_SCHEMES).contains(&scheme_count),
        "invalid ws ClientHello signature scheme count: {scheme_count}"
    );
    ensure!(
        client_hello.len() == 67 + scheme_count * 2,
        "truncated ws ClientHello signature schemes"
    );

    let mut offered_schemes = Vec::with_capacity(scheme_count);
    for chunk in client_hello[67..].chunks_exact(2) {
        offered_schemes.push(SignatureScheme::from(u16::from_be_bytes([
            chunk[0], chunk[1],
        ])));
    }

    let rng = SystemRandom::new();
    let server_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| anyhow::anyhow!("failed to generate X25519 key"))?;
    let server_pub_bytes = server_priv
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("failed to compute X25519 public key"))?;
    let server_pub: [u8; 32] = server_pub_bytes
        .as_ref()
        .try_into()
        .map_err(|_| anyhow::anyhow!("unexpected X25519 public key length"))?;

    let mut server_nonce = [0u8; 32];
    rng.fill(&mut server_nonce)
        .map_err(|_| anyhow::anyhow!("failed to generate server nonce"))?;

    let shared_secret = agree_ephemeral(
        server_priv,
        &UnparsedPublicKey::new(&X25519, &client_pub),
        |secret| secret.to_vec(),
    )
    .map_err(|_| anyhow::anyhow!("X25519 key agreement failed"))?;

    let transcript_hash =
        compute_transcript_hash(&client_pub, &client_nonce, &server_pub, &server_nonce);
    let (c2s_key, s2c_key, c2s_iv, s2c_iv) = derive_session_keys(&shared_secret, &transcript_hash)?;

    let signer = crypto
        .signing_key
        .choose_scheme(&offered_schemes)
        .ok_or_else(|| anyhow::anyhow!("no mutually supported ws signature scheme"))?;
    let chosen_scheme = signer.scheme();
    let sign_input = build_server_verify_input(&transcript_hash);
    let signature = signer
        .sign(&sign_input)
        .map_err(|error| anyhow::anyhow!("ws handshake signing failed: {error}"))?;

    let sig_len = u16::try_from(signature.len()).context("ws handshake signature too large")?;
    let cert_count =
        u16::try_from(crypto.certs.len()).context("ws handshake certificate chain too long")?;

    let mut body = BytesMut::new();
    body.put_u16(u16::from(chosen_scheme));
    body.put_u16(sig_len);
    body.put_slice(&signature);
    body.put_u16(cert_count);
    for cert in crypto.certs.iter() {
        let cert_len = u32::try_from(cert.as_ref().len()).context("certificate too large")?;
        body.put_u32(cert_len);
        body.put_slice(cert.as_ref());
    }

    let send_cipher = FrameCipher::new(&s2c_key, s2c_iv, 1)?;
    let recv_cipher = FrameCipher::new(&c2s_key, c2s_iv, 0)?;
    let sealed_body = send_cipher.seal_with_aad(0, &transcript_hash, &body)?;

    let mut server_hello = BytesMut::with_capacity(65 + sealed_body.len());
    server_hello.put_u8(PROTOCOL_VERSION);
    server_hello.put_slice(&server_pub);
    server_hello.put_slice(&server_nonce);
    server_hello.put_slice(&sealed_body);

    tokio::time::timeout(
        WS_HANDSHAKE_TIMEOUT,
        ws_stream.send(Message::Binary(server_hello.freeze())),
    )
    .await
    .context("ws ServerHello send timed out")?
    .context("ws ServerHello send failed")?;

    Ok((send_cipher, recv_cipher))
}

async fn recv_binary_frame<S>(ws_stream: &mut WebSocketStream<S>) -> anyhow::Result<Bytes>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(WS_HANDSHAKE_TIMEOUT, async {
        while let Some(item) = ws_stream.next().await {
            match item.context("ws handshake read error")? {
                Message::Binary(data) => return Ok(data),
                Message::Close(_) => bail!("ws peer closed during encrypted handshake"),
                Message::Ping(_) | Message::Pong(_) => continue,
                _ => bail!("unexpected non-binary ws message during encrypted handshake"),
            }
        }
        bail!("ws connection closed before encrypted handshake completed")
    })
    .await
    .context("ws encrypted handshake timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature;
    use tokio::net::TcpListener;
    use tokio_tungstenite::client_async;

    fn read_der_tlv(input: &[u8]) -> anyhow::Result<(u8, &[u8], &[u8])> {
        ensure!(input.len() >= 2, "truncated DER TLV");
        let tag = input[0];
        let len_byte = input[1];
        let (len, header_len) = if len_byte & 0x80 == 0 {
            (len_byte as usize, 2)
        } else {
            let count = (len_byte & 0x7F) as usize;
            ensure!((1..=4).contains(&count), "invalid DER length octets");
            ensure!(input.len() >= 2 + count, "truncated DER length");
            let mut len = 0usize;
            for &b in &input[2..2 + count] {
                len = (len << 8) | (b as usize);
            }
            (len, 2 + count)
        };
        ensure!(
            input.len() >= header_len + len,
            "truncated DER value: need {}, got {}",
            header_len + len,
            input.len()
        );
        Ok((
            tag,
            &input[header_len..header_len + len],
            &input[header_len + len..],
        ))
    }

    fn extract_spki_public_key(cert_der: &[u8]) -> anyhow::Result<&[u8]> {
        let (cert_tag, cert_body, _) = read_der_tlv(cert_der)?;
        ensure!(cert_tag == 0x30, "certificate must be SEQUENCE");
        let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
        ensure!(tbs_tag == 0x30, "tbsCertificate must be SEQUENCE");
        if tbs.first() == Some(&0xA0) {
            let (_, _, rest) = read_der_tlv(tbs)?;
            tbs = rest;
        }
        // Skip serialNumber, signature, issuer, validity, subject (5 fields)
        for _ in 0..5 {
            let (_, _, rest) = read_der_tlv(tbs)?;
            tbs = rest;
        }
        let (spki_tag, spki, _) = read_der_tlv(tbs)?;
        ensure!(spki_tag == 0x30, "subjectPublicKeyInfo must be SEQUENCE");
        let (alg_tag, _, rest) = read_der_tlv(spki)?;
        ensure!(alg_tag == 0x30, "spki algorithm must be SEQUENCE");
        let (bit_tag, bits, _) = read_der_tlv(rest)?;
        ensure!(
            bit_tag == 0x03 && bits.first() == Some(&0x00),
            "subjectPublicKey must be BIT STRING with 0 unused bits"
        );
        Ok(&bits[1..])
    }

    fn verify_signature_for_test(
        scheme: SignatureScheme,
        cert_der: &[u8],
        message: &[u8],
        sig: &[u8],
    ) -> anyhow::Result<()> {
        let alg: &'static dyn signature::VerificationAlgorithm = match scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => &signature::ECDSA_P256_SHA256_ASN1,
            SignatureScheme::ECDSA_NISTP384_SHA384 => &signature::ECDSA_P384_SHA384_ASN1,
            SignatureScheme::ED25519 => &signature::ED25519,
            SignatureScheme::RSA_PSS_SHA256 => &signature::RSA_PSS_2048_8192_SHA256,
            SignatureScheme::RSA_PSS_SHA384 => &signature::RSA_PSS_2048_8192_SHA384,
            SignatureScheme::RSA_PSS_SHA512 => &signature::RSA_PSS_2048_8192_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256 => &signature::RSA_PKCS1_2048_8192_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384 => &signature::RSA_PKCS1_2048_8192_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512 => &signature::RSA_PKCS1_2048_8192_SHA512,
            other => bail!("unsupported signature scheme: {other:?}"),
        };
        let pub_key = extract_spki_public_key(cert_der)?;
        signature::UnparsedPublicKey::new(alg, pub_key)
            .verify(message, sig)
            .map_err(|_| anyhow::anyhow!("signature verification failed"))
    }

    #[test]
    fn frame_cipher_round_trip_and_rejects_tamper_or_replay() {
        let key = [0x42u8; 32];
        let iv = [0x11u8; 12];
        let mut enc = FrameCipher::new(&key, iv, 0).unwrap();
        let mut dec = FrameCipher::new(&key, iv, 0).unwrap();

        let ct0 = enc.encrypt(b"hello world").unwrap();
        let ct1 = enc.encrypt(b"second packet").unwrap();
        assert_ne!(ct0, ct1);

        // Replaying / reordering ct1 before ct0 must fail AAD + nonce sequence check
        assert!(dec.decrypt(&ct1).is_err());

        // Tampering ciphertext must fail Poly1305 verification
        let mut tampered = ct0.to_vec();
        tampered[0] ^= 0x01;
        assert!(dec.decrypt(&tampered).is_err());

        // Normal in-order decryption succeeds
        assert_eq!(dec.decrypt(&ct0).unwrap().as_ref(), b"hello world");
        assert_eq!(dec.decrypt(&ct1).unwrap().as_ref(), b"second packet");
        // Replaying already-decrypted frame fails
        assert!(dec.decrypt(&ct1).is_err());
    }

    #[test]
    fn frame_cipher_slab_reuse_and_in_place_decrypt_bytes() {
        let key = [0x5Au8; 32];
        let iv = [0x22u8; 12];
        let mut enc = FrameCipher::new(&key, iv, 0).unwrap();
        let mut dec = FrameCipher::new(&key, iv, 0).unwrap();

        for i in 0u32..80 {
            let payload = vec![(i & 0xFF) as u8; 1400];
            let ct = enc.encrypt(&payload).unwrap();
            if i % 2 == 0 {
                let unique = Bytes::from(ct.to_vec());
                let plain = dec.decrypt_bytes(unique).unwrap();
                assert_eq!(plain.as_ref(), payload.as_slice());
            } else {
                let keep = ct.clone();
                let plain = dec.decrypt_bytes(ct).unwrap();
                assert_eq!(plain.as_ref(), payload.as_slice());
                assert_eq!(keep.len(), payload.len() + AEAD_TAG_LEN);
            }
        }
    }

    #[tokio::test]
    async fn server_handshake_completes_and_verifies_signature() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let server_crypto = WsServerCrypto::new(vec![cert_der.clone()], &key_der).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_plain_ws(tcp, Some(DEFAULT_WS_PATH), None)
                .await
                .unwrap();
            let (mut send_cipher, mut recv_cipher) =
                server_handshake(&mut ws, &server_crypto).await.unwrap();
            let msg = match ws.next().await.unwrap().unwrap() {
                Message::Binary(data) => recv_cipher.decrypt(&data).unwrap(),
                other => panic!("unexpected: {other:?}"),
            };
            assert_eq!(msg.as_ref(), b"ping-secret");
            let reply = send_cipher.encrypt(b"pong-secret").unwrap();
            ws.send(Message::Binary(reply)).await.unwrap();
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let url = format!("ws://127.0.0.1:{}{}", addr.port(), DEFAULT_WS_PATH);
        let (mut ws, _) = client_async(url, tcp).await.unwrap();

        let rng = SystemRandom::new();
        let client_priv = EphemeralPrivateKey::generate(&X25519, &rng).unwrap();
        let client_pub: [u8; 32] = client_priv
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let mut client_nonce = [0u8; 32];
        rng.fill(&mut client_nonce).unwrap();
        let algos = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        let schemes = algos.supported_schemes();

        let mut hello = BytesMut::new();
        hello.put_u8(PROTOCOL_VERSION);
        hello.put_slice(&client_pub);
        hello.put_slice(&client_nonce);
        hello.put_u16(schemes.len() as u16);
        for scheme in &schemes {
            hello.put_u16(u16::from(*scheme));
        }
        ws.send(Message::Binary(hello.freeze())).await.unwrap();

        let server_hello = match ws.next().await.unwrap().unwrap() {
            Message::Binary(data) => data,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(server_hello[0], PROTOCOL_VERSION);
        let server_pub: [u8; 32] = server_hello[1..33].try_into().unwrap();
        let server_nonce: [u8; 32] = server_hello[33..65].try_into().unwrap();
        let shared = agree_ephemeral(
            client_priv,
            &UnparsedPublicKey::new(&X25519, &server_pub),
            |s| s.to_vec(),
        )
        .unwrap();
        let transcript =
            compute_transcript_hash(&client_pub, &client_nonce, &server_pub, &server_nonce);
        let (c2s_key, s2c_key, c2s_iv, s2c_iv) = derive_session_keys(&shared, &transcript).unwrap();

        let mut send_cipher = FrameCipher::new(&c2s_key, c2s_iv, 0).unwrap();
        let mut recv_cipher = FrameCipher::new(&s2c_key, s2c_iv, 1).unwrap();
        let plain_body = recv_cipher
            .open_with_aad(0, &transcript, &server_hello[65..])
            .unwrap();
        let scheme = SignatureScheme::from(u16::from_be_bytes([plain_body[0], plain_body[1]]));
        let sig_len = u16::from_be_bytes([plain_body[2], plain_body[3]]) as usize;
        let sig = &plain_body[4..4 + sig_len];
        let mut pos = 4 + sig_len;
        let cert_count = u16::from_be_bytes([plain_body[pos], plain_body[pos + 1]]) as usize;
        pos += 2;
        assert_eq!(cert_count, 1);
        let cert_len = u32::from_be_bytes(plain_body[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        let peer_cert = CertificateDer::from(plain_body[pos..pos + cert_len].to_vec());
        assert_eq!(peer_cert.as_ref(), cert_der.as_ref());

        let verify_input = build_server_verify_input(&transcript);
        verify_signature_for_test(scheme, peer_cert.as_ref(), &verify_input, sig).unwrap();

        ws.send(Message::Binary(send_cipher.encrypt(b"ping-secret").unwrap()))
            .await
            .unwrap();
        let reply = match ws.next().await.unwrap().unwrap() {
            Message::Binary(data) => recv_cipher.decrypt(&data).unwrap(),
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(reply.as_ref(), b"pong-secret");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn accept_plain_ws_rejects_wrong_path_with_404() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_plain_ws(tcp, Some(DEFAULT_WS_PATH), None).await
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let url = format!("ws://127.0.0.1:{}/wrong", addr.port());
        let err = client_async(url, tcp).await.unwrap_err();
        match err {
            tungstenite::Error::Http(resp) => assert_eq!(resp.status(), StatusCode::NOT_FOUND),
            other => panic!("expected HTTP 404, got {other:?}"),
        }
        assert!(server.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn accept_plain_ws_rejects_wrong_host_and_non_ws_probe_with_disguised_404() {
        // 1. Mismatched Host header returns HTTP 404
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_plain_ws(tcp, Some(DEFAULT_WS_PATH), Some("speedtest.cn")).await
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let url = format!("ws://127.0.0.1:{}{}", addr.port(), DEFAULT_WS_PATH);
        let err = client_async(url, tcp).await.unwrap_err();
        match err {
            tungstenite::Error::Http(resp) => assert_eq!(resp.status(), StatusCode::NOT_FOUND),
            other => panic!("expected HTTP 404, got {other:?}"),
        }
        assert!(server.await.unwrap().is_err());

        // 2. Non-WS plain HTTP GET probe gets disguised 404 (not tungstenite 400 error text)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_plain_ws(tcp, Some(DEFAULT_WS_PATH), Some("speedtest.cn")).await
        });

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tcp.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "got: {text}");
        assert!(!text.to_ascii_lowercase().contains("websocket"), "leaked ws hint: {text}");
        assert!(server.await.unwrap().is_err());
    }

    #[test]
    fn ws_protocol_config_caps_message_and_frame_sizes() {
        let cfg = ws_protocol_config();
        assert_eq!(cfg.max_message_size, Some(MAX_WS_MESSAGE_SIZE));
        assert_eq!(cfg.max_frame_size, Some(MAX_WS_FRAME_SIZE));
        assert_eq!(cfg.max_write_buffer_size, MAX_WS_WRITE_BUFFER_SIZE);
    }

    #[test]
    fn host_matching_handles_case_ports_and_ipv6() {
        assert!(host_matches("SpeedTest.CN", "speedtest.cn"));
        assert!(host_matches("speedtest.cn:80", "speedtest.cn"));
        assert!(!host_matches("evil.example.com", "speedtest.cn"));
        assert!(host_matches("speedtest.cn:29872", "speedtest.cn:29872"));
        assert!(!host_matches("speedtest.cn:80", "speedtest.cn:29872"));
        assert!(host_matches("[2001:db8::1]:29872", "[2001:db8::1]"));
    }
}
