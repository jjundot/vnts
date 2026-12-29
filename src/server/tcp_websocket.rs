use crate::server::control_server::service::ControlService;
use crate::server::ws_crypto::{
    MAX_CONCURRENT_CONNECTIONS, MAX_CONCURRENT_WS_HANDSHAKES, WS_HANDSHAKE_TIMEOUT,
    WsServerCrypto, send_disguised_not_found, ws_protocol_config,
};
use anyhow::Context;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_tungstenite::accept_async_with_config;

pub struct HybridConfig {
    pub addr: SocketAddr,
    pub certs: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub allow_plain_ws: bool,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
}

pub async fn listen(config: HybridConfig, control_service: ControlService) -> anyhow::Result<()> {
    let ws_crypto = WsServerCrypto::new(config.certs.clone(), &config.key)?;
    let allow_plain_ws = config.allow_plain_ws;
    let ws_path = config.ws_path.map(Arc::<str>::from);
    let ws_host = config.ws_host.map(Arc::<str>::from);
    let tls_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(config.certs, config.key)
        .context("TLS config error")?;

    let tls_acceptor = TlsAcceptor::from(Arc::new(tls_config));

    let listener = TcpListener::from_std(crate::utils::net::bind_tcp_listener(config.addr)?)
        .context(format!("bind error:{}", config.addr))?;

    log::info!(
        "TCP/WSS/WS listening on: {} ({})",
        config.addr,
        if allow_plain_ws {
            "TLS + encrypted plain WS"
        } else {
            "TLS only, plain WS disabled"
        }
    );

    tokio::spawn(async move {
        hybrid_accept(
            tls_acceptor,
            ws_crypto,
            allow_plain_ws,
            ws_path,
            ws_host,
            listener,
            control_service,
        )
        .await;
    });

    Ok(())
}

async fn hybrid_accept(
    tls_acceptor: TlsAcceptor,
    ws_crypto: WsServerCrypto,
    allow_plain_ws: bool,
    ws_path: Option<Arc<str>>,
    ws_host: Option<Arc<str>>,
    listener: TcpListener,
    control_service: ControlService,
) {
    let conn_limiter = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let handshake_limiter = Arc::new(Semaphore::new(MAX_CONCURRENT_WS_HANDSHAKES));
    loop {
        let (mut stream, peer_addr) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                log::error!("hybrid tcp accept error: {error}");
                tokio::time::sleep(crate::server::ACCEPT_ERROR_RETRY_DELAY).await;
                continue;
            }
        };
        let Ok(conn_permit) = conn_limiter.clone().try_acquire_owned() else {
            log::warn!("hybrid connection limit reached, rejecting {peer_addr}");
            drop(stream);
            continue;
        };
        let Ok(handshake_permit) = handshake_limiter.clone().try_acquire_owned() else {
            log::warn!("hybrid handshake concurrency limit reached, rejecting {peer_addr}");
            drop(stream);
            drop(conn_permit);
            continue;
        };
        log::info!("accept connection: {peer_addr}");

        let tls_acceptor = tls_acceptor.clone();
        let ws_crypto = ws_crypto.clone();
        let ws_path = ws_path.clone();
        let ws_host = ws_host.clone();
        let control_service = control_service.clone();
        if let Err(e) = stream.set_nodelay(true) {
            log::debug!("set_nodelay error: {e:?}");
        }
        tokio::spawn(async move {
            let _conn_permit = conn_permit;
            let mut first = [0u8; 1];
            let peeked = match tokio::time::timeout(Duration::from_secs(5), stream.peek(&mut first))
                .await
            {
                Ok(Ok(1)) => first[0],
                Ok(Ok(_)) => return,
                Ok(Err(e)) => {
                    log::debug!("peek first byte error: {e}, peer_addr={peer_addr}");
                    return;
                }
                Err(_) => {
                    log::debug!("peek first byte timeout, peer_addr={peer_addr}");
                    return;
                }
            };

            match peeked {
                0x16 => {
                    match tokio::time::timeout(
                        Duration::from_secs(10),
                        tls_acceptor.accept(stream),
                    )
                    .await
                    {
                        Ok(Ok(tls_stream)) => {
                            log::info!("TLS handshake success: {peer_addr}");
                            if let Err(e) = handle_connection(
                                peer_addr,
                                tls_stream,
                                control_service,
                                handshake_permit,
                            )
                            .await
                            {
                                log::error!(
                                    "handle_connection error:{:?}, peer_addr={peer_addr}",
                                    e
                                );
                            }
                        }
                        Ok(Err(e)) => {
                            log::error!("TLS accept error: {e}, peer_addr={peer_addr}");
                        }
                        Err(_) => {
                            log::error!("TLS accept timeout, peer_addr={peer_addr}");
                        }
                    }
                }
                b'G' => {
                    if !allow_plain_ws {
                        log::debug!("rejecting plain ws:// while disabled, peer_addr={peer_addr}");
                        send_disguised_not_found(&mut stream).await;
                        return;
                    }
                    log::info!("Detected plain WebSocket protocol: {peer_addr}");
                    if let Err(e) = handle_plain_websocket(
                        peer_addr,
                        stream,
                        ws_crypto,
                        ws_path.as_deref(),
                        ws_host.as_deref(),
                        control_service,
                        handshake_permit,
                    )
                    .await
                    {
                        log::error!(
                            "handle_plain_websocket error:{:?}, peer_addr={peer_addr}",
                            e
                        );
                    }
                }
                other => {
                    log::debug!(
                        "rejecting unknown protocol first byte 0x{other:02x}, peer_addr={peer_addr}"
                    );
                }
            }
        });
    }
}

pub(crate) async fn handle_plain_websocket(
    addr: SocketAddr,
    stream: TcpStream,
    ws_crypto: WsServerCrypto,
    ws_path: Option<&str>,
    ws_host: Option<&str>,
    control_service: ControlService,
    handshake_permit: OwnedSemaphorePermit,
) -> anyhow::Result<()> {
    let mut ws_stream = crate::server::ws_crypto::accept_plain_ws(stream, ws_path, ws_host).await?;
    let cipher = crate::server::ws_crypto::server_handshake(&mut ws_stream, &ws_crypto).await?;
    drop(handshake_permit);
    crate::server::websocket::ws_stream_handle(addr, ws_stream, control_service, Some(cipher)).await
}

async fn handle_connection(
    addr: SocketAddr,
    tls_stream: TlsStream<TcpStream>,
    control_service: ControlService,
    handshake_permit: OwnedSemaphorePermit,
) -> anyhow::Result<()> {
    let mut peekable_stream = PeekableStream::new(tls_stream);

    let first_data = tokio::time::timeout(Duration::from_secs(5), peekable_stream.peek())
        .await
        .context("TLS inner protocol peek timed out")??;

    let is_websocket = is_websocket_handshake(first_data);

    if is_websocket {
        log::info!("Detected WebSocket protocol: {addr}");
        handle_websocket(
            addr,
            peekable_stream.into_inner(),
            control_service,
            handshake_permit,
        )
        .await
    } else {
        log::info!("Detected TCP protocol: {addr}");
        drop(handshake_permit);
        crate::server::tcp::stream_handle(addr, peekable_stream.into_inner(), control_service).await
    }
}

fn is_websocket_handshake(first_data: u32) -> bool {
    &first_data.to_be_bytes() == b"GET "
}

async fn handle_websocket<S>(
    addr: SocketAddr,
    stream: S,
    control_service: ControlService,
    handshake_permit: OwnedSemaphorePermit,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ws_stream = tokio::time::timeout(
        WS_HANDSHAKE_TIMEOUT,
        accept_async_with_config(stream, Some(ws_protocol_config())),
    )
    .await
    .context("WebSocket handshake timed out")?
    .context("WebSocket handshake failed")?;
    drop(handshake_permit);
    crate::server::websocket::ws_stream_handle(addr, ws_stream, control_service, None).await
}

struct PeekableStream<S> {
    stream: S,
    peeked: Option<[u8; 4]>,
}

impl<S> PeekableStream<S>
where
    S: AsyncRead + Unpin,
{
    fn new(stream: S) -> Self {
        Self {
            stream,
            peeked: None,
        }
    }

    async fn peek(&mut self) -> std::io::Result<u32> {
        let mut buf = [0u8; 4];
        self.stream.read_exact(&mut buf).await?;
        self.peeked = Some(buf);
        Ok(u32::from_be_bytes(buf))
    }

    fn into_inner(self) -> PeekableStreamWrapper<S> {
        let (buf, offset) = match self.peeked {
            Some(buf) => (buf, 0),
            None => ([0u8; 4], 4),
        };
        PeekableStreamWrapper {
            stream: self.stream,
            buf,
            offset,
        }
    }
}

pub struct PeekableStreamWrapper<S> {
    stream: S,
    buf: [u8; 4],
    offset: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for PeekableStreamWrapper<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.offset < self.buf.len() {
            let remaining = self.buf.len() - self.offset;
            let to_copy = remaining.min(buf.remaining());
            buf.put_slice(&self.buf[self.offset..self.offset + to_copy]);
            self.offset += to_copy;
            return std::task::Poll::Ready(Ok(()));
        }

        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PeekableStreamWrapper<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::control_message::{
        ClientType, RegRequestMsg, RegistrationMode, RequestMessage, ResponseMessage,
    };
    use crate::server::control_server::service::NetworkWhitelist;
    use crate::server::ws_crypto::DEFAULT_WS_PATH;
    use bytes::{BufMut, BytesMut};
    use futures::{SinkExt, StreamExt};
    use ipnet::Ipv4Net;
    use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
    use ring::digest::{Context as DigestContext, SHA256};
    use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
    use ring::rand::{SecureRandom, SystemRandom};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
    use std::collections::HashMap;
    use tokio::io::AsyncWriteExt;
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::client_async;
    use tokio_util::codec::{Framed, LengthDelimitedCodec};
    use tungstenite::Message;

    #[derive(Debug)]
    struct AcceptAnyCert;
    impl ServerCertVerifier for AcceptAnyCert {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn make_reg(device_id: &str) -> Vec<u8> {
        RequestMessage::Reg(RegRequestMsg {
            client_type: ClientType::Vnt,
            network_code: "coexist-net".to_string(),
            device_id: device_id.to_string(),
            ip: None,
            name: device_id.to_string(),
            version: "2.0.31".to_string(),
            key_sign: None,
            ip_variable: true,
            server_id: 0,
            registration_mode: RegistrationMode::Normal,
            advertised_subnets: Vec::new(),
            allow_ikev2: false,
            allow_wireguard: false,
            no_punch: false,
            subscription: None,
            client_instance_id: vec![1; 32],
        })
        .encode()
        .to_vec()
    }

    struct Len(usize);
    impl KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }

    #[tokio::test]
    async fn peekable_stream_wrapper_preserves_peeked_bytes_on_partial_and_pending_reads() {
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(b"GET ").await.unwrap();

        let mut peekable = PeekableStream::new(reader);
        assert!(is_websocket_handshake(peekable.peek().await.unwrap()));
        let mut wrapped = peekable.into_inner();

        // Reading 2 bytes at a time must not fail or lose bytes even while
        // the underlying stream has no further bytes yet (would return Pending).
        let mut head = [0u8; 2];
        wrapped.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"GE");

        let mut next = [0u8; 2];
        wrapped.read_exact(&mut next).await.unwrap();
        assert_eq!(&next, b"T ");

        writer.write_all(b"/speed").await.unwrap();
        let mut tail = [0u8; 6];
        wrapped.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"/speed");
    }

    #[tokio::test]
    async fn single_port_serves_tls_tcp_wss_and_encrypted_plain_ws_simultaneously() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let ws_crypto = WsServerCrypto::new(vec![cert_der.clone()], &key_der).unwrap();

        let tls_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let control_service = ControlService::new_with_groups(
            Ipv4Net::new(std::net::Ipv4Addr::new(10, 26, 0, 0), 24).unwrap(),
            HashMap::new(),
            NetworkWhitelist::default(),
            Duration::from_secs(3600),
            HashMap::new(),
        )
        .await
        .unwrap();

        let accept_task = tokio::spawn(hybrid_accept(
            tls_acceptor,
            ws_crypto,
            true,
            Some(Arc::from(DEFAULT_WS_PATH)),
            None,
            listener,
            control_service,
        ));

        let client_tls = Arc::new(
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(client_tls);

        // 1. tcp:// (TLS + LengthDelimited) on the shared port
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let mut framed = Framed::new(tls, LengthDelimitedCodec::new());
            framed.send(make_reg("dev-tcp").into()).await.unwrap();
            let resp = framed.next().await.unwrap().unwrap();
            assert!(ResponseMessage::is_reg_response(&resp));
        }

        // 2. wss:// (TLS + WebSocket) on the exact same port
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let (mut ws, _) = client_async(format!("wss://127.0.0.1:{}", addr.port()), tls)
                .await
                .unwrap();
            ws.send(Message::Binary(make_reg("dev-wss").into()))
                .await
                .unwrap();
            let resp = match ws.next().await.unwrap().unwrap() {
                Message::Binary(data) => data,
                other => panic!("unexpected wss frame: {other:?}"),
            };
            assert!(ResponseMessage::is_reg_response(&resp));
        }

        // 3. ws:// (Plain WS on /speed/doAnalsLoad.do + inner AEAD) on the exact same port
        {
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
            let schemes = rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes();
            let mut hello = BytesMut::new();
            hello.put_u8(0x01);
            hello.put_slice(&client_pub);
            hello.put_slice(&client_nonce);
            hello.put_u16(schemes.len() as u16);
            for scheme in &schemes {
                hello.put_u16(u16::from(*scheme));
            }
            ws.send(Message::Binary(hello.freeze())).await.unwrap();

            let server_hello = match ws.next().await.unwrap().unwrap() {
                Message::Binary(data) => data,
                other => panic!("unexpected ws handshake frame: {other:?}"),
            };
            let server_pub: [u8; 32] = server_hello[1..33].try_into().unwrap();
            let server_nonce: [u8; 32] = server_hello[33..65].try_into().unwrap();
            let shared = agree_ephemeral(
                client_priv,
                &UnparsedPublicKey::new(&X25519, &server_pub),
                |s| s.to_vec(),
            )
            .unwrap();
            let mut ctx = DigestContext::new(&SHA256);
            ctx.update(b"vnt-ws-aead-v1");
            ctx.update(&[0x01]);
            ctx.update(&client_pub);
            ctx.update(&client_nonce);
            ctx.update(&server_pub);
            ctx.update(&server_nonce);
            let transcript: [u8; 32] = ctx.finish().as_ref().try_into().unwrap();
            let prk = Salt::new(HKDF_SHA256, &transcript).extract(&shared);
            let mut c2s_key = [0u8; 32];
            let mut s2c_key = [0u8; 32];
            let mut c2s_iv = [0u8; 12];
            let mut s2c_iv = [0u8; 12];
            prk.expand(&[b"vnt-ws-c2s-key"], Len(32))
                .unwrap()
                .fill(&mut c2s_key)
                .unwrap();
            prk.expand(&[b"vnt-ws-s2c-key"], Len(32))
                .unwrap()
                .fill(&mut s2c_key)
                .unwrap();
            prk.expand(&[b"vnt-ws-c2s-iv"], Len(12))
                .unwrap()
                .fill(&mut c2s_iv)
                .unwrap();
            prk.expand(&[b"vnt-ws-s2c-iv"], Len(12))
                .unwrap()
                .fill(&mut s2c_iv)
                .unwrap();

            let c2s = ring::aead::LessSafeKey::new(
                ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &c2s_key).unwrap(),
            );
            let s2c = ring::aead::LessSafeKey::new(
                ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &s2c_key).unwrap(),
            );
            let make_nonce = |iv: &[u8; 12], seq: u64| {
                let mut n = *iv;
                let s = seq.to_be_bytes();
                for i in 0..8 {
                    n[4 + i] ^= s[i];
                }
                ring::aead::Nonce::assume_unique_for_key(n)
            };

            let mut reg_buf = make_reg("dev-ws");
            let tag = c2s
                .seal_in_place_separate_tag(
                    make_nonce(&c2s_iv, 0),
                    ring::aead::Aad::from(0u64.to_be_bytes()),
                    &mut reg_buf,
                )
                .unwrap();
            reg_buf.extend_from_slice(tag.as_ref());
            ws.send(Message::Binary(reg_buf.into())).await.unwrap();

            let mut enc_resp = match ws.next().await.unwrap().unwrap() {
                Message::Binary(data) => data.to_vec(),
                other => panic!("unexpected ws reg reply: {other:?}"),
            };
            let plain = s2c
                .open_in_place(
                    make_nonce(&s2c_iv, 1),
                    ring::aead::Aad::from(1u64.to_be_bytes()),
                    &mut enc_resp,
                )
                .unwrap();
            assert!(ResponseMessage::is_reg_response(plain));
        }

        // 4. Plain non-WS HTTP scanner on the same port is rejected cleanly
        {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            tcp.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .await
                .unwrap();
            let mut resp = vec![0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut resp))
                .await
                .unwrap()
                .unwrap();
            let text = String::from_utf8_lossy(&resp[..n]);
            assert!(
                n == 0 || text.starts_with("HTTP/1.1 4"),
                "expected close or 4xx rejection, got: {text:?}"
            );
        }

        // 5. Plain WS upgrade on mismatched path is rejected with HTTP 404
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let err = client_async(format!("ws://127.0.0.1:{}/wrong", addr.port()), tcp)
                .await
                .unwrap_err();
            match err {
                tungstenite::Error::Http(resp) => {
                    assert_eq!(resp.status(), tungstenite::http::StatusCode::NOT_FOUND);
                }
                other => panic!("expected HTTP 404, got {other:?}"),
            }
        }

        accept_task.abort();
    }

    #[tokio::test]
    async fn hybrid_accept_rejects_plain_ws_when_disabled_but_keeps_wss() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let ws_crypto = WsServerCrypto::new(vec![cert_der.clone()], &key_der).unwrap();

        let tls_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let control_service = ControlService::new_with_groups(
            Ipv4Net::new(std::net::Ipv4Addr::new(10, 26, 0, 0), 24).unwrap(),
            HashMap::new(),
            NetworkWhitelist::default(),
            Duration::from_secs(3600),
            HashMap::new(),
        )
        .await
        .unwrap();

        let accept_task = tokio::spawn(hybrid_accept(
            tls_acceptor,
            ws_crypto,
            false,
            Some(Arc::from(DEFAULT_WS_PATH)),
            None,
            listener,
            control_service,
        ));

        // 1. Plain ws:// is rejected with disguised HTTP 404
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let err = client_async(
                format!("ws://127.0.0.1:{}{}", addr.port(), DEFAULT_WS_PATH),
                tcp,
            )
            .await
            .unwrap_err();
            match err {
                tungstenite::Error::Http(resp) => {
                    assert_eq!(resp.status(), tungstenite::http::StatusCode::NOT_FOUND);
                }
                other => panic!("expected HTTP 404 when plain ws disabled, got {other:?}"),
            }
        }

        // 2. wss:// still works on the same port
        {
            let client_tls = Arc::new(
                ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
                    .with_no_client_auth(),
            );
            let connector = TlsConnector::from(client_tls);
            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let (mut ws, _) = client_async(format!("wss://127.0.0.1:{}", addr.port()), tls)
                .await
                .unwrap();
            ws.send(Message::Binary(make_reg("dev-wss-only").into()))
                .await
                .unwrap();
            let resp = match ws.next().await.unwrap().unwrap() {
                Message::Binary(data) => data,
                other => panic!("unexpected wss frame: {other:?}"),
            };
            assert!(ResponseMessage::is_reg_response(&resp));
        }

        accept_task.abort();
    }
}
