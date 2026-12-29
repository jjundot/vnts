use crate::server::control_server::handler::ControlHandler;
use crate::server::control_server::service::ControlService;
use crate::server::ws_crypto::{
    FrameCipher, MAX_CONCURRENT_CONNECTIONS, MAX_CONCURRENT_WS_HANDSHAKES, WS_HANDSHAKE_TIMEOUT,
    WsServerCrypto, send_disguised_not_found, ws_protocol_config,
};
use anyhow::{Context, bail};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{WebSocketStream, accept_async_with_config, tungstenite::Message};

pub struct WebSocketConfig {
    pub addr: SocketAddr,
    pub certs: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub allow_plain_ws: bool,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
}

pub async fn listen(
    ws_config: WebSocketConfig,
    control_service: ControlService,
) -> anyhow::Result<()> {
    let ws_crypto = WsServerCrypto::new(ws_config.certs.clone(), &ws_config.key)?;
    let allow_plain_ws = ws_config.allow_plain_ws;
    let ws_path = ws_config.ws_path.map(Arc::<str>::from);
    let ws_host = ws_config.ws_host.map(Arc::<str>::from);
    let certs = ws_config.certs;
    let key = ws_config.key;

    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("TLS config error")?;

    let tls_acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::from_std(crate::utils::net::bind_tcp_listener(ws_config.addr)?)
        .context(format!("tcp bind error:{}", ws_config.addr))?;

    log::info!(
        "WebSocket listening on: {} ({})",
        ws_config.addr,
        if allow_plain_ws {
            "WSS + encrypted plain WS"
        } else {
            "WSS only"
        }
    );

    tokio::spawn(async move {
        ws_accept(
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

async fn ws_accept(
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
                log::error!("websocket tcp accept error: {error}");
                tokio::time::sleep(crate::server::ACCEPT_ERROR_RETRY_DELAY).await;
                continue;
            }
        };
        let Ok(conn_permit) = conn_limiter.clone().try_acquire_owned() else {
            log::warn!("websocket connection limit reached, rejecting {peer_addr}");
            drop(stream);
            continue;
        };
        let Ok(handshake_permit) = handshake_limiter.clone().try_acquire_owned() else {
            log::warn!("websocket handshake concurrency limit reached, rejecting {peer_addr}");
            drop(stream);
            drop(conn_permit);
            continue;
        };
        log::info!("accept websocket connection: {peer_addr}");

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
                _ => return,
            };

            let result = match peeked {
                0x16 => match tokio::time::timeout(
                    Duration::from_secs(10),
                    tls_acceptor.accept(stream),
                )
                .await
                {
                    Ok(Ok(tls_stream)) => {
                        log::info!("accept wss: {peer_addr}");
                        match tokio::time::timeout(
                            WS_HANDSHAKE_TIMEOUT,
                            accept_async_with_config(tls_stream, Some(ws_protocol_config())),
                        )
                        .await
                        {
                            Ok(Ok(ws_stream)) => {
                                drop(handshake_permit);
                                ws_stream_handle(peer_addr, ws_stream, control_service, None).await
                            }
                            Ok(Err(e)) => {
                                log::error!("websocket handshake error: {e}, peer_addr={peer_addr}");
                                Ok(())
                            }
                            Err(_) => {
                                log::error!("websocket handshake timeout, peer_addr={peer_addr}");
                                Ok(())
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        log::error!("tls accept error: {e}, peer_addr={peer_addr}");
                        Ok(())
                    }
                    Err(_) => {
                        log::error!("tls accept timeout, peer_addr={peer_addr}");
                        Ok(())
                    }
                },
                b'G' => {
                    if !allow_plain_ws {
                        log::debug!("rejecting plain ws:// while disabled, peer_addr={peer_addr}");
                        send_disguised_not_found(&mut stream).await;
                        Ok(())
                    } else {
                        log::info!("accept ws: {peer_addr}");
                        crate::server::tcp_websocket::handle_plain_websocket(
                            peer_addr,
                            stream,
                            ws_crypto,
                            ws_path.as_deref(),
                            ws_host.as_deref(),
                            control_service,
                            handshake_permit,
                        )
                        .await
                    }
                }
                other => {
                    log::debug!(
                        "rejecting unknown websocket first byte 0x{other:02x}, peer_addr={peer_addr}"
                    );
                    Ok(())
                }
            };

            if let Err(e) = result {
                log::error!("ws_stream_handle error:{:?}, peer_addr={peer_addr}", e);
            }
        });
    }
}

pub async fn ws_stream_handle<S>(
    addr: SocketAddr,
    ws_stream: WebSocketStream<S>,
    control_service: ControlService,
    cipher: Option<(FrameCipher, FrameCipher)>,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    ws_stream_handle_with_idle_timeout(
        addr,
        ws_stream,
        control_service,
        cipher,
        Duration::from_secs(20),
    )
    .await
}

async fn ws_stream_handle_with_idle_timeout<S>(
    addr: SocketAddr,
    mut ws_stream: WebSocketStream<S>,
    control_service: ControlService,
    cipher: Option<(FrameCipher, FrameCipher)>,
    idle_timeout: Duration,
) -> anyhow::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut send_cipher, mut recv_cipher) = match cipher {
        Some((send, recv)) => (Some(send), Some(recv)),
        None => (None, None),
    };

    let first = tokio::time::timeout(Duration::from_secs(5), ws_stream.next()).await;
    let Ok(first) = first else {
        bail!("websocket framed read timed out");
    };
    let Some(first) = first else {
        bail!("websocket connection closed before receiving first message");
    };
    let first_msg = first?;

    let raw_buf = match first_msg {
        Message::Binary(data) => data,
        Message::Close(_) => bail!("received close frame as first message"),
        _ => bail!("unexpected first message type"),
    };
    let buf = match &mut recv_cipher {
        Some(cipher) => cipher.decrypt_bytes(raw_buf)?,
        None => raw_buf,
    };

    if let Some(token) = crate::protocol::reverse_proxy::read_attach(&buf) {
        let (send, recv) = ws_stream.split();
        let send = send.with(move |bytes: Bytes| {
            let result = match &mut send_cipher {
                Some(cipher) => cipher
                    .encrypt(&bytes)
                    .map(Message::Binary)
                    .map_err(|e| tungstenite::Error::Io(std::io::Error::other(e))),
                None => Ok(Message::Binary(bytes)),
            };
            std::future::ready(result)
        });
        let recv = recv.filter_map(move |item| {
            let result = match item {
                Ok(Message::Binary(bytes)) => match &mut recv_cipher {
                    Some(cipher) => Some(
                        cipher
                            .decrypt_bytes(bytes)
                            .map_err(|e| tungstenite::Error::Io(std::io::Error::other(e))),
                    ),
                    None => Some(Ok(bytes)),
                },
                Ok(Message::Close(_)) => Some(Err(tungstenite::Error::ConnectionClosed)),
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            };
            std::future::ready(result)
        });
        return control_service.reverse_proxy.attach(token, send, recv);
    }

    let (out_sender, mut out_receiver) = tokio::sync::mpsc::channel(4096);
    let (in_sender, mut in_receiver) = tokio::sync::mpsc::channel(4096);

    let mut handler = ControlHandler::new(control_service, addr, out_sender.downgrade());
    handler.handle_reg(&buf).await?;
    drop(buf);

    let mut io_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = in_sender.closed() => {
                    break;
                }
                data = out_receiver.recv() => {
                    let Some(data) = data else {
                        break;
                    };
                    let wire = match &mut send_cipher {
                        Some(cipher) => match cipher.encrypt(&data) {
                            Ok(encrypted) => encrypted,
                            Err(e) => {
                                log::warn!("websocket encrypt error: {},addr={addr}", e);
                                break;
                            }
                        },
                        None => data,
                    };
                    if let Err(e) = ws_stream.feed(Message::Binary(wire)).await {
                        log::warn!("websocket send error: {},addr={addr}", e);
                        break;
                    }
                    let mut send_failed = false;
                    for _ in 1..32 {
                        match out_receiver.try_recv() {
                            Ok(next) => {
                                let wire = match &mut send_cipher {
                                    Some(cipher) => match cipher.encrypt(&next) {
                                        Ok(encrypted) => encrypted,
                                        Err(e) => {
                                            log::warn!("websocket encrypt error: {},addr={addr}", e);
                                            send_failed = true;
                                            break;
                                        }
                                    },
                                    None => next,
                                };
                                if let Err(e) = ws_stream.feed(Message::Binary(wire)).await {
                                    log::warn!("websocket send error: {},addr={addr}", e);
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
                    if let Err(e) = ws_stream.flush().await {
                        log::warn!("websocket flush error: {},addr={addr}", e);
                        break;
                    }
                }
                rs = ws_stream.next() => {
                    let Some(rs) = rs else { break; };
                    match rs {
                        Ok(msg) => {
                            match msg {
                                Message::Binary(data) => {
                                    let plain = match &mut recv_cipher {
                                        Some(cipher) => match cipher.decrypt_bytes(data) {
                                            Ok(decrypted) => decrypted,
                                            Err(e) => {
                                                log::warn!("websocket decrypt error: {},addr={addr}", e);
                                                break;
                                            }
                                        },
                                        None => data,
                                    };
                                    if let Err(_closed) = in_sender.send(plain.into()).await {
                                        break;
                                    }
                                }
                                Message::Close(_) => {
                                    log::info!("websocket closed by peer: {},addr={addr}", addr);
                                    break;
                                }
                                _ => {}
                            }
                        }
                        Err(e) => {
                            log::warn!("websocket read error: {},addr={addr}", e);
                            break;
                        }
                    }
                }
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), ws_stream.close(None)).await;
    });

    let mut handle_result = Ok(());
    while let Ok(Some(buf)) = tokio::time::timeout(idle_timeout, in_receiver.recv()).await {
        if let Err(err) = handler.handle_data(buf).await {
            handle_result = Err(err);
            break;
        }
    }
    drop(in_receiver);
    drop(handler);
    if tokio::time::timeout(Duration::from_secs(3), &mut io_task)
        .await
        .is_err()
    {
        io_task.abort();
    }

    handle_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::control_message::{
        ClientType, RegRequestMsg, RegistrationMode, RequestMessage, ResponseMessage,
    };
    use crate::server::control_server::service::NetworkWhitelist;
    use ipnet::Ipv4Net;
    use std::collections::HashMap;
    use tokio::net::TcpStream;
    use tokio_tungstenite::client_async;

    #[tokio::test]
    async fn ws_stream_handle_closes_socket_and_io_task_on_idle_timeout() {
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

        let server_task = tokio::spawn(async move {
            let (tcp, peer_addr) = listener.accept().await.unwrap();
            let ws_stream = accept_async_with_config(tcp, Some(ws_protocol_config()))
                .await
                .unwrap();
            ws_stream_handle_with_idle_timeout(
                peer_addr,
                ws_stream,
                control_service,
                None,
                Duration::from_millis(150),
            )
            .await
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut client_ws, _) = client_async(format!("ws://127.0.0.1:{}", addr.port()), tcp)
            .await
            .unwrap();
        let reg = RequestMessage::Reg(RegRequestMsg {
            client_type: ClientType::Vnt,
            network_code: "idle-net".to_string(),
            device_id: "idle-dev".to_string(),
            ip: None,
            name: "idle-dev".to_string(),
            version: "2.0.32".to_string(),
            key_sign: None,
            ip_variable: true,
            server_id: 0,
            registration_mode: RegistrationMode::Normal,
            advertised_subnets: Vec::new(),
            allow_ikev2: false,
            allow_wireguard: false,
            no_punch: false,
            subscription: None,
            client_instance_id: vec![2; 32],
        })
        .encode()
        .to_vec();
        client_ws.send(Message::Binary(reg.into())).await.unwrap();
        let resp = match client_ws.next().await.unwrap().unwrap() {
            Message::Binary(data) => data,
            other => panic!("unexpected reg reply: {other:?}"),
        };
        assert!(ResponseMessage::is_reg_response(&resp));

        // Send a non-binary Text frame and then stay silent: server must still
        // time out and close the WebSocket stream without leaking the background task.
        client_ws.send(Message::Text("keep-open".into())).await.unwrap();

        let next = tokio::time::timeout(Duration::from_secs(2), client_ws.next())
            .await
            .expect("client must observe server close promptly after idle timeout");
        assert!(
            matches!(next, None | Some(Ok(Message::Close(_))) | Some(Err(_))),
            "expected close/EOF after server idle timeout, got: {next:?}"
        );
        let server_res = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server ws_stream_handle must finish promptly")
            .unwrap();
        assert!(server_res.is_ok());
    }
}
