use crate::server::control_server::handler::ControlHandler;
use crate::server::control_server::service::ControlService;
use crate::server::ws_crypto::{FrameCipher, WS_HANDSHAKE_TIMEOUT, WsServerCrypto};
use anyhow::{Context, bail};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{WebSocketStream, accept_async, tungstenite::Message};

pub struct WebSocketConfig {
    pub addr: SocketAddr,
    pub certs: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub ws_path: Option<String>,
}

pub async fn listen(
    ws_config: WebSocketConfig,
    control_service: ControlService,
) -> anyhow::Result<()> {
    let ws_crypto = WsServerCrypto::new(ws_config.certs.clone(), &ws_config.key)?;
    let ws_path = ws_config.ws_path.map(Arc::<str>::from);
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
        "WebSocket listening on: {} (WSS + encrypted plain WS)",
        ws_config.addr,
    );

    tokio::spawn(async move {
        ws_accept(tls_acceptor, ws_crypto, ws_path, listener, control_service).await;
    });

    Ok(())
}

async fn ws_accept(
    tls_acceptor: TlsAcceptor,
    ws_crypto: WsServerCrypto,
    ws_path: Option<Arc<str>>,
    listener: TcpListener,
    control_service: ControlService,
) {
    loop {
        let (stream, peer_addr) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                log::error!("websocket tcp accept error: {error}");
                tokio::time::sleep(crate::server::ACCEPT_ERROR_RETRY_DELAY).await;
                continue;
            }
        };
        log::info!("accept websocket connection: {peer_addr}");

        let tls_acceptor = tls_acceptor.clone();
        let ws_crypto = ws_crypto.clone();
        let ws_path = ws_path.clone();
        let control_service = control_service.clone();
        if let Err(e) = stream.set_nodelay(true) {
            log::debug!("set_nodelay error: {e:?}");
        }
        tokio::spawn(async move {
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
                        match tokio::time::timeout(WS_HANDSHAKE_TIMEOUT, accept_async(tls_stream))
                            .await
                        {
                            Ok(Ok(ws_stream)) => {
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
                    log::info!("accept ws: {peer_addr}");
                    crate::server::tcp_websocket::handle_plain_websocket(
                        peer_addr,
                        stream,
                        ws_crypto,
                        ws_path.as_deref(),
                        control_service,
                    )
                    .await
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
    mut ws_stream: WebSocketStream<S>,
    control_service: ControlService,
    cipher: Option<(FrameCipher, FrameCipher)>,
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

    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(data) = out_receiver.recv() => {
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

                else => {
                    break;
                }
            }
        }
        _ = ws_stream.close(None).await;
    });

    while let Ok(Some(buf)) =
        tokio::time::timeout(Duration::from_secs(20), in_receiver.recv()).await
    {
        handler.handle_data(buf).await?;
    }

    Ok(())
}
