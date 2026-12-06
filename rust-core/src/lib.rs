use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use jni::objects::{JClass, JString};
use jni::sys::jboolean;
use jni::JNIEnv;
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, http::HeaderValue, Message};
use x25519_dalek::{PublicKey, StaticSecret};

const PKT_HANDSHAKE_INIT: u8 = 0x01;
const PKT_HANDSHAKE_RESP: u8 = 0x02;
const PKT_DATA: u8 = 0x03;
const PKT_KEEPALIVE: u8 = 0x04;

const CMD_OPEN: u8 = 0x01;
const CMD_DATA: u8 = 0x02;
const CMD_CLOSE: u8 = 0x03;

static STOP_SIGNAL: Mutex<Option<Arc<Notify>>> = Mutex::new(None);

#[no_mangle]
pub extern "system" fn Java_com_serdar_axumvpn_VpnCore_startTunnel(
    mut env: JNIEnv,
    _class: JClass,
    j_url: JString,
    j_psk: JString,
) -> jboolean {
    let url: String = match env.get_string(&j_url) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };
    let psk: String = match env.get_string(&j_psk) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };

    let _ = rustls::crypto::ring::default_provider().install_default();
    let stop_notify = Arc::new(Notify::new());
    if let Ok(mut guard) = STOP_SIGNAL.lock() {
        *guard = Some(Arc::clone(&stop_notify));
    }

    let rt = match tokio::runtime::Runtime::new() {
        Ok(r) => r,
        Err(_) => return 0,
    };

    rt.block_on(async move {
        tokio::select! {
            _ = run_socks5(url, "127.0.0.1:1080".to_string(), psk) => {}
            _ = stop_notify.notified() => {}
        }
    });

    1
}

#[no_mangle]
pub extern "system" fn Java_com_serdar_axumvpn_VpnCore_stopTunnel(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Ok(mut guard) = STOP_SIGNAL.lock() {
        if let Some(n) = guard.take() {
            n.notify_waiters();
        }
    }
}

fn psk_header_token(psk: &[u8]) -> String {
    let hash: [u8; 32] = Sha256::digest(psk).into();
    hash.iter().map(|b| format!("{:02x}", b)).collect()
}

fn derive_session_key(my_secret: &StaticSecret, peer_pub: &PublicKey, psk: &[u8]) -> [u8; 32] {
    let shared = my_secret.diffie_hellman(peer_pub);
    let mut hasher = Sha256::new();
    hasher.update(shared.as_bytes());
    hasher.update(psk);
    hasher.finalize().into()
}

fn make_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    nonce
}

fn encrypt_data(cipher: &ChaCha20Poly1305, counter: u64, plaintext: &[u8]) -> Option<Vec<u8>> {
    let nonce_bytes = make_nonce(counter);
    let ct = cipher.encrypt(Nonce::from_slice(&nonce_bytes), plaintext).ok()?;
    let mut frame = Vec::with_capacity(9 + ct.len());
    frame.push(PKT_DATA);
    frame.extend_from_slice(&counter.to_le_bytes());
    frame.extend_from_slice(&ct);
    Some(frame)
}

fn decrypt_data(cipher: &ChaCha20Poly1305, frame: &[u8], last_counter: &mut u64) -> Option<Vec<u8>> {
    if frame.len() <= 9 || frame[0] != PKT_DATA {
        return None;
    }
    let cnt = u64::from_le_bytes(frame[1..9].try_into().ok()?);
    if cnt <= *last_counter {
        return None;
    }
    let nonce_bytes = make_nonce(cnt);
    let pt = cipher.decrypt(Nonce::from_slice(&nonce_bytes), &frame[9..]).ok()?;
    *last_counter = cnt;
    Some(pt)
}

fn encode_proxy_msg(cmd: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(cmd);
    out.extend_from_slice(&stream_id.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_proxy_msg(data: &[u8]) -> Option<(u8, u32, &[u8])> {
    if data.len() < 5 {
        return None;
    }
    let cmd = data[0];
    let stream_id = u32::from_le_bytes(data[1..5].try_into().ok()?);
    Some((cmd, stream_id, &data[5..]))
}

async fn run_socks5(url: String, bind: String, psk: String) -> Result<(), Box<dyn std::error::Error>> {
    let mut req = url.as_str().into_client_request()?;
    let token = psk_header_token(psk.as_bytes());
    req.headers_mut().insert("X-Tunnel-Key", HeaderValue::from_str(&token)?);

    let (ws_stream, _) = connect_async(req).await?;
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    let my_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let my_pub = PublicKey::from(&my_secret);

    let mut init_pkt = Vec::with_capacity(33);
    init_pkt.push(PKT_HANDSHAKE_INIT);
    init_pkt.extend_from_slice(my_pub.as_bytes());
    ws_tx.send(Message::Binary(init_pkt.into())).await?;

    let resp = match ws_rx.next().await {
        Some(Ok(Message::Binary(data))) if data.len() == 37 && data[0] == PKT_HANDSHAKE_RESP => data,
        _ => return Err("Invalid handshake".into()),
    };

    let mut peer_pub_bytes = [0u8; 32];
    peer_pub_bytes.copy_from_slice(&resp[1..33]);
    let session_key = derive_session_key(&my_secret, &PublicKey::from(peer_pub_bytes), psk.as_bytes());
    let cipher = Arc::new(ChaCha20Poly1305::new((&session_key).into()));

    let streams: Arc<DashMap<u32, mpsc::Sender<Vec<u8>>>> = Arc::new(DashMap::new());
    let (ws_out_tx, mut ws_out_rx) = mpsc::channel::<Vec<u8>>(1024);

    let cipher_out = Arc::clone(&cipher);
    tokio::spawn(async move {
        let mut tx_counter = 1u64;
        let mut keepalive = tokio::time::interval(Duration::from_secs(25));
        loop {
            tokio::select! {
                Some(plain_msg) = ws_out_rx.recv() => {
                    if let Some(frame) = encrypt_data(&cipher_out, tx_counter, &plain_msg) {
                        tx_counter += 1;
                        if ws_tx.send(Message::Binary(frame.into())).await.is_err() {
                            break;
                        }
                    }
                }
                _ = keepalive.tick() => {
                    if ws_tx.send(Message::Binary(vec![PKT_KEEPALIVE].into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let streams_in = Arc::clone(&streams);
    tokio::spawn(async move {
        let mut last_rx_cnt = 0u64;
        while let Some(Ok(msg)) = ws_rx.next().await {
            if let Message::Binary(data) = msg {
                if data.is_empty() || data[0] == PKT_KEEPALIVE {
                    continue;
                }
                if data[0] == PKT_DATA {
                    if let Some(pt) = decrypt_data(&cipher, &data, &mut last_rx_cnt) {
                        if let Some((cmd, stream_id, payload)) = decode_proxy_msg(&pt) {
                            match cmd {
                                CMD_DATA => {
                                    if let Some(tx) = streams_in.get(&stream_id).map(|r| r.clone()) {
                                        let _ = tx.send(payload.to_vec()).await;
                                    }
                                }
                                CMD_CLOSE => {
                                    streams_in.remove(&stream_id);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    });

    let listener = TcpListener::bind(&bind).await?;
    let next_id = Arc::new(AtomicU32::new(1));

    loop {
        let (socket, _) = listener.accept().await?;
        let streams_map = Arc::clone(&streams);
        let out_tx = ws_out_tx.clone();
        let id_gen = Arc::clone(&next_id);
        tokio::spawn(async move {
            let _ = handle_socks5_conn(socket, streams_map, out_tx, id_gen).await;
        });
    }
}

async fn handle_socks5_conn(
    mut tcp: TcpStream,
    streams: Arc<DashMap<u32, mpsc::Sender<Vec<u8>>>>,
    out_tx: mpsc::Sender<Vec<u8>>,
    next_id: Arc<AtomicU32>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut head = [0u8; 2];
    tcp.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    tcp.read_exact(&mut methods).await?;
    tcp.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    tcp.read_exact(&mut req).await?;
    if req[1] != 0x01 {
        tcp.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            tcp.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            tcp.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            tcp.read_exact(&mut dom).await?;
            String::from_utf8_lossy(&dom).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            tcp.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => return Ok(()),
    };

    let mut port_buf = [0u8; 2];
    tcp.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);
    let target = format!("{}:{}", host, port);

    tcp.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;

    let stream_id = next_id.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    streams.insert(stream_id, tx);

    if out_tx.send(encode_proxy_msg(CMD_OPEN, stream_id, target.as_bytes())).await.is_err() {
        streams.remove(&stream_id);
        return Ok(());
    }

    let (mut r, mut w) = tcp.into_split();
    let out_r = out_tx.clone();
    let mut t_read = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        while let Ok(n) = r.read(&mut buf).await {
            if n == 0 { break; }
            if out_r.send(encode_proxy_msg(CMD_DATA, stream_id, &buf[..n])).await.is_err() {
                break;
            }
        }
    });

    let mut t_write = tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if w.write_all(&chunk).await.is_err() {
                break;
            }
        }
    });

    tokio::select! {
        _ = (&mut t_read) => t_write.abort(),
        _ = (&mut t_write) => t_read.abort(),
    }

    streams.remove(&stream_id);
    let _ = out_tx.send(encode_proxy_msg(CMD_CLOSE, stream_id, &[])).await;
    Ok(())
}
