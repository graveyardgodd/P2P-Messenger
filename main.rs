use anyhow::Context;
use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, Key, KeyInit, Nonce};
use clap::Parser;
use serde::{Deserialize, Serialize};
use snow::{params::NoiseParams, Builder};
use std::{net::{SocketAddr, IpAddr}, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, split, ReadHalf, WriteHalf},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Mutex,
};
use tracing::{error, info};
use uuid::Uuid;
use rand::RngCore;

const DISCOVERY_PORT: u16 = 9001;
const DISCOVERY_INTERVAL: Duration = Duration::from_secs(2);
const FRAME_PREFIX_LEN: usize = 4;
const NONCE_LEN: usize = 12;

#[derive(Parser)]
struct Cli {
    #[arg(long, default_value = "0.0.0.0:9000")]
    listen: String,
}

#[derive(Serialize, Deserialize)]
struct DiscoveryPacket {
    id: String,
    addr: String,
    pubkey: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct PlainMessage {
    from: String,
    text: String,
    ts: u64,
}

struct PeerState {
    id: String,
    cipher: ChaCha20Poly1305,
    writer: Arc<Mutex<WriteHalf<TcpStream>>>,
}

fn get_local_ip() -> Option<IpAddr> {
    match std::net::UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => {
            if s.connect("1.1.1.1:80").is_ok() {
                if let Ok(local) = s.local_addr() {
                    return Some(local.ip());
                }
            }
            None
        }
        Err(_) => None,
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();
    let listen_addr: SocketAddr = cli.listen.parse().context("parse listen addr")?;
    info!("Listening on {}", listen_addr);

    let mut advertise_addr = listen_addr;
    if advertise_addr.ip().is_unspecified() {
        if let Some(ip) = get_local_ip() {
            advertise_addr = SocketAddr::new(ip, advertise_addr.port());
            info!("Advertising address set to {}", advertise_addr);
        } else {
            tracing::warn!("Could not determine local IP; advertising 0.0.0.0. Other peers may fail to connect.");
        }
    }

    let params: NoiseParams = "Noise_IK_25519_ChaChaPoly_BLAKE2s".parse().unwrap();
    let builder = Builder::new(params);
    let static_kp = builder.generate_keypair().unwrap();
    let local_private = static_kp.private;
    let local_public = static_kp.public.clone();

    let id = Uuid::new_v4().to_string();

    let peer_state: Arc<Mutex<Option<PeerState>>> = Arc::new(Mutex::new(None));

    let send_sock = UdpSocket::bind(("0.0.0.0", 0)).await?;
    send_sock.set_broadcast(true)?;
    let recv_sock = UdpSocket::bind(("0.0.0.0", DISCOVERY_PORT)).await?;

    let send_sock = Arc::new(send_sock);

    let id_clone = id.clone();
    let pubkey_clone = local_public.clone();
    let advertise_clone = advertise_addr.clone();
    let send_sock_clone = send_sock.clone();
    tokio::spawn(async move {
        broadcast_loop(send_sock_clone, id_clone, advertise_clone, pubkey_clone).await;
    });

    let peer_state_for_recv = peer_state.clone();
    let local_private_clone = local_private.clone();
    tokio::spawn(async move {
        receive_discovery_loop(recv_sock, peer_state_for_recv, local_private_clone).await;
    });

    let listener = TcpListener::bind(listen_addr).await?;
    let peer_state_for_listener = peer_state.clone();
    let local_private_clone2 = local_private.clone();
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, addr)) => {
                    info!("Incoming TCP from {}", addr);
                    let ps = peer_state_for_listener.clone();
                    let privk = local_private_clone2.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_incoming(stream, ps, privk).await {
                            error!("Incoming handler error: {:?}", e);
                        }
                    });
                }
                Err(e) => {
                    error!("Accept error: {:?}", e);
                }
            }
        }
    });

    loop {
        let line = tokio::task::spawn_blocking(|| {
            use std::io::{self, Write};
            print!("> ");
            let _ = io::Write::flush(&mut io::stdout());
            let mut s = String::new();
            if io::stdin().read_line(&mut s).is_ok() {
                s.trim().to_string()
            } else {
                "".to_string()
            }
        })
        .await?
        .trim()
        .to_string();

        if line.is_empty() {
            continue;
        }

        let guard = peer_state.lock().await;
        if let Some(ps) = &*guard {
            let msg = PlainMessage {
                from: "me".into(),
                text: line.clone(),
                ts: chrono::Utc::now().timestamp_millis() as u64,
            };
            let plain = serde_json::to_vec(&msg)?;
            let mut nonce_bytes = [0u8; NONCE_LEN];
            rand::thread_rng().fill_bytes(&mut nonce_bytes);
            let nonce = Nonce::from_slice(&nonce_bytes);
            let ciphertext = ps
                .cipher
                .encrypt(nonce, plain.as_ref())
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
            let mut frame = Vec::with_capacity(NONCE_LEN + ciphertext.len());
            frame.extend_from_slice(&nonce_bytes);
            frame.extend_from_slice(&ciphertext);
            let prefix = (frame.len() as u32).to_be_bytes();
            let mut w = ps.writer.lock().await;
            w.write_all(&prefix).await?;
            w.write_all(&frame).await?;
        } else {
            println!("No peer connected yet.");
        }
    }
}

async fn broadcast_loop(sock: Arc<UdpSocket>, id: String, listen: SocketAddr, pubkey: Vec<u8>) {
    loop {
        let pkt = DiscoveryPacket {
            id: id.clone(),
            addr: listen.to_string(),
            pubkey: pubkey.clone(),
        };
        if let Ok(s) = serde_json::to_vec(&pkt) {
            let _ = sock.send_to(&s, ("255.255.255.255", DISCOVERY_PORT)).await;
        }
        tokio::time::sleep(DISCOVERY_INTERVAL).await;
    }
}

async fn receive_discovery_loop(recv_sock: UdpSocket, peer_state: Arc<Mutex<Option<PeerState>>>, local_private: Vec<u8>) {
    let mut buf = vec![0u8; 1500];
    loop {
        match recv_sock.recv_from(&mut buf).await {
            Ok((n, _from)) => {
                if let Ok(pkt) = serde_json::from_slice::<DiscoveryPacket>(&buf[..n]) {
                    if pkt.addr.is_empty() {
                        continue;
                    }
                    let guard = peer_state.lock().await;
                    if guard.is_some() {
                        continue;
                    }
                    drop(guard);
                    if let Ok(addr) = pkt.addr.parse::<SocketAddr>() {
                        let privk = local_private.clone();
                        tokio::spawn(async move {
                            match TcpStream::connect(addr).await {
                                Ok(stream) => {
                                    info!("Connected to discovered peer {}", addr);
                                    if let Err(e) = handle_outgoing(stream, pkt, privk).await {
                                        error!("Outgoing handler error: {:?}", e);
                                    }
                                }
                                Err(e) => {
                                    info!("Connect to {} failed: {:?}", addr, e);
                                }
                            }
                        });
                    }
                }
            }
            Err(e) => {
                error!("Discovery recv error: {:?}", e);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn handle_incoming(stream: TcpStream, peer_state: Arc<Mutex<Option<PeerState>>>, local_private: Vec<u8>) -> anyhow::Result<()> {
    let (mut reader, writer) = split(stream);
    let params: NoiseParams = "Noise_IK_25519_ChaChaPoly_BLAKE2s".parse().unwrap();
    let mut builder = Builder::new(params).local_private_key(&local_private);
    let mut session = builder.build_responder()?;
    let mut buf = [0u8; 1024];
    let n = reader.read(&mut buf).await?;
    let mut out = vec![0u8; 512];
    let _ = session.read_message(&buf[..n], &mut out)?;
    let mut resp = vec![0u8; 512];
    let len = session.write_message(&[], &mut resp)?;
    let mut writer = writer;
    writer.write_all(&resp[..len]).await?;
    let hh = session.get_handshake_hash();
    let mut sym = vec![0u8; 32];
    sym.copy_from_slice(&hh[..32.min(hh.len())]);
    let key = Key::from_slice(&sym);
    let cipher = ChaCha20Poly1305::new(key);
    let peer_id = "peer_incoming".to_string();
    let writer_arc = Arc::new(Mutex::new(writer));
    {
        let mut guard = peer_state.lock().await;
        *guard = Some(PeerState {
            id: peer_id.clone(),
            cipher,
            writer: writer_arc.clone(),
        });
    }
    info!("Handshake complete (incoming). Peer id: {}", peer_id);
    read_encrypted_loop(reader, peer_state).await?;
    Ok(())
}

async fn handle_outgoing(mut stream: TcpStream, pkt: DiscoveryPacket, local_private: Vec<u8>) -> anyhow::Result<()> {
    let (reader, writer) = split(stream);
    let params: NoiseParams = "Noise_IK_25519_ChaChaPoly_BLAKE2s".parse().unwrap();
    let mut builder = Builder::new(params).local_private_key(&local_private);
    if !pkt.pubkey.is_empty() {
        builder = builder.remote_public_key(&pkt.pubkey);
    }
    let mut session = builder.build_initiator()?;
    let mut out = vec![0u8; 512];
    let len = session.write_message(&[], &mut out)?;
    let mut writer = writer;
    writer.write_all(&out[..len]).await?;
    let mut buf = [0u8; 1024];
    let mut reader = reader;
    let n = reader.read(&mut buf).await?;
    let mut tmp = vec![0u8; 512];
    let _ = session.read_message(&buf[..n], &mut tmp)?;
    let hh = session.get_handshake_hash();
    let mut sym = vec![0u8; 32];
    sym.copy_from_slice(&hh[..32.min(hh.len())]);
    let key = Key::from_slice(&sym);
    let cipher = ChaCha20Poly1305::new(key);
    info!("Handshake complete (outgoing). Peer id: {}", pkt.id);
    tokio::spawn(async move {
        if let Err(e) = read_encrypted_loop(reader, Arc::new(Mutex::new(None))).await {
            error!("read loop error (outgoing): {:?}", e);
        }
    });
    println!("Connected to peer {} at {}. (Outgoing connection established.)", pkt.id, pkt.addr);
    Ok(())
}

async fn read_encrypted_loop(mut reader: ReadHalf<TcpStream>, peer_state: Arc<Mutex<Option<PeerState>>>) -> anyhow::Result<()> {
    loop {
        let mut prefix = [0u8; FRAME_PREFIX_LEN];
        if let Err(_) = reader.read_exact(&mut prefix).await {
            info!("Peer disconnected (read loop)");
            let mut g = peer_state.lock().await;
            *g = None;
            break;
        }
        let len = u32::from_be_bytes(prefix) as usize;
        if len < NONCE_LEN {
            continue;
        }
        let mut frame = vec![0u8; len];
        reader.read_exact(&mut frame).await?;
        let nonce = Nonce::from_slice(&frame[..NONCE_LEN]);
        let ciph = &frame[NONCE_LEN..];
        let guard = peer_state.lock().await;
        if let Some(ps) = &*guard {
            if let Ok(plain) = ps.cipher.decrypt(nonce, ciph) {
                if let Ok(msg) = serde_json::from_slice::<PlainMessage>(&plain) {
                    println!("\n[{}] {}", msg.from, msg.text);
                    print!("> ");
                }
            }
        } else {
            continue;
        }
    }
    Ok(())
}
