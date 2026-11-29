use shadowsocks::config::{ReplayAttackPolicy, ServerConfig, ServerType};
use shadowsocks::context::{Context, SharedContext};
use shadowsocks::crypto::CipherKind;
use shadowsocks::net::UdpSocket as ShadowUdpSocket;
use shadowsocks::relay::socks5::Address;
use shadowsocks::relay::tcprelay::proxy_stream::ProxyClientStream;
use shadowsocks::relay::udprelay::proxy_socket::{ProxySocket, UdpSocketType};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;

fn context() -> SharedContext {
    static CONTEXT: OnceLock<SharedContext> = OnceLock::new();
    CONTEXT
        .get_or_init(|| {
            let mut context = Context::new(ServerType::Local);
            context.set_replay_attack_policy(ReplayAttackPolicy::Reject);
            Arc::new(context)
        })
        .clone()
}

fn config(peer: SocketAddr, password: &str) -> io::Result<ServerConfig> {
    ServerConfig::new(peer, password, CipherKind::AES_128_GCM).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid Shadowsocks outbound configuration",
        )
    })
}

pub(super) async fn connect(
    socket: TcpStream,
    password: &str,
    target: Address,
) -> io::Result<ProxyClientStream<TcpStream>> {
    let config = config(socket.peer_addr()?, password)?;
    let mut stream = ProxyClientStream::from_stream(context(), socket, &config, target);
    // The first write sends the target header even when the destination speaks first.
    let _ = stream.write(&[]).await?;
    stream.flush().await?;
    Ok(stream)
}

pub(super) struct Udp {
    socket: ProxySocket<ShadowUdpSocket>,
    packet: Mutex<Vec<u8>>,
}

impl Udp {
    pub(super) fn new(socket: UdpSocket, password: &str) -> io::Result<Self> {
        let config = config(socket.peer_addr()?, password)?;
        Ok(Self {
            socket: ProxySocket::from_socket(
                UdpSocketType::Client,
                context(),
                &config,
                socket.into(),
            ),
            packet: Mutex::new(vec![0; 65_536]),
        })
    }

    pub(super) async fn send(&self, target: &Address, payload: &[u8]) -> io::Result<usize> {
        // AES-128-GCM adds a 16-byte salt and a 16-byte tag.
        if payload.len() + target.serialized_len() + 32 > 65_507 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Shadowsocks UDP payload too large",
            ));
        }
        self.socket.send(target, payload).await?;
        Ok(payload.len())
    }

    pub(super) async fn recv(&self, buffer: &mut [u8]) -> io::Result<(usize, Address)> {
        let mut packet = self.packet.lock().await;
        let (size, address, _) = self.socket.recv(&mut packet).await?;
        super::outbound::copy_udp_payload(buffer, &packet[..size]).map(|n| (n, address))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::routes::OutboundConfig;
    use crate::dns::DNSResolver;
    use crate::proxy::router::OutboundDialer;
    use shadowsocks::relay::tcprelay::proxy_stream::ProxyServerStream;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn shadowsocks_outbound_tcp_and_udp() -> io::Result<()> {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let upstream = tcp.local_addr()?;
        let udp = UdpSocket::bind(upstream).await?;
        let target: SocketAddr = "192.0.2.10:8080".parse().unwrap();
        let password = "ss-test-password";
        let server_config = config(upstream, password)?;
        let server_context = Arc::new(Context::new(ServerType::Server));
        let udp = ProxySocket::from_socket(
            UdpSocketType::Server,
            server_context.clone(),
            &server_config,
            ShadowUdpSocket::from(udp),
        );
        let server = async {
            let (socket, _) = tcp.accept().await?;
            let mut stream = ProxyServerStream::from_stream(
                server_context.clone(),
                socket,
                server_config.method(),
                server_config.key(),
            );
            assert_eq!(stream.handshake().await?, Address::SocketAddress(target));
            stream.write_all(b"helo").await?;
            stream.flush().await?;
            let mut message = [0; 4];
            stream.read_exact(&mut message).await?;
            assert_eq!(&message, b"ping");
            stream.write_all(b"pong").await?;
            stream.flush().await?;

            let mut packet = [0; 1024];
            let (size, peer, address, _) = udp.recv_from(&mut packet).await?;
            assert_eq!(address, Address::SocketAddress(target));
            assert_eq!(&packet[..size], b"udp ping");
            udp.send_to(peer, &address, b"udp pong").await?;

            let (socket, _) = tcp.accept().await?;
            let mut stream = ProxyServerStream::from_stream(
                server_context,
                socket,
                server_config.method(),
                server_config.key(),
            );
            assert!(stream.handshake().await.is_err());
            Ok::<_, io::Error>(())
        };
        let client = async {
            let outbound = OutboundConfig {
                outbound_type: "shadowsocks".into(),
                server: Some(upstream.ip().to_string()),
                port: Some(upstream.port()),
                cipher: Some("aes-128-gcm".into()),
                password: Some(password.into()),
                ..Default::default()
            };
            let dialer = OutboundDialer::new(Arc::new(DNSResolver::default()), None, None, false);
            let host = target.ip().to_string();
            let mut stream = dialer.dial(&outbound, &host, target.port(), None).await?;
            let mut message = [0; 4];
            stream.read_exact(&mut message).await?;
            assert_eq!(&message, b"helo");
            stream.write_all(b"ping").await?;
            stream.flush().await?;
            stream.read_exact(&mut message).await?;
            assert_eq!(&message, b"pong");

            let udp = dialer
                .dial_udp_outbound(&outbound, &host, target.port(), None)
                .await?;
            assert_eq!(udp.send(b"udp ping").await?, 8);
            let mut packet = [0; 8];
            assert_eq!(
                udp.recv(&mut packet).await?,
                (8, Address::SocketAddress(target))
            );
            assert_eq!(&packet, b"udp pong");

            let wrong_password = OutboundConfig {
                password: Some("incorrect".into()),
                ..outbound
            };
            let mut stream = dialer
                .dial(&wrong_password, &host, target.port(), None)
                .await?;
            assert!(stream.read_exact(&mut message).await.is_err());
            Ok::<_, io::Error>(())
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::try_join!(server, client)
        })
        .await??;
        Ok(())
    }
}
