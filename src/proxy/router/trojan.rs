use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha224};
use shadowsocks::relay::socks5::Address;
use std::io::{self, Cursor};
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::{client::TlsStream, TlsConnector};
use tokio_util::codec::{Decoder, Encoder, FramedRead, FramedWrite};

const CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;
const CRLF: &[u8; 2] = b"\r\n";

fn connector_with_roots(roots: rustls::RootCertStore) -> TlsConnector {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("ring supports the default TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

fn connector() -> &'static TlsConnector {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    CONNECTOR.get_or_init(|| {
        connector_with_roots(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
    })
}

pub(super) async fn connect(
    socket: TcpStream,
    server_name: &str,
    password: &str,
    target: &Address,
    udp: bool,
) -> io::Result<TlsStream<TcpStream>> {
    connect_with(connector(), socket, server_name, password, target, udp).await
}

async fn connect_with(
    connector: &TlsConnector,
    socket: TcpStream,
    server_name: &str,
    password: &str,
    target: &Address,
    udp: bool,
) -> io::Result<TlsStream<TcpStream>> {
    let name = ServerName::try_from(server_name.to_owned()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid Trojan TLS server name",
        )
    })?;
    let mut stream = connector.connect(name, socket).await?;
    send_request(&mut stream, password, target, udp).await?;
    Ok(stream)
}

async fn send_request(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    password: &str,
    target: &Address,
    udp: bool,
) -> io::Result<()> {
    let mut request = hex::encode(Sha224::digest(password.as_bytes())).into_bytes();
    request.extend_from_slice(CRLF);
    request.push(if udp { UDP_ASSOCIATE } else { CONNECT });
    target.write_to_buf(&mut request);
    request.extend_from_slice(CRLF);
    stream.write_all(&request).await?;
    stream.flush().await
}

type Stream = TlsStream<TcpStream>;

pub(super) struct Udp {
    reader: Mutex<FramedRead<ReadHalf<Stream>, UdpCodec>>,
    writer: Mutex<FramedWrite<WriteHalf<Stream>, UdpCodec>>,
}

impl Udp {
    pub(super) fn new(stream: Stream) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(FramedRead::new(reader, UdpCodec)),
            writer: Mutex::new(FramedWrite::new(writer, UdpCodec)),
        }
    }

    pub(super) async fn send(&self, address: &Address, payload: &[u8]) -> io::Result<usize> {
        self.writer.lock().await.send((address, payload)).await?;
        Ok(payload.len())
    }

    pub(super) async fn recv(&self, buffer: &mut [u8]) -> io::Result<(usize, Address)> {
        let (address, payload) = self.reader.lock().await.next().await.ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "Trojan UDP connection closed")
        })??;
        super::outbound::copy_udp_payload(buffer, &payload).map(|n| (n, address))
    }
}

struct UdpCodec;

impl Encoder<(&Address, &[u8])> for UdpCodec {
    type Error = io::Error;

    fn encode(
        &mut self,
        (address, payload): (&Address, &[u8]),
        dst: &mut BytesMut,
    ) -> io::Result<()> {
        let size = u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Trojan UDP payload too large")
        })?;
        address.write_to_buf(dst);
        dst.put_u16(size);
        dst.extend_from_slice(CRLF);
        dst.extend_from_slice(payload);
        Ok(())
    }
}

impl Decoder for UdpCodec {
    type Item = (Address, Bytes);
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<Self::Item>> {
        let addr_len = match src.first() {
            None => return Ok(None),
            Some(1) => 7,
            Some(4) => 19,
            Some(3) if src.len() < 2 => return Ok(None),
            Some(3) => 4 + usize::from(src[1]),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid Trojan UDP address type",
                ))
            }
        };
        let header_len = addr_len + 4;
        if src.len() < header_len {
            return Ok(None);
        }
        if &src[addr_len + 2..header_len] != CRLF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid Trojan UDP delimiter",
            ));
        }
        let size = u16::from_be_bytes([src[addr_len], src[addr_len + 1]]) as usize;
        if src.len() < header_len + size {
            return Ok(None);
        }
        let address =
            Address::read_cursor(&mut Cursor::new(&src[..addr_len])).map_err(io::Error::other)?;
        src.advance(header_len);
        Ok(Some((address, src.split_to(size).freeze())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn trojan_udp_round_trips_partial_and_consecutive_frames() {
        let mut codec = UdpCodec;
        for address in [
            Address::SocketAddress("127.0.0.1:53".parse().unwrap()),
            Address::SocketAddress("[::1]:53".parse().unwrap()),
            Address::DomainNameAddress("example.test".into(), 53),
        ] {
            let mut frame = BytesMut::new();
            codec.encode((&address, b"message"), &mut frame).unwrap();
            let mut partial = frame.split_to(frame.len() - 1);
            assert!(codec.decode(&mut partial).unwrap().is_none());
            partial.extend_from_slice(&frame);
            codec.encode((&address, b"next"), &mut partial).unwrap();
            let (peer, data) = codec.decode(&mut partial).unwrap().unwrap();
            assert_eq!(peer, address);
            assert_eq!(data.as_ref(), b"message");
            assert_eq!(
                codec.decode(&mut partial).unwrap().unwrap().1.as_ref(),
                b"next"
            );
            assert!(partial.is_empty());
        }
    }

    #[tokio::test]
    async fn trojan_tls_tcp_and_udp_and_wrong_server_name() -> io::Result<()> {
        let name = "outbound.example.test";
        let cert =
            rcgen::generate_simple_self_signed(vec![name.into()]).map_err(io::Error::other)?;
        let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(cert.cert.der().clone())
            .map_err(io::Error::other)?;
        let connector = connector_with_roots(roots);
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .map_err(io::Error::other)?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let upstream = listener.local_addr()?;
        let password = "trojan-test-password";
        let target = Address::SocketAddress("192.0.2.1:53".parse().unwrap());
        let server = async {
            for command in [CONNECT, UDP_ASSOCIATE] {
                let (socket, _) = listener.accept().await?;
                let mut tls = acceptor.accept(socket).await?;
                assert_eq!(tls.get_ref().1.server_name(), Some(name));
                let mut expected = hex::encode(Sha224::digest(password)).into_bytes();
                expected.extend_from_slice(&[13, 10, command, 1, 192, 0, 2, 1, 0, 53, 13, 10]);
                let mut header = vec![0; expected.len()];
                tls.read_exact(&mut header).await?;
                assert_eq!(header, expected);
                if command == CONNECT {
                    let mut message = [0; 4];
                    tls.read_exact(&mut message).await?;
                    assert_eq!(&message, b"ping");
                    tls.write_all(b"pong").await?;
                    tls.flush().await?;
                } else {
                    let mut message = [0; 15];
                    tls.read_exact(&mut message).await?;
                    assert_eq!(&message, b"\x01\xc0\0\x02\x01\0\x35\0\x04\r\nping");
                    tls.write_all(b"\x01\xc0\0\x02\x01\0\x35\0\x04\r\npong")
                        .await?;
                    tls.flush().await?;
                }
            }
            for _ in 0..2 {
                let (socket, _) = listener.accept().await?;
                assert!(acceptor.accept(socket).await.is_err());
            }
            Ok::<_, io::Error>(())
        };
        let client = async {
            let mut tcp = connect_with(
                &connector,
                TcpStream::connect(upstream).await?,
                name,
                password,
                &target,
                false,
            )
            .await?;
            tcp.write_all(b"ping").await?;
            tcp.flush().await?;
            let mut message = [0; 4];
            tcp.read_exact(&mut message).await?;
            assert_eq!(&message, b"pong");

            let udp = Udp::new(
                connect_with(
                    &connector,
                    TcpStream::connect(upstream).await?,
                    name,
                    password,
                    &target,
                    true,
                )
                .await?,
            );
            assert_eq!(udp.send(&target, b"ping").await?, 4);
            assert_eq!(udp.recv(&mut message).await?, (4, target.clone()));
            assert_eq!(&message, b"pong");

            assert!(connect_with(
                &connector,
                TcpStream::connect(upstream).await?,
                "wrong.example.test",
                password,
                &target,
                false
            )
            .await
            .is_err());
            // Production uses the public root store, which must reject this self-signed server.
            assert!(connect(
                TcpStream::connect(upstream).await?,
                name,
                password,
                &target,
                false
            )
            .await
            .is_err());
            Ok::<_, io::Error>(())
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::try_join!(server, client)
        })
        .await??;
        Ok(())
    }
}
