//! Use QUIC without encryption.
//!
//! # Features
//!
//! `quinn-proto` needs a crypto backend for its randomized handshake token key, so at least one of
//! these features must be enabled. Packets are plaintext with either.
//!
//! - `ring` (default): selects *ring*. It takes precedence if both features are enabled.
//! - `aws-lc-rs`: selects aws-lc-rs. Use `default-features = false, features = ["aws-lc-rs"]` for a
//!   build without *ring*.

#[cfg(not(any(feature = "ring", feature = "aws-lc-rs")))]
compile_error!("quinn-plaintext needs the `ring` or `aws-lc-rs` feature");

use std::{hash::Hasher, sync::Arc};

use bytes::BytesMut;

use quinn_proto::{
    crypto::{self, CryptoError, HeaderKey},
    transport_parameters, ConnectionId, Side, TransportError,
};
use seahash::SeaHasher;
use tracing::{error, trace};

/// Sets up a basic [`quinn::ServerConfig`] for use with plaintext cryptography.
///
/// # Examples
///
/// ```
/// let server = quinn::Endpoint::server(quinn_plaintext::server_config(), "[::]:0".parse().expect("failed to parse address"));
/// ```
// Without a provider `with_crypto` does not exist; leave only the `compile_error!` above.
#[cfg(any(feature = "ring", feature = "aws-lc-rs"))]
pub fn server_config() -> quinn_proto::ServerConfig {
    quinn_proto::ServerConfig::with_crypto(Arc::new(PlaintextServerConfig::new()))
}

/// Sets up a basic [`quinn::ClientConfig`] for use with plaintext cryptography.
///  
/// # Examples
///
/// ```no_run
/// let mut client = quinn::Endpoint::client("[::]:0".parse().expect("failed to parse address")).expect("failed to create client");
/// client.set_default_client_config(quinn_plaintext::client_config());
/// ```
pub fn client_config() -> quinn_proto::ClientConfig {
    quinn_proto::ClientConfig::new(Arc::new(PlaintextClientConfig::new()))
}

pub struct PlaintextHeaderKey {
    side: Side,
}

impl PlaintextHeaderKey {
    pub fn new(side: Side) -> Self {
        Self { side }
    }
}

impl HeaderKey for PlaintextHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        trace!(side = ?self.side, "HeaderKey::decrypt pn_offset: {pn_offset}");
        trace!(side = ?self.side, "packet: {packet:?}");
        // do nothing
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        trace!(side = ?self.side, "HeaderKey::encrypt pn_offset: {pn_offset}");
        trace!(side = ?self.side, "packet: {packet:?}");
        // do nothing
    }

    fn sample_size(&self) -> usize {
        trace!(side = ?self.side, "HeaderKey::sample_size");
        0
    }
}

pub struct PlaintextPacketKey {
    side: Side,
}

impl PlaintextPacketKey {
    fn new(side: Side) -> Self {
        Self { side }
    }
}

#[derive(Default)]
pub struct PlaintextClientConfig;

impl PlaintextClientConfig {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Default)]
pub struct PlaintextServerConfig;

impl PlaintextServerConfig {
    pub fn new() -> Self {
        Self
    }
}

fn crypto_keys(side: Side) -> crypto::Keys {
    crypto::Keys {
        header: crypto_header_keypair(side),
        packet: crypto_packet_keypair(side),
    }
}

fn crypto_header_keypair(side: Side) -> crypto::KeyPair<Box<dyn crypto::HeaderKey>> {
    crypto::KeyPair {
        local: Box::new(PlaintextHeaderKey::new(side)),
        remote: Box::new(PlaintextHeaderKey::new(side)),
    }
}

fn crypto_packet_keypair(side: Side) -> crypto::KeyPair<Box<dyn crypto::PacketKey>> {
    crypto::KeyPair {
        local: Box::new(PlaintextPacketKey::new(side)),
        remote: Box::new(PlaintextPacketKey::new(side)),
    }
}

/// A plaintext session which does not perform packet encryption/decryption
pub struct PlaintextSession {
    side: Side,
    params: transport_parameters::TransportParameters,
    peer_params: Option<transport_parameters::TransportParameters>,
    wrote_transporter_params: bool,
    initial_keys: Option<crypto::Keys>,
    handshake_keys: Option<crypto::Keys>,
}

impl PlaintextSession {
    fn new(side: Side, params: transport_parameters::TransportParameters) -> Self {
        Self {
            side,
            params,
            peer_params: None,
            wrote_transporter_params: false,
            initial_keys: Some(crypto_keys(side)),
            handshake_keys: Some(crypto_keys(side)),
        }
    }
}

// forward all calls to inner except those related to packet encryption/decryption
impl crypto::Session for PlaintextSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, _side: Side) -> crypto::Keys {
        trace!(side = ?self.side, "initial_keys dst_cid: {dst_cid}");
        crypto_keys(self.side)
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        trace!(side = ?self.side, "handshake_data");
        self.peer_params
            .map(|tp| Box::new(tp) as Box<dyn std::any::Any>)
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        trace!(side = ?self.side, "peer_identity");
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        trace!(side = ?self.side, "early_crypto");
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        trace!(side = ?self.side, "early_data_accepted");
        Some(false)
    }

    fn is_handshaking(&self) -> bool {
        trace!(side = ?self.side, "is_handshaking");
        self.peer_params.is_none()
            || !self.wrote_transporter_params
                && (self.initial_keys.is_some() || self.handshake_keys.is_some())
    }

    fn read_handshake(&mut self, mut buf: &[u8]) -> Result<bool, TransportError> {
        trace!(side = ?self.side, "read_handshake {buf:?}");

        if self.peer_params.is_none() {
            self.peer_params = Some(transport_parameters::TransportParameters::read(
                self.side, &mut buf,
            )?);
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(
        &self,
    ) -> Result<Option<transport_parameters::TransportParameters>, TransportError> {
        trace!(side = ?self.side, "transport_parameters");
        Ok(self.peer_params)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<crypto::Keys> {
        if self.side.is_client() && !self.wrote_transporter_params {
            self.params.write(buf);
            self.wrote_transporter_params = true;
            trace!("wrote data: {buf:?}");
        }

        trace!(side = ?self.side, "write_handshake");

        match self.initial_keys.take().or_else(|| {
            self.handshake_keys.take().map(|k| {
                if self.side.is_server() && !self.wrote_transporter_params {
                    self.params.write(buf);
                    self.wrote_transporter_params = true;
                    trace!("wrote data: {buf:?}");
                }
                trace!("taking handshake keys");
                k
            })
        }) {
            Some(k) => Some(k),
            None => {
                trace!("returning None");
                None
            }
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<crypto::KeyPair<Box<dyn crypto::PacketKey>>> {
        trace!(side = ?self.side, "next_1rtt_keys");
        Some(crypto_packet_keypair(self.side))
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, _header: &[u8], _payload: &[u8]) -> bool {
        trace!(side = ?self.side, "is_valid_retry orig_dst_cid: {orig_dst_cid}");
        true
    }

    fn export_keying_material(
        &self,
        _output: &mut [u8],
        _label: &[u8],
        _context: &[u8],
    ) -> Result<(), crypto::ExportKeyingMaterialError> {
        trace!(side = ?self.side, "export_keying_material");
        Ok(())
    }
}

impl crypto::ClientConfig for PlaintextClientConfig {
    fn start_session(
        self: std::sync::Arc<Self>,
        version: u32,
        server_name: &str,
        params: &transport_parameters::TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, quinn_proto::ConnectError> {
        trace!("ClientConfig::start_session version: {version}, server_name: {server_name}, params: {params:?}");
        Ok(Box::new(PlaintextSession::new(Side::Client, *params)))
    }
}

impl crypto::ServerConfig for PlaintextServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<crypto::Keys, crypto::UnsupportedVersion> {
        trace!("ServerConfig::initial_keys version: {version}, dst_cid: {dst_cid:?}, side: Server");
        Ok(crypto_keys(Side::Server))
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        trace!("ServerConfig::retry_tag version: {version}, orig_dst_cid: {orig_dst_cid:?}, packet: {packet:?}");

        [0u8; 16]
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &transport_parameters::TransportParameters,
    ) -> Box<dyn crypto::Session> {
        trace!("ServerConfig::start_session version: {version}, params: {params:?}");
        Box::new(PlaintextSession::new(Side::Server, *params))
    }
}

fn compute_checksum(header: &[u8], payload: &[u8]) -> u64 {
    let mut hasher = SeaHasher::default();
    hasher.write_u64(header.len() as u64);
    hasher.write(header);
    hasher.write_u64(payload.len() as u64);
    hasher.write(payload);
    hasher.finish()
}

// forward all calls to inner except those related to packet encryption/decryption
impl crypto::PacketKey for PlaintextPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        trace!(side = ?self.side, "PacketKey::encrypt packet: {packet}, header_len: {header_len}");
        let (header, payload_tag) = buf.split_at_mut(header_len);
        trace!(side = ?self.side, "header: {header:?}");
        trace!(side = ?self.side, "payload_tag: {payload_tag:?}");
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_tag.len() - self.tag_len());
        trace!("tag_storage: {tag_storage:?}");
        let checksum = compute_checksum(header, payload);
        trace!("checksum: {checksum:?}");
        tag_storage.copy_from_slice(&checksum.to_be_bytes());
        trace!("tag_storage (after put): {tag_storage:?}");
        // do nothing
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        trace!(side = ?self.side, "PacketKey::decrypt packet: {packet}, header: {header:?}");

        let Some(plain_len) = payload.len().checked_sub(self.tag_len()) else {
            trace!(
                side = ?self.side,
                "payload too short for checksum tag: {} < {}",
                payload.len(),
                self.tag_len()
            );
            return Err(CryptoError);
        };
        let (plain, tag_storage) = payload.split_at(plain_len);

        trace!(side = ?self.side, "payload: {plain:?}");
        trace!(side = ?self.side, "tag_storage: {tag_storage:?}");

        let checksum = compute_checksum(header, plain);

        let Ok(tag) = tag_storage.try_into() else {
            return Err(CryptoError);
        };
        let expected = u64::from_be_bytes(tag);
        if checksum != expected {
            error!(side = ?self.side, "checksum mismatch, expected {expected}, got: {checksum}");
            return Err(CryptoError);
        }

        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        trace!(side = ?self.side, "PacketKey::tag_len");
        8
    }

    fn confidentiality_limit(&self) -> u64 {
        trace!(side = ?self.side, "PacketKey::confidentiality_limit");
        u64::MAX
    }

    fn integrity_limit(&self) -> u64 {
        trace!(side = ?self.side, "PacketKey::integrity_limit");
        1 << 36
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn basic_test() {
        _ = tracing_subscriber::fmt::try_init();

        let server_config =
            quinn::ServerConfig::with_crypto(Arc::new(PlaintextServerConfig::new()));
        let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap())
            .expect("could not create endpoint server");

        let addr = server
            .local_addr()
            .expect("could not get server local addr");

        let test_data = b"hello world";

        let server_fut = async move {
            println!("server waiting to accept...");
            let connecting = server.accept().await.expect("did not accept a conn!");
            println!("accepted: {connecting:?}");
            let conn = connecting
                .await
                .expect("could not complete connection accept");

            println!("completed accept: {conn:?}");

            let mut recv = conn
                .accept_uni()
                .await
                .expect("could not accept uni stream");

            println!("ACCEPTED UNI STREAM");

            let mut b = vec![0u8; test_data.len()];
            recv.read_exact(&mut b)
                .await
                .expect("could not test string");

            b
        };

        let client_fut = async move {
            let client_config = quinn::ClientConfig::new(Arc::new(PlaintextClientConfig::new()));
            let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
                .expect("could not create endpoint client");

            let conn = client
                .connect_with(client_config, addr, "plaintext.test")
                .expect("could not create connection future")
                .await
                .expect("could not connect to server");

            println!("OPENING UNI STREAM");

            let mut send = conn.open_uni().await.unwrap();

            println!("opened a unidirectional stream");

            send.write_all(test_data).await.unwrap();
            send.finish().unwrap();
            send.stopped().await.unwrap();
        };

        let (buf, _) = tokio::join!(server_fut, client_fut);

        assert_eq!(buf, test_data);
    }

    fn build_initial_datagram(
        dcid: &[u8; 8],
        payload_without_tag: &[u8],
        tag_mode: Option<bool>,
    ) -> Vec<u8> {
        let tag_len = if tag_mode.is_some() { 8 } else { 0 };
        let pn = [0u8; 4];
        let payload_and_pn_len = pn.len() + payload_without_tag.len() + tag_len;
        assert!(payload_and_pn_len < 16384);

        let mut packet = Vec::with_capacity(1200);
        // Long header, fixed bit, Initial (v1), 4-byte packet number (0x03)
        packet.push(0xc3);
        // QUIC v1
        packet.extend_from_slice(&1u32.to_be_bytes());
        // DCID (8 bytes)
        packet.push(dcid.len() as u8);
        packet.extend_from_slice(dcid);
        // SCID (8 bytes)
        let scid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        packet.push(scid.len() as u8);
        packet.extend_from_slice(&scid);
        // Token length = 0
        packet.push(0x00);
        // Length varint (2-byte encoding)
        packet.extend_from_slice(&((payload_and_pn_len as u16) | 0x4000).to_be_bytes());
        // 4-byte packet number
        packet.extend_from_slice(&pn);

        let header_len = packet.len();
        packet.extend_from_slice(payload_without_tag);

        if let Some(valid_tag) = tag_mode {
            let (header, plain) = packet.split_at(header_len);
            let mut checksum = compute_checksum(header, plain);
            if !valid_tag {
                checksum ^= 1;
            }
            packet.extend_from_slice(&checksum.to_be_bytes());
        }

        if packet.len() < 1200 {
            packet.resize(1200, 0);
        }
        packet
    }

    fn init_test_tracing() {
        let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    }

    async fn send_client_message(addr: std::net::SocketAddr, msg: &[u8]) {
        let client_config = quinn::ClientConfig::new(Arc::new(PlaintextClientConfig::new()));
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
            .expect("could not create endpoint client");

        let conn = client
            .connect_with(client_config, addr, "plaintext.test")
            .expect("could not create connection future")
            .await
            .expect("could not connect to server");

        let mut send = conn.open_uni().await.unwrap();
        send.write_all(msg).await.unwrap();
        send.finish().unwrap();
        send.stopped().await.unwrap();
    }

    #[test]
    fn checksum_is_portable_and_matches_64bit_v0_3_0() {
        // Architecture-independent golden test vector (identical on 32-bit and 64-bit targets)
        let mut expected_hasher = SeaHasher::default();
        expected_hasher.write(&4u64.to_le_bytes());
        expected_hasher.write(b"head");
        expected_hasher.write(&7u64.to_le_bytes());
        expected_hasher.write(b"payload");
        let expected = expected_hasher.finish();

        assert_eq!(compute_checksum(b"head", b"payload"), expected);
        // Domain separation between header and payload
        assert_ne!(
            compute_checksum(b"ab", b"cd"),
            compute_checksum(b"a", b"bcd")
        );

        #[cfg(target_pointer_width = "64")]
        {
            use std::hash::Hash;

            for header_len in [0usize, 1, 7, 8, 29, 64] {
                for payload_len in [0usize, 1, 7, 8, 31, 1200] {
                    let header: Vec<u8> = (0..header_len).map(|i| (i * 3 + 1) as u8).collect();
                    let payload: Vec<u8> = (0..payload_len).map(|i| (i * 7 + 5) as u8).collect();

                    let mut legacy = SeaHasher::default();
                    header.as_slice().hash(&mut legacy);
                    payload.as_slice().hash(&mut legacy);

                    assert_eq!(
                        compute_checksum(&header, &payload),
                        legacy.finish(),
                        "mismatch for header_len={header_len}, payload_len={payload_len}"
                    );
                }
            }
        }
    }

    #[test]
    fn decrypt_rejects_short_payloads() {
        init_test_tracing();

        let key = PlaintextPacketKey::new(Side::Server);
        let header = b"test-header";

        for len in 0..crypto::PacketKey::tag_len(&key) {
            let mut payload = BytesMut::from(&vec![0xabu8; len][..]);
            assert!(
                crypto::PacketKey::decrypt(&key, 0, header, &mut payload).is_err(),
                "payload of len {len} should fail decryption without panicking"
            );
        }

        let mut buf = Vec::from(&header[..]);
        buf.extend_from_slice(b"hello");
        buf.extend_from_slice(&[0u8; 8]);
        crypto::PacketKey::encrypt(&key, 0, &mut buf, header.len());

        let mut valid_payload = BytesMut::from(&buf[header.len()..]);
        let mut wrong_payload = valid_payload.clone();
        wrong_payload[0] ^= 0xff;

        assert!(crypto::PacketKey::decrypt(&key, 0, header, &mut wrong_payload).is_err());
        assert!(crypto::PacketKey::decrypt(&key, 0, header, &mut valid_payload).is_ok());
        assert_eq!(&valid_payload[..], b"hello");
    }

    #[test]
    fn read_handshake_rejects_malformed_transport_params() {
        init_test_tracing();

        for side in [Side::Server, Side::Client] {
            let default_params =
                transport_parameters::TransportParameters::read(Side::Server, &mut &[][..])
                    .unwrap();
            let mut session = PlaintextSession::new(side, default_params);

            // Truncated parameter: ID 0x01 (max_idle_timeout), length 4, only 1 value byte
            let err = crypto::Session::read_handshake(&mut session, &[0x01, 0x04, 0xaa])
                .expect_err("truncated transport parameters must return an error");
            assert_eq!(
                err.code,
                quinn_proto::TransportErrorCode::TRANSPORT_PARAMETER_ERROR
            );
        }
    }

    #[tokio::test]
    async fn short_initial_payload_does_not_crash_server() {
        init_test_tracing();

        let server = quinn::Endpoint::server(server_config(), "127.0.0.1:0".parse().unwrap())
            .expect("could not create endpoint server");
        let addr = server.local_addr().unwrap();

        let bad_accept = tokio::spawn({
            let server = server.clone();
            async move {
                let incoming = server.accept().await.expect("expected incoming");
                tokio::spawn(async move { incoming.await })
                    .await
                    .expect("accept task panicked")
            }
        });

        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // 3-byte payload (< 8-byte checksum tag)
        let dgram = build_initial_datagram(&[1, 2, 3, 4, 5, 6, 7, 8], &[0, 0, 0], None);
        sock.send_to(&dgram, addr).await.unwrap();

        let res = bad_accept.await.expect("outer task panicked");
        assert!(res.is_err(), "short payload initial must be rejected");

        // Verify the endpoint is still healthy and accepts a normal client afterwards
        let expected = b"hello after short packet";
        let server_fut = async {
            let incoming = server.accept().await.expect("server closed unexpectedly");
            let conn = incoming.await.expect("valid client handshake failed");
            let mut recv = conn.accept_uni().await.unwrap();
            let mut buf = vec![0u8; expected.len()];
            recv.read_exact(&mut buf).await.unwrap();
            buf
        };
        let (received, _) = tokio::join!(server_fut, send_client_message(addr, expected));
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn truncated_transport_params_do_not_crash_server() {
        init_test_tracing();

        let server = quinn::Endpoint::server(server_config(), "127.0.0.1:0".parse().unwrap())
            .expect("could not create endpoint server");
        let addr = server.local_addr().unwrap();

        let bad_accept = tokio::spawn({
            let server = server.clone();
            async move {
                let incoming = server.accept().await.expect("expected incoming");
                tokio::spawn(async move { incoming.await })
                    .await
                    .expect("accept task panicked")
            }
        });

        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // CRYPTO frame (0x06), offset 0, len 3, with truncated transport parameter (id 0x01, len 4, 1 byte)
        let crypto_frame = [0x06, 0x00, 0x03, 0x01, 0x04, 0xaa];
        let dgram = build_initial_datagram(&[8, 7, 6, 5, 4, 3, 2, 1], &crypto_frame, Some(true));
        sock.send_to(&dgram, addr).await.unwrap();

        let res = bad_accept.await.expect("outer task panicked");
        assert!(
            res.is_err(),
            "truncated transport parameters must be rejected"
        );

        // Verify the endpoint is still healthy and accepts a normal client afterwards
        let expected = b"hello after truncated params";
        let server_fut = async {
            let incoming = server.accept().await.expect("server closed unexpectedly");
            let conn = incoming.await.expect("valid client handshake failed");
            let mut recv = conn.accept_uni().await.unwrap();
            let mut buf = vec![0u8; expected.len()];
            recv.read_exact(&mut buf).await.unwrap();
            buf
        };
        let (received, _) = tokio::join!(server_fut, send_client_message(addr, expected));
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn malformed_and_random_initial_packets_do_not_crash_server() {
        init_test_tracing();

        let server = quinn::Endpoint::server(server_config(), "127.0.0.1:0".parse().unwrap())
            .expect("could not create endpoint server");
        let addr = server.local_addr().unwrap();

        let (msg_tx, mut msg_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let server_loop = tokio::spawn({
            let server = server.clone();
            async move {
                while let Some(incoming) = server.accept().await {
                    let msg_tx = msg_tx.clone();
                    tokio::spawn(async move {
                        if let Ok(conn) = incoming.await {
                            if let Ok(mut recv) = conn.accept_uni().await {
                                if let Ok(data) = recv.read_to_end(1024).await {
                                    let _ = msg_tx.send(data);
                                }
                            }
                        }
                    });
                }
            }
        });

        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut next_cid = 100u64;
        let mut alloc_dcid = || {
            next_cid += 1;
            next_cid.to_be_bytes()
        };

        // Send all four packet types (short payload, truncated params + valid tag, wrong tag, valid client) 3 times
        for round in 0..3u8 {
            let short = build_initial_datagram(&alloc_dcid(), &[0, 0, 0], None);
            sock.send_to(&short, addr).await.unwrap();

            let truncated = build_initial_datagram(
                &alloc_dcid(),
                &[0x06, 0x00, 0x03, 0x01, 0x04, 0xaa],
                Some(true),
            );
            sock.send_to(&truncated, addr).await.unwrap();

            let wrong_tag =
                build_initial_datagram(&alloc_dcid(), &[0x06, 0x00, 0x02, 0x1b, 0x00], Some(false));
            sock.send_to(&wrong_tag, addr).await.unwrap();

            let msg = [b'o', b'k', round];
            send_client_message(addr, &msg).await;
            assert_eq!(msg_rx.recv().await.unwrap(), msg);
        }

        // Send 3,000 deterministic pseudo-random first packets exercising short payloads,
        // arbitrary CRYPTO payloads with valid checksums, arbitrary frames with valid checksums,
        // and completely random datagrams.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for i in 0..3_000usize {
            let dcid = alloc_dcid();
            let dgram = match i % 4 {
                0 => {
                    // Short payload (0..8 bytes, no tag)
                    let len = (next_u64() as usize) % 8;
                    let bytes: Vec<u8> = (0..len).map(|_| next_u64() as u8).collect();
                    build_initial_datagram(&dcid, &bytes, None)
                }
                1 => {
                    // CRYPTO frame at offset 0 with random transport parameter bytes + valid checksum
                    let body_len = ((next_u64() as usize) % 48) + 1;
                    let mut frame = vec![0x06, 0x00, body_len as u8];
                    frame.extend((0..body_len).map(|_| next_u64() as u8));
                    build_initial_datagram(&dcid, &frame, Some(true))
                }
                2 => {
                    // Arbitrary frame bytes + valid or invalid checksum
                    let len = (next_u64() as usize) % 64;
                    let bytes: Vec<u8> = (0..len).map(|_| next_u64() as u8).collect();
                    let valid = (next_u64() & 1) == 0;
                    build_initial_datagram(&dcid, &bytes, Some(valid))
                }
                _ => {
                    // Raw random UDP datagram of varying sizes (1..1250 bytes)
                    let len = ((next_u64() as usize) % 1250) + 1;
                    (0..len).map(|_| next_u64() as u8).collect()
                }
            };
            sock.send_to(&dgram, addr).await.unwrap();
            if i % 32 == 0 {
                tokio::task::yield_now().await;
            }
        }

        // Verify a normal client still connects cleanly after all 3,000 packets
        let final_msg = b"still alive";
        send_client_message(addr, final_msg).await;
        assert_eq!(msg_rx.recv().await.unwrap(), final_msg);

        server.close(0u32.into(), b"done");
        let _ = server_loop.await;
    }
}
