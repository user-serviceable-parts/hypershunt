// QUIC's TLS, on rustls 0.24 and scytale.
//
// quinn does the QUIC transport and leaves the handshake and packet
// protection to whatever implements its `crypto` traits.  The binding
// it ships is built on rustls 0.23, and no release of it works with
// 0.24, so this file is that binding again for the rustls the rest of
// hypershunt uses.  It also supplies the two keys quinn otherwise
// takes from ring or aws-lc-rs: the stateless-reset key and the key
// that seals address-validation tokens.
//
// Nothing here refers to the rest of the crate, so `examples/h3get.rs`
// can include the file as it stands.

use bytes::BytesMut;
use quinn_proto::crypto::{
    self, CryptoError, ExportKeyingMaterialError, KeyPair, Keys,
    UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    ConnectError, ConnectionId, Side, TransportError, TransportErrorCode,
};
use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::crypto::kx::NamedGroup;
use rustls::crypto::{CipherSuite, CryptoProvider, Identity};
use rustls::error::AlertDescription;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::quic::{
    ClientHandshake, DirectionalKeys, HeaderProtectionKey, KeyChange,
    PacketKey, QuicEvent, Secrets, ServerHandshake, Side as QuicSide, Space,
    Suite, Version,
};
use rustls::{ConnectionOutputs, KeyingMaterialExporter, TlsInputBuffer};
use scytale::aead::{Aead as _, Gcm};
use scytale::cipher::aes::Aes256;
use scytale::hash::sha2::Sha384;
use scytale::kdf::hkdf;
use scytale::mac::hmac::Hmac;
use std::any::Any;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use zeroize::Zeroize as _;

/// The suite that protects Initial packets and Retry packets.
///
/// RFC 9001 sections 5.2 and 5.8 fix it as AES-128-GCM with SHA-256,
/// whatever the connection goes on to negotiate, so it is taken by
/// name rather than looked up in the configured provider.  rustls
/// separately refuses QUIC to a provider that does not list the
/// suite, which is why the CNSA providers list it, last.
/// Initial keys are derived from a value on the wire and keep nothing
/// secret; the handshake inside them is protected by the negotiated
/// suite.
fn initial_suite() -> anyhow::Result<Suite> {
    Suite::try_from(rustls_scytale::cipher_suite::TLS13_AES_128_GCM_SHA256)
        .map_err(|e| anyhow::anyhow!("no QUIC Initial cipher suite: {e:?}"))
}

/// Whether `provider` can protect a QUIC connection at all: QUIC is
/// TLS 1.3 only, and needs a suite with header protection.
fn check_provider(provider: &CryptoProvider) -> anyhow::Result<()> {
    if !provider
        .tls13_cipher_suites
        .iter()
        .any(|suite| suite.quic.is_some())
    {
        anyhow::bail!(
            "HTTP/3 needs a TLS 1.3 cipher suite usable with QUIC; the \
             TLS options leave none"
        );
    }
    Ok(())
}

/// A server's TLS configuration, as quinn takes it.
pub struct QuicServerConfig {
    tls: Arc<rustls::ServerConfig>,
    initial: Suite,
}

impl QuicServerConfig {
    /// Wrap `tls`, refusing here what rustls would otherwise refuse
    /// in the middle of every handshake.
    pub fn try_new(tls: Arc<rustls::ServerConfig>) -> anyhow::Result<Self> {
        check_provider(tls.provider())?;
        // RFC 9001 section 4.6.1: a ticket either allows no early
        // data or does not bound it.
        if !matches!(tls.max_early_data_size, 0 | u32::MAX) {
            anyhow::bail!("QUIC early data is all or nothing");
        }
        Ok(Self {
            tls,
            initial: initial_suite()?,
        })
    }
}

impl crypto::ServerConfig for QuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        let version = interpret_version(version)?;
        Ok(initial_keys(version, dst_cid, Side::Server, &self.initial))
    }

    fn retry_tag(
        &self,
        version: u32,
        orig_dst_cid: &ConnectionId,
        packet: &[u8],
    ) -> [u8; 16] {
        let mut tag = [0u8; 16];
        let Ok(version) = interpret_version(version) else {
            // quinn asks for a tag only after `initial_keys` accepted
            // the version.  A tag of zeros fails the client's check.
            return tag;
        };
        let pseudo = retry_pseudo_packet(orig_dst_cid, packet);
        match retry_key(version, &self.initial).encrypt_in_place(
            0,
            &pseudo,
            &mut [],
            None,
        ) {
            Ok(sealed) => tag.copy_from_slice(sealed.as_ref()),
            Err(e) => tracing::warn!("quic: sealing a Retry failed: {e}"),
        }
        tag
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        // As for `retry_tag`: the version was accepted already.
        let version = interpret_version(version).unwrap_or(Version::V1);
        Box::new(TlsSession::new(
            version,
            self.initial,
            State::Server {
                handshake: Some(ServerHandshake::NeedsInput(
                    ServerHandshake::start(version),
                )),
                config: self.tls.clone(),
                params: encode(params),
            },
            Vec::new(),
        ))
    }
}

/// A client's TLS configuration, as quinn takes it.
pub struct QuicClientConfig {
    tls: Arc<rustls::ClientConfig>,
    initial: Suite,
}

impl QuicClientConfig {
    pub fn try_new(tls: Arc<rustls::ClientConfig>) -> anyhow::Result<Self> {
        check_provider(tls.provider())?;
        Ok(Self {
            tls,
            initial: initial_suite()?,
        })
    }
}

impl crypto::ClientConfig for QuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let version = interpret_version(version)
            .map_err(|_| ConnectError::UnsupportedVersion)?;
        let name = ServerName::try_from(server_name)
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?
            .to_owned();
        let mut events = Vec::new();
        let handshake = self
            .tls
            .connect(name)
            .start_quic_handshake(version, encode(params), &mut events)
            .map_err(|e| {
                // `ConnectError` has nothing closer.  `try_new` has
                // checked the configuration, so this is not expected.
                tracing::warn!("quic: starting a TLS handshake failed: {e}");
                ConnectError::UnsupportedVersion
            })?;
        Ok(Box::new(TlsSession::new(
            version,
            self.initial,
            State::Client(Some(ClientHandshake::NeedsInput(handshake))),
            events,
        )))
    }
}

/// What `Session::handshake_data` hands back once it is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeData {
    /// The application protocol agreed by ALPN.
    pub protocol: Option<Vec<u8>>,
    /// The name the client asked for.  `None` on a client.
    pub server_name: Option<String>,
    /// The cipher suite protecting the connection.
    pub cipher_suite: Option<CipherSuite>,
    /// The group the key exchange used.
    pub key_exchange_group: Option<NamedGroup>,
}

/// One connection's handshake.
enum State {
    /// `None` only after a step failed: rustls takes a handshake by
    /// value, and gives nothing back with an error.
    Client(Option<ClientHandshake>),
    Server {
        handshake: Option<ServerHandshake>,
        config: Arc<rustls::ServerConfig>,
        params: Vec<u8>,
    },
}

impl State {
    /// Feed `input` to the handshake, collecting what it wants sent
    /// and the keys it derives.
    fn read(
        &mut self,
        input: &mut Input,
        events: &mut Vec<QuicEvent>,
        space: Space,
    ) -> Result<(), rustls::Error> {
        match self {
            State::Client(slot) => {
                let current =
                    slot.take().ok_or(rustls::Error::HandshakeNotComplete)?;
                let mut next = match current {
                    ClientHandshake::NeedsInput(hs) => {
                        hs.process(input, events, space)?
                    }
                    ClientHandshake::Complete(mut conn) => {
                        conn.read_hs(input, space)?;
                        events.extend(conn.events());
                        ClientHandshake::Complete(conn)
                    }
                    other => other,
                };
                // A state that is not waiting for input is resolved
                // on the spot, and then whatever is already buffered
                // is processed: no more may be coming.
                let mut resume = false;
                loop {
                    next = match next {
                        ClientHandshake::VerifyServerIdentity(verify) => {
                            resume = true;
                            verify.with_config(events)?
                        }
                        ClientHandshake::NeedsInput(hs) if resume => {
                            resume = false;
                            hs.process(input, events, space)?
                        }
                        other => break *slot = Some(other),
                    };
                }
            }
            State::Server {
                handshake,
                config,
                params,
            } => {
                let current = handshake
                    .take()
                    .ok_or(rustls::Error::HandshakeNotComplete)?;
                let mut next = match current {
                    ServerHandshake::NeedsInput(hs) => {
                        hs.process(input, events, space)?
                    }
                    ServerHandshake::Complete(mut conn) => {
                        conn.read_hs(input, space)?;
                        events.extend(conn.events());
                        ServerHandshake::Complete(conn)
                    }
                    other => other,
                };
                let mut resume = false;
                loop {
                    next = match next {
                        ServerHandshake::Accepted(accepted) => {
                            resume = true;
                            accepted.choose_config(
                                config.clone(),
                                params.clone(),
                                events,
                            )?
                        }
                        ServerHandshake::VerifyClientIdentity(verify) => {
                            resume = true;
                            verify.with_config(events)?
                        }
                        ServerHandshake::NeedsInput(hs) if resume => {
                            resume = false;
                            hs.process(input, events, space)?
                        }
                        other => break *handshake = Some(other),
                    };
                }
            }
        }
        Ok(())
    }

    fn side(&self) -> Side {
        match self {
            State::Client(_) => Side::Client,
            State::Server { .. } => Side::Server,
        }
    }

    fn is_handshaking(&self) -> bool {
        !matches!(
            self,
            State::Client(Some(ClientHandshake::Complete(_)))
                | State::Server {
                    handshake: Some(ServerHandshake::Complete(_)),
                    ..
                }
        )
    }

    /// What has been negotiated so far.  `None` between steps that
    /// own the connection, and after a failure.
    fn outputs(&self) -> Option<&ConnectionOutputs> {
        Some(match self {
            State::Client(Some(ClientHandshake::NeedsInput(hs))) => hs,
            State::Client(Some(ClientHandshake::Complete(conn))) => conn,
            State::Server {
                handshake: Some(ServerHandshake::NeedsInput(hs)),
                ..
            } => hs,
            State::Server {
                handshake: Some(ServerHandshake::Complete(conn)),
                ..
            } => conn,
            _ => return None,
        })
    }

    fn zero_rtt_keys(&self) -> Option<DirectionalKeys> {
        match self {
            State::Client(Some(ClientHandshake::NeedsInput(hs))) => {
                hs.zero_rtt_keys()
            }
            State::Client(Some(ClientHandshake::Complete(conn))) => {
                conn.zero_rtt_keys()
            }
            State::Server {
                handshake: Some(ServerHandshake::NeedsInput(hs)),
                ..
            } => hs.zero_rtt_keys(),
            State::Server {
                handshake: Some(ServerHandshake::Complete(conn)),
                ..
            } => conn.zero_rtt_keys(),
            _ => None,
        }
    }

    fn transport_parameters(&self) -> Option<&[u8]> {
        match self {
            State::Client(Some(ClientHandshake::NeedsInput(hs))) => {
                hs.quic_transport_parameters()
            }
            State::Client(Some(ClientHandshake::Complete(conn))) => {
                conn.quic_transport_parameters()
            }
            State::Server {
                handshake: Some(ServerHandshake::NeedsInput(hs)),
                ..
            } => hs.quic_transport_parameters(),
            State::Server {
                handshake: Some(ServerHandshake::Complete(conn)),
                ..
            } => conn.quic_transport_parameters(),
            _ => None,
        }
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match self {
            State::Client(Some(ClientHandshake::NeedsInput(hs))) => {
                Some(hs.side().is_early_data_accepted())
            }
            State::Client(Some(ClientHandshake::Complete(conn))) => {
                Some(conn.side().is_early_data_accepted())
            }
            _ => None,
        }
    }

    fn server_name(&self) -> Option<String> {
        let name = match self {
            State::Server {
                handshake: Some(ServerHandshake::NeedsInput(hs)),
                ..
            } => hs.side().server_name(),
            State::Server {
                handshake: Some(ServerHandshake::Complete(conn)),
                ..
            } => conn.side().server_name(),
            _ => None,
        };
        name.map(|n| n.as_ref().to_owned())
    }

    fn exporter(&mut self) -> Option<KeyingMaterialExporter> {
        match self {
            State::Client(Some(ClientHandshake::Complete(conn))) => {
                conn.exporter().ok()
            }
            State::Server {
                handshake: Some(ServerHandshake::Complete(conn)),
                ..
            } => conn.exporter().ok(),
            _ => None,
        }
    }
}

/// A TLS session inside a QUIC connection.
struct TlsSession {
    version: Version,
    initial: Suite,
    state: State,
    input: Input,
    /// Handshake output not yet handed to quinn, oldest first.
    events: VecDeque<QuicEvent>,
    next_secrets: Option<Secrets>,
    /// rustls gives the exporter out once; quinn asks any number of
    /// times, through a shared reference.
    exporter: Option<KeyingMaterialExporter>,
    got_handshake_data: bool,
    /// Whether rustls has produced the handshake keys, which is
    /// what moves incoming CRYPTO data out of the Initial space.
    handshake_keys: bool,
}

/// The packet number space the next CRYPTO data arrives in.
///
/// quinn does not say, and rustls needs to know so that it can
/// refuse a handshake message split across spaces.  It follows from
/// the handshake: both sides read Initial until the hellos yield
/// handshake keys, then Handshake up to the peer's Finished.
fn read_space(handshake_keys: bool, handshaking: bool) -> Space {
    match (handshaking, handshake_keys) {
        (false, _) => Space::ApplicationData,
        (true, true) => Space::Handshake,
        (true, false) => Space::Initial,
    }
}

impl TlsSession {
    fn new(
        version: Version,
        initial: Suite,
        state: State,
        events: Vec<QuicEvent>,
    ) -> Self {
        Self {
            version,
            initial,
            state,
            input: Input::default(),
            events: events.into(),
            next_secrets: None,
            exporter: None,
            got_handshake_data: false,
            handshake_keys: false,
        }
    }
}

impl crypto::Session for TlsSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        initial_keys(self.version, dst_cid, side, &self.initial)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        let outputs = self.state.outputs()?;
        Some(Box::new(HandshakeData {
            protocol: outputs.alpn_protocol().map(|p| p.as_ref().to_vec()),
            server_name: self.state.server_name(),
            cipher_suite: outputs.negotiated_cipher_suite().map(|s| s.suite()),
            key_exchange_group: outputs
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
        }))
    }

    /// The peer's certificate chain, leaf first, as
    /// `Vec<CertificateDer<'static>>`.
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        let Identity::X509(id) =
            &self.state.outputs()?.peer_identity()?.identity
        else {
            return None;
        };
        let mut chain: Vec<CertificateDer<'static>> =
            vec![id.end_entity.clone().into_owned()];
        chain.extend(id.intermediates.iter().map(|c| c.clone().into_owned()));
        Some(Box::new(chain))
    }

    fn early_crypto(
        &self,
    ) -> Option<(Box<dyn crypto::HeaderKey>, Box<dyn crypto::PacketKey>)> {
        let keys = self.state.zero_rtt_keys()?;
        Some((Box::new(Header(keys.header)), Box::new(Packet(keys.packet))))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.state.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.state.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.input.extend(buf);
        let mut events = Vec::new();
        // Fixed for the whole of `buf`: quinn hands over one space's
        // data per call, and keys derived while reading it only
        // change the space of what comes after.
        let space =
            read_space(self.handshake_keys, self.state.is_handshaking());
        // One call to rustls handles one handshake message; a flight
        // carries several.  Stop when nothing more was consumed.
        loop {
            let before = self.input.len();
            let step = self.state.read(&mut self.input, &mut events, space);
            self.handshake_keys |= events.iter().any(|event| {
                matches!(
                    event,
                    QuicEvent::KeyChange(KeyChange::Handshake { .. })
                )
            });
            // What was produced before a failure still goes out: it
            // may hold the keys the alert is sent under.
            self.events.extend(events.drain(..));
            step.map_err(transport_error)?;
            if self.input.is_empty() || self.input.len() == before {
                break;
            }
        }
        if self.exporter.is_none() {
            self.exporter = self.state.exporter();
        }
        if !self.got_handshake_data {
            // rustls has no event for "the ClientHello has been
            // read" or "ALPN is settled", which is what quinn wants
            // to hear about; infer it from what is now known.
            let known = self.state.outputs().is_some_and(|outputs| {
                outputs.alpn_protocol().is_some()
                    || self.state.server_name().is_some()
                    || !self.state.is_handshaking()
            });
            if known {
                self.got_handshake_data = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn transport_parameters(
        &self,
    ) -> Result<Option<TransportParameters>, TransportError> {
        match self.state.transport_parameters() {
            None => Ok(None),
            Some(mut buf) => {
                TransportParameters::read(self.state.side(), &mut buf)
                    .map(Some)
                    .map_err(Into::into)
            }
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        // Messages up to the next change of keys belong to the
        // current packet space; quinn calls again for the rest.
        let keys = loop {
            match self.events.pop_front()? {
                QuicEvent::Message(message) => buf.extend_from_slice(&message),
                QuicEvent::KeyChange(KeyChange::Handshake { keys }) => {
                    break keys;
                }
                QuicEvent::KeyChange(KeyChange::OneRtt { keys, next }) => {
                    self.next_secrets = Some(next);
                    break keys;
                }
                // The enum is open to additions; one this code does
                // not know cannot be acted on.
                _ => {}
            }
        };
        Some(Keys {
            header: KeyPair {
                local: Box::new(Header(keys.local.header)),
                remote: Box::new(Header(keys.remote.header)),
            },
            packet: KeyPair {
                local: Box::new(Packet(keys.local.packet)),
                remote: Box::new(Packet(keys.remote.packet)),
            },
        })
    }

    fn next_1rtt_keys(
        &mut self,
    ) -> Option<KeyPair<Box<dyn crypto::PacketKey>>> {
        let keys = self.next_secrets.as_mut()?.next_packet_keys();
        Some(KeyPair {
            local: Box::new(Packet(keys.local)),
            remote: Box::new(Packet(keys.remote)),
        })
    }

    fn is_valid_retry(
        &self,
        orig_dst_cid: &ConnectionId,
        header: &[u8],
        payload: &[u8],
    ) -> bool {
        let Some(tag_start) = payload.len().checked_sub(16) else {
            return false;
        };
        let mut pseudo = retry_pseudo_packet(orig_dst_cid, header);
        let tag_start = tag_start + pseudo.len();
        pseudo.extend_from_slice(payload);
        let (aad, tag) = pseudo.split_at_mut(tag_start);
        retry_key(self.version, &self.initial)
            .decrypt_in_place(0, aad, tag, None)
            .is_ok()
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.exporter
            .as_ref()
            .ok_or(ExportKeyingMaterialError)?
            .derive(label, Some(context), output)
            .map(|_| ())
            .map_err(|_| ExportKeyingMaterialError)
    }
}

/// A TLS failure as QUIC reports it: CRYPTO_ERROR carrying the alert
/// (RFC 9001 section 4.8) when rustls has one for it.
fn transport_error(e: rustls::Error) -> TransportError {
    let code = match AlertDescription::try_from(&e) {
        Ok(alert) => TransportErrorCode::crypto(u8::from(alert)),
        Err(_) => TransportErrorCode::PROTOCOL_VIOLATION,
    };
    TransportError {
        code,
        frame: None,
        reason: format!("TLS error: {e}"),
    }
}

/// Handshake bytes quinn has delivered and rustls has not yet used.
#[derive(Default)]
struct Input {
    bytes: Vec<u8>,
    used: usize,
}

impl Input {
    fn extend(&mut self, more: &[u8]) {
        self.bytes.drain(..self.used);
        self.used = 0;
        self.bytes.extend_from_slice(more);
    }

    fn len(&self) -> usize {
        self.bytes.len() - self.used
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl TlsInputBuffer for Input {
    fn slice_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[self.used..]
    }

    fn discard(&mut self, num_bytes: usize) {
        self.used = (self.used + num_bytes).min(self.bytes.len());
    }

    // QUIC closes with its own frames; TLS's close_notify is not
    // used (RFC 9001 section 8.1).
    fn received_close_notify(&mut self) {}

    fn has_seen_eof(&self) -> bool {
        false
    }
}

fn interpret_version(version: u32) -> Result<Version, UnsupportedVersion> {
    match version {
        // Version 1, and the two last drafts, which are the same on
        // the wire and which quinn still accepts.
        0x0000_0001 | 0xff00_0021..=0xff00_0022 => Ok(Version::V1),
        _ => Err(UnsupportedVersion),
    }
}

fn encode(params: &TransportParameters) -> Vec<u8> {
    let mut bytes = Vec::new();
    params.write(&mut bytes);
    bytes
}

fn initial_keys(
    version: Version,
    dst_cid: &ConnectionId,
    side: Side,
    suite: &Suite,
) -> Keys {
    let side = match side {
        Side::Client => QuicSide::Client,
        Side::Server => QuicSide::Server,
    };
    let keys = suite.keys(dst_cid, side, version);
    Keys {
        header: KeyPair {
            local: Box::new(Header(keys.local.header)),
            remote: Box::new(Header(keys.remote.header)),
        },
        packet: KeyPair {
            local: Box::new(Packet(keys.local.packet)),
            remote: Box::new(Packet(keys.remote.packet)),
        },
    }
}

// RFC 9001 section 5.8.  Public by design: the tag only shows that a
// Retry was not corrupted in transit.
const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54,
    0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

fn retry_key(_version: Version, initial: &Suite) -> Box<dyn PacketKey> {
    // `interpret_version` yields version 1 only, so there is one key.
    initial.quic.packet_key(
        AeadKey::from(RETRY_INTEGRITY_KEY_V1),
        Iv::from(RETRY_INTEGRITY_NONCE_V1),
    )
}

/// The Retry pseudo-packet of RFC 9001 section 5.8, less the tag.
fn retry_pseudo_packet(orig_dst_cid: &ConnectionId, packet: &[u8]) -> Vec<u8> {
    let mut pseudo = Vec::with_capacity(1 + orig_dst_cid.len() + packet.len());
    pseudo.push(orig_dst_cid.len() as u8);
    pseudo.extend_from_slice(orig_dst_cid);
    pseudo.extend_from_slice(packet);
    pseudo
}

/// rustls's packet key, as quinn's.  Both traits are foreign, hence
/// the wrapper.
struct Packet(Box<dyn PacketKey>);

impl crypto::PacketKey for Packet {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, rest) = buf.split_at_mut(header_len);
        let Some(payload_len) = rest.len().checked_sub(self.0.tag_len()) else {
            return;
        };
        let (payload, tag) = rest.split_at_mut(payload_len);
        match self.0.encrypt_in_place(packet, header, payload, None) {
            Ok(sealed) => tag.copy_from_slice(sealed.as_ref()),
            Err(e) => {
                // quinn's interface cannot report this, and what is
                // in `buf` goes on the wire next.  Plaintext must
                // not: send zeros, which the peer discards.
                payload.zeroize();
                tag.zeroize();
                tracing::error!("quic: packet encryption failed: {e}");
            }
        }
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain_len = self
            .0
            .decrypt_in_place(packet, header, payload.as_mut(), None)
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

/// rustls's header-protection key, as quinn's.
struct Header(Box<dyn HeaderProtectionKey>);

impl Header {
    /// Split a packet into the sample, the first byte and the packet
    /// number bytes that header protection works on (RFC 9001
    /// section 5.4.2), and apply `f` to them.
    fn apply(
        &self,
        pn_offset: usize,
        packet: &mut [u8],
        f: impl FnOnce(&[u8], &mut u8, &mut [u8]) -> Result<(), rustls::Error>,
    ) {
        // quinn never hands over a packet too short to sample; a
        // slice that is, is left alone rather than indexed.
        let sample_len = self.0.sample_len();
        if pn_offset == 0 || packet.len() < pn_offset + 4 + sample_len {
            return;
        }
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        if let Err(e) = f(
            &sample[..sample_len],
            &mut first[0],
            &mut rest[pn_offset - 1..pn_end],
        ) {
            tracing::error!("quic: header protection failed: {e}");
        }
    }
}

impl crypto::HeaderKey for Header {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, |sample, first, pn| {
            self.0.decrypt_in_place(sample, first, pn)
        });
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, |sample, first, pn| {
            self.0.encrypt_in_place(sample, first, pn)
        });
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

// --- the endpoint's own keys ---------------------------------------
//
// Neither key is part of TLS.  Both are random per process, which is
// as long as what they protect has to last: a stateless reset token
// or an address-validation token from before a restart is simply not
// recognised.  SHA-384 and AES-256 keep them inside CNSA for every
// profile, at no cost that matters here.

const DIGEST_LEN: usize = 48;
const GCM_TAG_LEN: usize = 16;

fn random<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    rustls_scytale::DEFAULT_PROVIDER
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("no system randomness"))?;
    Ok(bytes)
}

/// Keys stateless reset tokens (RFC 9000 section 10.3): HMAC-SHA384.
struct ResetKey([u8; 64]);

impl Drop for ResetKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl crypto::HmacKey for ResetKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mac =
            Hmac::<Sha384>::mac(scytale::Context::default(), &self.0, data);
        // quinn sizes the buffer from `signature_len`.
        let n = signature_out.len().min(DIGEST_LEN);
        signature_out[..n].copy_from_slice(&mac.as_ref()[..n]);
    }

    fn signature_len(&self) -> usize {
        DIGEST_LEN
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let mac =
            Hmac::<Sha384>::mac(scytale::Context::default(), &self.0, data);
        if scytale::constant_time::equal(mac.as_ref(), signature) {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

/// The master key for address-validation tokens (Retry and NEW_TOKEN,
/// RFC 9000 section 8.1).  quinn derives a key per token from it and
/// the random bytes it stores beside the token.
struct TokenKey([u8; DIGEST_LEN]);

impl Drop for TokenKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl crypto::HandshakeTokenKey for TokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn crypto::AeadKey> {
        let mut key = [0u8; 32];
        let derived = hkdf::expand::<Sha384>(
            scytale::Context::default(),
            &self.0,
            &[random_bytes],
            &mut key,
        )
        .and_then(|()| scytale::Key::try_from(&key[..]));
        key.zeroize();
        Box::new(TokenAead(derived.ok().map(|key| {
            Gcm::<Aes256>::new(scytale::Context::default(), &key)
        })))
    }
}

/// Seals one token.  The nonce is fixed because the key is not
/// reused: each token has its own, from its own random bytes.
///
/// `None` if the key could not be derived, which the lengths above
/// rule out; such a key seals and opens nothing.
struct TokenAead(Option<Gcm<Aes256>>);

const TOKEN_NONCE: [u8; 12] = [0; 12];

impl crypto::AeadKey for TokenAead {
    fn seal(
        &self,
        data: &mut Vec<u8>,
        additional_data: &[u8],
    ) -> Result<(), CryptoError> {
        let key = self.0.as_ref().ok_or(CryptoError)?;
        let mut tag = [0u8; GCM_TAG_LEN];
        key.encrypt(&TOKEN_NONCE, additional_data, data, &mut tag)
            .map_err(|_| CryptoError)?;
        data.extend_from_slice(&tag);
        Ok(())
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        let key = self.0.as_ref().ok_or(CryptoError)?;
        let len = data.len().checked_sub(GCM_TAG_LEN).ok_or(CryptoError)?;
        let (text, received) = data.split_at_mut(len);
        let mut tag = [0u8; GCM_TAG_LEN];
        tag.copy_from_slice(received);
        key.decrypt(&TOKEN_NONCE, additional_data, text, &tag)
            .map_err(|_| CryptoError)?;
        Ok(text)
    }
}

// --- what the rest of the crate calls --------------------------------

/// quinn's endpoint settings, with a fresh stateless-reset key.
/// Stands in for `EndpointConfig::default()`, which quinn only has
/// when it is built with its own cryptography.
pub fn endpoint_config() -> anyhow::Result<quinn::EndpointConfig> {
    Ok(quinn::EndpointConfig::new(Arc::new(ResetKey(random()?))))
}

/// A quinn server configuration over `tls`, with a fresh token key.
pub fn server_config(
    tls: Arc<rustls::ServerConfig>,
) -> anyhow::Result<quinn::ServerConfig> {
    let master: [u8; 64] = random()?;
    let prk =
        hkdf::extract::<Sha384>(scytale::Context::default(), &[], &master);
    let mut token_key = TokenKey([0u8; DIGEST_LEN]);
    token_key.0.copy_from_slice(prk.as_ref());
    Ok(quinn::ServerConfig::new(
        Arc::new(QuicServerConfig::try_new(tls)?),
        Arc::new(token_key),
    ))
}

/// A quinn client configuration over `tls`.
pub fn client_config(
    tls: Arc<rustls::ClientConfig>,
) -> anyhow::Result<quinn::ClientConfig> {
    Ok(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_new(tls)?,
    )))
}

/// A client-only endpoint bound to `addr`.  Stands in for
/// `quinn::Endpoint::client`, which needs `EndpointConfig::default()`.
pub fn client_endpoint(addr: SocketAddr) -> anyhow::Result<quinn::Endpoint> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(
        Domain::for_address(addr),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if addr.is_ipv6() {
        // So that one socket reaches IPv4 upstreams too, where the
        // system allows it.
        if let Err(e) = socket.set_only_v6(false) {
            tracing::debug!(%e, "unable to make socket dual-stack");
        }
    }
    socket.bind(&addr.into())?;
    let runtime = quinn::default_runtime().ok_or_else(|| {
        anyhow::anyhow!("no tokio runtime for quinn endpoint")
    })?;
    Ok(quinn::Endpoint::new(
        endpoint_config()?,
        None,
        socket.into(),
        runtime,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn_proto::crypto::{HandshakeTokenKey as _, HmacKey as _};

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 9001 Appendix A: the client's first Destination Connection
    // ID, from which both sides derive the Initial keys.
    const DCID: &str = "8394c8f03e515708";

    // Appendix A.3, the server's Initial packet.
    const SERVER_HEADER: &str = "c1000000010008f067a5502a4262b50040750001";
    const SERVER_PAYLOAD: &str = "
        02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739
        88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94
        0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00
        020304";
    const SERVER_PROTECTED: &str = "
        cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a
        5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3
        dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84
        022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4
        2158407dd074ee";

    #[test]
    fn initial_keys_match_rfc9001_appendix_a() {
        let suite = initial_suite().unwrap();
        let dcid = ConnectionId::new(&hex(DCID));
        let header = hex(SERVER_HEADER);
        let payload = hex(SERVER_PAYLOAD);
        // The packet number is the header's last two bytes.
        let pn_offset = header.len() - 2;

        // The server protects packet number 1...
        let server = initial_keys(Version::V1, &dcid, Side::Server, &suite);
        let mut packet = header.clone();
        packet.extend_from_slice(&payload);
        packet.extend_from_slice(&[0u8; 16]);
        server.packet.local.encrypt(1, &mut packet, header.len());
        server.header.local.encrypt(pn_offset, &mut packet);
        assert_eq!(packet, hex(SERVER_PROTECTED));

        // ...and the client, with keys of its own deriving, reads it.
        let client = initial_keys(Version::V1, &dcid, Side::Client, &suite);
        client.header.remote.decrypt(pn_offset, &mut packet);
        assert_eq!(packet[..header.len()], header[..]);
        let mut body = BytesMut::from(&packet[header.len()..]);
        client.packet.remote.decrypt(1, &header, &mut body).unwrap();
        assert_eq!(body[..], payload[..]);
    }

    #[test]
    fn tampered_packet_does_not_decrypt() {
        let suite = initial_suite().unwrap();
        let dcid = ConnectionId::new(&hex(DCID));
        let header = hex(SERVER_HEADER);
        let client = initial_keys(Version::V1, &dcid, Side::Client, &suite);
        let mut packet = hex(SERVER_PROTECTED);
        client.header.remote.decrypt(header.len() - 2, &mut packet);
        let mut body = BytesMut::from(&packet[header.len()..]);
        body[10] ^= 1;
        assert!(client.packet.remote.decrypt(1, &header, &mut body).is_err());
    }

    /// Appendix A.4: a Retry packet and its integrity tag.
    #[test]
    fn retry_tag_matches_rfc9001_appendix_a() {
        let suite = initial_suite().unwrap();
        let dcid = ConnectionId::new(&hex(DCID));
        let packet = hex("ff000000010008f067a5502a4262b5746f6b656e");
        let pseudo = retry_pseudo_packet(&dcid, &packet);
        let tag = retry_key(Version::V1, &suite)
            .encrypt_in_place(0, &pseudo, &mut [], None)
            .unwrap();
        assert_eq!(tag.as_ref(), hex("04a265ba2eff4d829058fb3f0f2496ba"));
    }

    /// The Initial suite is fixed by the RFC, not by the profile:
    /// every profile's provider can speak QUIC.
    #[test]
    fn cnsa_providers_are_usable_for_quic() {
        check_provider(&rustls_scytale::CNSA2_PROVIDER).unwrap();
        check_provider(&rustls_scytale::CNSA_PROVIDER).unwrap();
        check_provider(&rustls_scytale::DEFAULT_PROVIDER).unwrap();
        let tls12_only = CryptoProvider {
            tls13_cipher_suites: Vec::new().into(),
            ..rustls_scytale::DEFAULT_PROVIDER
        };
        assert!(check_provider(&tls12_only).is_err());
    }

    #[test]
    fn versions() {
        assert!(interpret_version(1).is_ok());
        assert!(interpret_version(0xff00_001d).is_err());
        // QUIC version 2 has other salts and labels; not offered.
        assert!(interpret_version(0x6b33_43cf).is_err());
    }

    #[test]
    fn read_space_follows_the_handshake() {
        assert_eq!(read_space(false, true), Space::Initial);
        assert_eq!(read_space(true, true), Space::Handshake);
        assert_eq!(read_space(true, false), Space::ApplicationData);
    }

    #[test]
    fn input_keeps_what_was_not_consumed() {
        let mut input = Input::default();
        input.extend(b"abcdef");
        input.discard(4);
        assert_eq!(input.slice_mut(), b"ef");
        input.extend(b"gh");
        assert_eq!(input.slice_mut(), b"efgh");
        assert_eq!(input.len(), 4);
        // Never past the end, whatever it is told.
        input.discard(100);
        assert!(input.is_empty());
    }

    #[test]
    fn reset_key_signs_and_verifies() {
        let key = ResetKey(random().unwrap());
        // quinn truncates to its 16-byte reset token.
        assert!(key.signature_len() >= 16);
        let mut sig = vec![0u8; key.signature_len()];
        key.sign(b"connection id", &mut sig);
        key.verify(b"connection id", &sig).unwrap();
        assert!(key.verify(b"another id", &sig).is_err());
        sig[0] ^= 1;
        assert!(key.verify(b"connection id", &sig).is_err());
        // A different endpoint's key does not agree.
        let other = ResetKey(random().unwrap());
        let mut theirs = vec![0u8; other.signature_len()];
        other.sign(b"connection id", &mut theirs);
        assert_ne!(sig, theirs);
    }

    fn token_key() -> TokenKey {
        TokenKey(random().unwrap())
    }

    #[test]
    fn token_round_trip() {
        let key = token_key();
        let aead = key.aead_from_hkdf(b"per-token random bytes");
        let mut data = b"address and expiry".to_vec();
        aead.seal(&mut data, b"aad").unwrap();
        assert_eq!(data.len(), 18 + GCM_TAG_LEN);
        assert_ne!(&data[..18], b"address and expiry");
        // Derived again, as on the Initial that returns the token.
        let again = key.aead_from_hkdf(b"per-token random bytes");
        let mut sealed = data.clone();
        assert_eq!(
            again.open(&mut sealed, b"aad").unwrap(),
            b"address and expiry"
        );
    }

    #[test]
    fn token_open_refuses_what_it_did_not_seal() {
        let key = token_key();
        let aead = key.aead_from_hkdf(b"random");
        let mut data = b"token".to_vec();
        aead.seal(&mut data, b"aad").unwrap();

        let mut flipped = data.clone();
        flipped[0] ^= 1;
        assert!(aead.open(&mut flipped, b"aad").is_err());
        assert!(aead.open(&mut data.clone(), b"other aad").is_err());
        assert!(aead.open(&mut [0u8; 3], b"aad").is_err());
        // Other random bytes are another key, as is another master.
        let other = key.aead_from_hkdf(b"modnar");
        assert!(other.open(&mut data.clone(), b"aad").is_err());
        let other = token_key().aead_from_hkdf(b"random");
        assert!(other.open(&mut data.clone(), b"aad").is_err());
    }
}
