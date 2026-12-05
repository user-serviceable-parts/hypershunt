// Async TLS streams over tokio, on rustls 0.24.
//
// rustls owns no sockets: it turns bytes in into bytes out, and the
// caller moves them.  tokio-rustls did that for rustls 0.23 and has
// no release for 0.24, so this module does it here.  It covers what
// hypershunt uses and no more:
//
// - `accept` reads a ClientHello and stops, so the caller can choose
//   a `ServerConfig` from the SNI before the handshake goes on;
// - `accept_with` and `connect` run a whole handshake with a config
//   already chosen;
// - `TlsStream` is the finished connection as `AsyncRead` and
//   `AsyncWrite`.
//
// A failed handshake comes back as an `io::Error` wrapping the
// `rustls::Error`, after any alert has been sent.  `security.rs`
// reads the wrapped error to classify client-certificate failures.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use rustls::client::ClientHandshake;
use rustls::pki_types::ServerName;
use rustls::server::ServerHandshake;
use rustls::server::{Accepted as RustlsAccepted, ClientHello};
use rustls::{
    ClientConfig, ClientSide, Connection, ServerConfig, ServerSide, SideData,
    Tcp, TlsInputBuffer,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The most ciphertext waiting to be sent before `poll_write` stops
/// taking plaintext.  Without a bound, a peer that reads slowly would
/// have us buffer whatever the application writes.
const OUTPUT_LIMIT: usize = 64 * 1024;

/// How much room each read from the transport is given.
const READ_SIZE: usize = 4096;

/// The most ciphertext held unprocessed.  A handshake message may be
/// 64 KiB and a record a little over 16 KiB, so rustls always finds
/// something whole to consume below this, and a peer cannot make us
/// hold more.
const INPUT_LIMIT: usize = 0xffff + READ_SIZE;

/// A server-side stream, as `accept` and `accept_with` return.
pub type ServerStream<IO> = TlsStream<IO, ServerSide>;

/// A client-side stream, as `connect` returns.
// Outbound connections are still made by tokio-rustls on rustls
// 0.23; until they move here, only the tests are clients.
#[cfg_attr(not(test), allow(dead_code))]
pub type ClientStream<IO> = TlsStream<IO, ClientSide>;

/// Ciphertext read from the transport and not yet consumed by rustls.
#[derive(Default)]
struct Input {
    buf: Vec<u8>,
    used: usize,
    seen_eof: bool,
    closed: bool,
}

impl Input {
    /// Read once from `io` into the free end of the buffer.  `Ok(0)`
    /// is the transport's end of file, or a peer that has already
    /// said it will send nothing more.
    fn poll_fill<IO: AsyncRead + Unpin>(
        &mut self,
        io: &mut IO,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Ok(0));
        }
        if self.used >= INPUT_LIMIT {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS input buffer full",
            )));
        }
        let want = (self.used + READ_SIZE).min(INPUT_LIMIT);
        if self.buf.len() < want {
            self.buf.resize(want, 0);
        } else if self.used == 0 && self.buf.len() > READ_SIZE {
            // Nothing is pending: give back what one large handshake
            // message made us allocate.
            self.buf.truncate(READ_SIZE);
            self.buf.shrink_to(READ_SIZE);
        }
        let mut read = ReadBuf::new(&mut self.buf[self.used..]);
        ready!(Pin::new(io).poll_read(cx, &mut read))?;
        let n = read.filled().len();
        if n == 0 {
            self.seen_eof = true;
        }
        self.used += n;
        Poll::Ready(Ok(n))
    }
}

impl TlsInputBuffer for Input {
    fn slice_mut(&mut self) -> &mut [u8] {
        &mut self.buf[..self.used]
    }

    fn discard(&mut self, num_bytes: usize) {
        let taken = num_bytes.min(self.used);
        self.buf.copy_within(taken..self.used, 0);
        self.used -= taken;
    }

    fn received_close_notify(&mut self) {
        self.closed = true;
    }

    fn has_seen_eof(&self) -> bool {
        self.seen_eof
    }
}

/// The transport and the two ciphertext buffers, which a handshake
/// and the stream that follows it share.
struct Wire<IO> {
    io: IO,
    input: Input,
    /// Ciphertext rustls has produced, from `sent` on still to write.
    output: Vec<u8>,
    sent: usize,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Wire<IO> {
    fn new(io: IO) -> Self {
        Self {
            io,
            input: Input::default(),
            output: Vec::new(),
            sent: 0,
        }
    }

    fn pending_output(&self) -> usize {
        self.output.len() - self.sent
    }

    /// Write as much buffered ciphertext as the transport takes.
    /// Ready once none is left.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.output.len() {
            let chunk = &self.output[self.sent..];
            match Pin::new(&mut self.io).poll_write(cx, chunk) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => self.sent += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    self.compact();
                    return Poll::Pending;
                }
            }
        }
        self.output.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }

    /// Drop what has been written, so the buffer does not grow while
    /// the transport is slow.
    fn compact(&mut self) {
        if self.sent > 0 {
            self.output.drain(..self.sent);
            self.sent = 0;
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    async fn flush(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_flush(cx)).await
    }

    /// Read more ciphertext for a handshake that cannot go on
    /// without it.  The peer going away here is always an error.
    async fn fill(&mut self) -> io::Result<()> {
        let Self { io, input, .. } = self;
        match poll_fn(|cx| input.poll_fill(io, cx)).await? {
            0 => Err(io::ErrorKind::UnexpectedEof.into()),
            _ => Ok(()),
        }
    }

    /// Turn a rustls failure into the error the caller sees, after
    /// sending whatever alert rustls queued for it.  The alert is
    /// best effort: the handshake has failed either way, and the
    /// first error is the one worth reporting.
    async fn fail(&mut self, err: rustls::Error) -> io::Error {
        let _ = self.flush().await;
        tls_error(err)
    }
}

fn tls_error(err: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}

/// A TLS handshake that has read the ClientHello and waits for a
/// `ServerConfig`.
pub struct Accepted<IO> {
    wire: Wire<IO>,
    accepted: RustlsAccepted<Tcp>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Accepted<IO> {
    /// What the client asked for: its SNI and ALPN among the rest.
    pub fn client_hello(&self) -> ClientHello<'_> {
        self.accepted.client_hello()
    }

    /// Finish the handshake with `config`.
    pub async fn into_stream(
        self,
        config: Arc<ServerConfig>,
    ) -> io::Result<ServerStream<IO>> {
        let Self { mut wire, accepted } = self;
        let next = match accepted.choose_config(config, &mut wire.output) {
            Ok(next) => next,
            Err(e) => return Err(wire.fail(e).await),
        };
        match drive_server(&mut wire, next).await? {
            ServerStep::Complete(conn) => Ok(TlsStream::new(wire, conn)),
            // A config is chosen once; rustls does not ask again.
            ServerStep::Accepted(_) => Err(io::Error::other(
                "TLS handshake asked for a second configuration",
            )),
        }
    }
}

/// Read a ClientHello from `io` and stop, so the caller can pick a
/// configuration for it.
pub async fn accept<IO>(io: IO) -> io::Result<Accepted<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut wire = Wire::new(io);
    let start = ServerHandshake::NeedsInput(ServerHandshake::start());
    match drive_server(&mut wire, start).await? {
        ServerStep::Accepted(accepted) => Ok(Accepted { wire, accepted }),
        // No config has been given, so the handshake cannot finish.
        ServerStep::Complete(_) => Err(io::Error::other(
            "TLS handshake completed without a configuration",
        )),
    }
}

/// Run a whole server handshake on `io` with `config`.
pub async fn accept_with<IO>(
    config: Arc<ServerConfig>,
    io: IO,
) -> io::Result<ServerStream<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    accept(io).await?.into_stream(config).await
}

/// A server configuration that accepts connections: what the stream
/// listeners and the ACME renewal loop hold and hot-swap.
#[derive(Clone)]
pub struct TlsAcceptor(Arc<ServerConfig>);

impl TlsAcceptor {
    pub async fn accept<IO>(&self, io: IO) -> io::Result<ServerStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        accept_with(self.0.clone(), io).await
    }
}

impl From<Arc<ServerConfig>> for TlsAcceptor {
    fn from(config: Arc<ServerConfig>) -> Self {
        Self(config)
    }
}

enum ServerStep {
    Accepted(RustlsAccepted<Tcp>),
    Complete(Connection<ServerSide, Tcp>),
}

/// Advance a server handshake until it needs a config or is done.
async fn drive_server<IO>(
    wire: &mut Wire<IO>,
    mut hs: ServerHandshake,
) -> io::Result<ServerStep>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    // Read only when the last step was a `process` that asked for
    // more.  The first pass, and the pass after any other step, must
    // process what is buffered first: input for it may have arrived
    // with an earlier flight, and waiting for more would wait for
    // ever.
    let mut fill = false;
    loop {
        let step = match hs {
            ServerHandshake::NeedsInput(needs) => {
                wire.flush().await?;
                if fill {
                    wire.fill().await?;
                }
                fill = true;
                needs.process(&mut wire.input, &mut wire.output)
            }
            ServerHandshake::Accepted(accepted) => {
                return Ok(ServerStep::Accepted(accepted));
            }
            ServerHandshake::VerifyClientIdentity(verify) => {
                fill = false;
                verify.with_config(&mut wire.output)
            }
            // Early data is off for TCP (`max_early_data_size` is
            // left at zero), so a client has no ticket that allows
            // it; if one arrives anyway it is dropped, never served.
            ServerHandshake::EarlyData(early) => {
                fill = false;
                Ok(ServerHandshake::NeedsInput(early.into_next().1))
            }
            ServerHandshake::Complete(conn) => {
                // Session tickets follow the handshake; send them
                // now, since the server may only read from here on.
                wire.flush().await?;
                return Ok(ServerStep::Complete(conn));
            }
            _ => {
                return Err(io::Error::other(
                    "unsupported TLS handshake state",
                ));
            }
        };
        hs = match step {
            Ok(next) => next,
            Err(e) => return Err(wire.fail(e).await),
        };
    }
}

/// Run a whole client handshake on `io`, to the server `name`.
#[cfg_attr(not(test), allow(dead_code))]
pub async fn connect<IO>(
    config: &Arc<ClientConfig>,
    name: ServerName<'static>,
    io: IO,
) -> io::Result<ClientStream<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut wire = Wire::new(io);
    let start = config
        .connect(name)
        .start_handshake(&mut wire.output)
        .map_err(tls_error)?;
    let mut hs = ClientHandshake::NeedsInput(start);
    // The client writes first and has nothing buffered, so it reads
    // before it processes.  After a step that was not a read, the
    // rest of the server's flight may already be in the buffer, and
    // waiting for more would wait for ever.
    let mut fill = true;
    loop {
        let step = match hs {
            ClientHandshake::NeedsInput(needs) => {
                wire.flush().await?;
                if fill {
                    wire.fill().await?;
                }
                fill = true;
                needs.process(&mut wire.input, &mut wire.output)
            }
            ClientHandshake::VerifyServerIdentity(verify) => {
                fill = false;
                verify.with_config(&mut wire.output)
            }
            ClientHandshake::Complete(conn) => {
                wire.flush().await?;
                return Ok(TlsStream::new(wire, conn));
            }
            _ => {
                return Err(io::Error::other(
                    "unsupported TLS handshake state",
                ));
            }
        };
        hs = match step {
            Ok(next) => next,
            Err(e) => return Err(wire.fail(e).await),
        };
    }
}

/// An established TLS connection over `IO`.
pub struct TlsStream<IO, Side: SideData> {
    wire: Wire<IO>,
    conn: Connection<Side, Tcp>,
    /// Decrypted application data, from `plain_read` on still to be
    /// handed to the reader.
    plain: Vec<u8>,
    plain_read: usize,
    /// Whether `wire.input` may hold records rustls has not seen.
    /// True at first: application data can arrive in the same read
    /// as the end of the handshake.
    unprocessed: bool,
    peer_closed: bool,
    close_sent: bool,
}

impl<IO, Side> TlsStream<IO, Side>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Side: SideData,
{
    fn new(wire: Wire<IO>, conn: Connection<Side, Tcp>) -> Self {
        Self {
            wire,
            conn,
            plain: Vec::new(),
            plain_read: 0,
            unprocessed: true,
            peer_closed: false,
            close_sent: false,
        }
    }

    /// The connection's state: negotiated protocol, peer identity,
    /// and for a server the SNI.
    pub fn connection(&self) -> &Connection<Side, Tcp> {
        &self.conn
    }

    /// Copy buffered plaintext into `buf`; false if there is none.
    fn take_plain(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        let pending = &self.plain[self.plain_read..];
        if pending.is_empty() {
            return false;
        }
        let n = pending.len().min(buf.remaining());
        buf.put_slice(&pending[..n]);
        self.plain_read += n;
        if self.plain_read == self.plain.len() {
            self.plain.clear();
            self.plain_read = 0;
        }
        true
    }

    /// Let rustls consume what is in the input buffer.
    fn process(&mut self) -> Result<(), rustls::Error> {
        self.unprocessed = false;
        let state = self
            .conn
            .read_tls(&mut self.wire.input, &mut self.wire.output)
            .handle_all(&mut self.plain)?;
        self.peer_closed |= state.peer_has_closed();
        Ok(())
    }
}

// rustls does not say whether its connection state is `Unpin`, but
// nothing here relies on its address: the stream is only ever used
// through `&mut`, so it may move whenever the transport may.
impl<IO: Unpin, Side: SideData> Unpin for TlsStream<IO, Side> {}

impl<IO, Side> AsyncRead for TlsStream<IO, Side>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Side: SideData,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.take_plain(buf) {
                return Poll::Ready(Ok(()));
            }
            if this.unprocessed {
                let result = this.process();
                // Reading can make rustls write: an alert, or the
                // answer to a key update.  Send it without waiting;
                // what the transport will not take now goes out with
                // the next write or flush.
                let _ = this.wire.poll_send(cx);
                if let Err(e) = result {
                    return Poll::Ready(Err(tls_error(e)));
                }
                continue;
            }
            if this.peer_closed {
                return Poll::Ready(Ok(()));
            }
            let Wire { io, input, .. } = &mut this.wire;
            match ready!(input.poll_fill(io, cx))? {
                // The transport ended without close_notify, so the
                // data may have been cut short: an error, not a
                // clean end, as tokio-rustls reported it.
                0 => {
                    return Poll::Ready(Err(
                        io::ErrorKind::UnexpectedEof.into()
                    ));
                }
                _ => this.unprocessed = true,
            }
        }
    }
}

impl<IO, Side> AsyncWrite for TlsStream<IO, Side>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    Side: SideData,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.wire.pending_output() >= OUTPUT_LIMIT {
            ready!(this.wire.poll_send(cx))?;
        }
        let room = OUTPUT_LIMIT - this.wire.pending_output();
        let n = buf.len().min(room);
        this.conn
            .write(buf[..n].into(), &mut this.wire.output)
            .map_err(tls_error)?;
        // Start sending at once.  If the transport is not ready the
        // records stay buffered, and its waker brings the task back.
        if let Poll::Ready(Err(e)) = this.wire.poll_send(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().wire.poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_sent {
            this.close_sent = true;
            this.conn
                .send_close_notify(&mut this.wire.output)
                .map_err(tls_error)?;
        }
        ready!(this.wire.poll_flush(cx))?;
        Pin::new(&mut this.wire.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::tls::{
        CertPair, build_self_signed_pair, make_rustls_server_config,
    };
    use crate::config::{CryptoProfile, TlsOptions};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    fn pair() -> CertPair {
        build_self_signed_pair(CryptoProfile::Default).unwrap()
    }

    fn server_config(pair: &CertPair, alpn: &str) -> Arc<ServerConfig> {
        Arc::new(
            make_rustls_server_config(
                pair,
                &TlsOptions::default(),
                Some(&[alpn.to_owned()]),
                None,
            )
            .unwrap(),
        )
    }

    fn client_config(pair: &CertPair, alpn: &[&str]) -> Arc<ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pair.chain[0].clone()).unwrap();
        let mut cfg =
            ClientConfig::builder(Arc::new(rustls_scytale::DEFAULT_PROVIDER))
                .with_root_certificates(roots)
                .with_no_client_auth()
                .unwrap();
        cfg.alpn_protocols =
            alpn.iter().map(|p| p.as_bytes().to_vec().into()).collect();
        Arc::new(cfg)
    }

    fn localhost() -> ServerName<'static> {
        ServerName::try_from("localhost").unwrap()
    }

    /// An established pair of streams over a pipe of `capacity` bytes.
    async fn connected(
        capacity: usize,
    ) -> (ServerStream<DuplexStream>, ClientStream<DuplexStream>) {
        let pair = pair();
        let (client_io, server_io) = tokio::io::duplex(capacity);
        let client = client_config(&pair, &["http/1.1"]);
        let (s, c) = tokio::join!(
            accept_with(server_config(&pair, "http/1.1"), server_io),
            connect(&client, localhost(), client_io),
        );
        (s.unwrap(), c.unwrap())
    }

    #[tokio::test]
    async fn data_flows_both_ways() {
        let (mut s, mut c) = connected(16 * 1024).await;
        c.write_all(b"request").await.unwrap();
        c.flush().await.unwrap();
        let mut buf = [0u8; 7];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"request");
        s.write_all(b"response").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 8];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"response");
    }

    /// Far more data than the pipe or the output bound holds, in both
    /// directions at once: the writer must wait for the reader, not
    /// buffer without limit, and every byte must arrive in order.
    #[tokio::test]
    async fn large_transfer_under_back_pressure() {
        const LEN: usize = 4 * 1024 * 1024;
        // A pipe much smaller than one TLS record.
        let (s, c) = connected(1024).await;
        let payload: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();

        async fn pump<T>(mut stream: T, payload: Vec<u8>) -> usize
        where
            T: AsyncRead + AsyncWrite + Unpin,
        {
            let (mut rd, mut wr) = tokio::io::split(&mut stream);
            let expected = payload.clone();
            let write = async {
                wr.write_all(&payload).await.unwrap();
                wr.flush().await.unwrap();
            };
            let read = async {
                let mut got = vec![0u8; expected.len()];
                rd.read_exact(&mut got).await.unwrap();
                assert!(got == expected, "payload corrupted in transit");
                got.len()
            };
            tokio::join!(write, read).1
        }

        let (a, b) = tokio::join!(pump(s, payload.clone()), pump(c, payload));
        assert_eq!((a, b), (LEN, LEN));
    }

    /// The bound itself: with nobody reading, a writer stops once
    /// the pipe and the output buffer are full.
    #[tokio::test]
    async fn write_blocks_when_peer_does_not_read() {
        let (_s, mut c) = connected(1024).await;
        let chunk = [0u8; 8192];
        let mut accepted = 0usize;
        let stalled = loop {
            let write = c.write(&chunk);
            match tokio::time::timeout(
                std::time::Duration::from_millis(200),
                write,
            )
            .await
            {
                Ok(n) => accepted += n.unwrap(),
                Err(_) => break true,
            }
            if accepted > 16 * OUTPUT_LIMIT {
                break false;
            }
        };
        assert!(stalled, "writer buffered {accepted} bytes unread");
        assert!(accepted <= 2 * OUTPUT_LIMIT, "accepted {accepted}");
    }

    #[tokio::test]
    async fn shutdown_is_a_clean_end_of_stream() {
        let (mut s, mut c) = connected(16 * 1024).await;
        c.write_all(b"bye").await.unwrap();
        c.shutdown().await.unwrap();
        let mut got = Vec::new();
        // close_notify arrives: read_to_end finishes without error.
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"bye");
    }

    /// A transport that ends without close_notify may have been cut
    /// by an attacker, so it must not look like a clean end.
    #[tokio::test]
    async fn truncation_is_an_error() {
        let (mut s, c) = connected(16 * 1024).await;
        drop(c);
        let mut buf = [0u8; 16];
        let err = s.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// `accept` stops at the ClientHello so the caller can choose a
    /// config from the SNI; the choice then decides the handshake.
    #[tokio::test]
    async fn config_is_chosen_from_the_client_hello() {
        let pair = pair();
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let client = client_config(&pair, &["h2", "http/1.1"]);
        let server = async {
            let accepted = accept(server_io).await.unwrap();
            let hello = accepted.client_hello();
            let sni = hello.server_name().map(|n| n.as_ref().to_owned());
            let offered: Vec<Vec<u8>> = hello
                .alpn()
                .map(|it| it.map(<[u8]>::to_vec).collect())
                .unwrap_or_default();
            // Pick the config that only speaks http/1.1.
            let stream = accepted
                .into_stream(server_config(&pair, "http/1.1"))
                .await
                .unwrap();
            (sni, offered, stream)
        };
        let (server, client) =
            tokio::join!(server, connect(&client, localhost(), client_io));
        let (sni, offered, stream) = server;
        assert_eq!(sni.as_deref(), Some("localhost"));
        assert_eq!(offered, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        let server_alpn = stream.connection().alpn_protocol().unwrap();
        assert_eq!(server_alpn.as_ref(), b"http/1.1");
        let client = client.unwrap();
        let client_alpn = client.connection().alpn_protocol().unwrap();
        assert_eq!(client_alpn.as_ref(), b"http/1.1");
        assert_eq!(
            stream.connection().side().server_name().map(|n| n.as_ref()),
            Some("localhost")
        );
    }

    #[tokio::test]
    async fn garbage_instead_of_a_client_hello_is_an_error() {
        let (mut client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = accept(server_io);
        let client = async {
            client_io
                .write_all(b"GET / HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            // Whatever the server answers (an alert), then it is gone.
            let mut sink = Vec::new();
            let _ = client_io.read_to_end(&mut sink).await;
        };
        let (accepted, ()) = tokio::join!(server, client);
        let err = accepted.err().expect("garbage accepted as TLS");
        // The rustls error is inside, where `security.rs` looks.
        assert!(
            err.get_ref()
                .is_some_and(|e| e.downcast_ref::<rustls::Error>().is_some()),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn peer_closing_mid_handshake_is_an_error() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        drop(client_io);
        let err = accept(server_io).await.err().expect("no handshake");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// A client that does not trust the server's certificate fails,
    /// and the server sees the failure rather than hanging.
    #[tokio::test]
    async fn untrusted_server_fails_on_both_sides() {
        let server_pair = pair();
        let other = pair();
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let client = client_config(&other, &[]);
        let (s, c) = tokio::join!(
            accept_with(server_config(&server_pair, "http/1.1"), server_io),
            connect(&client, localhost(), client_io),
        );
        assert!(c.is_err());
        assert!(s.is_err());
    }

    #[tokio::test]
    async fn acceptor_wraps_a_config() {
        let pair = pair();
        let acceptor = TlsAcceptor::from(server_config(&pair, "http/1.1"));
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let client = client_config(&pair, &[]);
        let (s, c) = tokio::join!(
            acceptor.accept(server_io),
            connect(&client, localhost(), client_io),
        );
        s.unwrap();
        c.unwrap();
    }
}
