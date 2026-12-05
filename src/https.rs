// The connector hypershunt's own HTTP clients use: plain TCP for
// `http://`, TLS over `tls_io` for `https://`.
//
// It takes the place of hyper-rustls, which has no release for the
// rustls the rest of the crate is on.  What it has to do is small:
// connect, handshake under the right name, and tell hyper whether
// ALPN settled on HTTP/2.

use crate::tls_io::{self, ClientStream};
use hyper::Uri;
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::client::legacy::connect::{
    Connected, Connection, HttpConnector,
};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::net::TcpStream;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Which HTTP versions to offer a TLS upstream in ALPN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alpn {
    /// `http/1.1` only.
    Http1,
    /// `h2`, then `http/1.1`: the server picks.
    Http2AndHttp1,
}

/// Connects to `http://` and `https://` URIs.
#[derive(Clone)]
pub struct HttpsConnector {
    http: HttpConnector,
    tls: Arc<ClientConfig>,
    /// Sent as SNI and verified against, in place of the URI's host.
    server_name: Option<ServerName<'static>>,
}

impl std::fmt::Debug for HttpsConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpsConnector")
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

impl HttpsConnector {
    /// A connector over `http` using the trust settings in `tls`.
    /// `tls` must not carry an ALPN list of its own: the list is a
    /// property of the HTTP client being built, so it is set here.
    pub fn new(
        mut http: HttpConnector,
        tls: &ClientConfig,
        server_name: Option<ServerName<'static>>,
        alpn: Alpn,
    ) -> Self {
        // The inner connector otherwise refuses `https` URIs.
        http.enforce_http(false);
        let mut tls = tls.clone();
        tls.alpn_protocols = match alpn {
            Alpn::Http1 => vec![b"http/1.1".to_vec().into()],
            Alpn::Http2AndHttp1 => {
                vec![b"h2".to_vec().into(), b"http/1.1".to_vec().into()]
            }
        };
        Self {
            http,
            tls: Arc::new(tls),
            server_name,
        }
    }

    /// An HTTP/1.1 connector that trusts the bundled Mozilla roots,
    /// for hypershunt's own calls to public services (OCSP
    /// responders, DNS provider APIs, trace collectors).  No host
    /// certificate store is consulted, so a container needs none.
    pub fn with_webpki_roots() -> anyhow::Result<Self> {
        let tls = crate::upstream_tls::build_upstream_tls(
            &crate::config::UpstreamTlsConfig::default(),
        )?;
        Ok(Self::new(
            HttpConnector::new(),
            &tls.config,
            None,
            Alpn::Http1,
        ))
    }
}

/// The name to present for `uri`: its host, without the brackets an
/// IPv6 literal carries in a URI.
fn server_name_for(uri: &Uri) -> Result<ServerName<'static>, BoxError> {
    let host = uri.host().ok_or("URI has no host")?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Ok(ServerName::try_from(host)
        .map_err(|e| format!("invalid server name {host:?}: {e}"))?
        .to_owned())
}

impl tower_service::Service<Uri> for HttpsConnector {
    type Response = MaybeTls;
    type Error = BoxError;
    type Future = Pin<
        Box<dyn Future<Output = Result<MaybeTls, BoxError>> + Send + 'static>,
    >;

    fn poll_ready(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.http.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let https = uri.scheme_str() == Some("https");
        // Resolved before connecting, so a name that cannot be used
        // costs no connection.
        let name = match (https, &self.server_name) {
            (false, _) => None,
            (true, Some(name)) => Some(Ok(name.clone())),
            (true, None) => Some(server_name_for(&uri)),
        };
        let tls = self.tls.clone();
        let connecting = self.http.call(uri);
        Box::pin(async move {
            let name = name.transpose()?;
            let tcp = connecting.await?;
            let Some(name) = name else {
                return Ok(MaybeTls::Plain(tcp));
            };
            let stream = tls_io::connect(&tls, name, tcp.into_inner()).await?;
            Ok(MaybeTls::Tls(Box::new(TokioIo::new(stream))))
        })
    }
}

/// A connection to an upstream, encrypted or not.
pub enum MaybeTls {
    Plain(TokioIo<TcpStream>),
    // Boxed: the TLS state is far larger than a bare socket.
    Tls(Box<TokioIo<ClientStream<TcpStream>>>),
}

impl Connection for MaybeTls {
    fn connected(&self) -> Connected {
        match self {
            MaybeTls::Plain(io) => io.connected(),
            MaybeTls::Tls(io) => {
                let stream = io.inner();
                let connected = stream.io().connected();
                // hyper's client speaks HTTP/2 on a connection only
                // when told ALPN chose it.
                match stream.connection().alpn_protocol() {
                    Some(p) if p.as_ref() == b"h2" => connected.negotiated_h2(),
                    _ => connected,
                }
            }
        }
    }
}

impl Read for MaybeTls {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(io) => Pin::new(io).poll_read(cx, buf),
            MaybeTls::Tls(io) => Pin::new(io.as_mut()).poll_read(cx, buf),
        }
    }
}

impl Write for MaybeTls {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            MaybeTls::Plain(io) => Pin::new(io).poll_write(cx, buf),
            MaybeTls::Tls(io) => Pin::new(io.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(io) => Pin::new(io).poll_flush(cx),
            MaybeTls::Tls(io) => Pin::new(io.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(io) => Pin::new(io).poll_shutdown(cx),
            MaybeTls::Tls(io) => Pin::new(io.as_mut()).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UpstreamTlsConfig;
    use crate::upstream_tls::build_upstream_tls;
    use bytes::Bytes;
    use http_body_util::{BodyExt as _, Empty, Full};
    use hyper::{Request, Response};
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;
    use crate::test::certs::{PkiFiles, TestPki};
    use std::net::SocketAddr;

    fn uri(s: &str) -> Uri {
        s.parse().unwrap()
    }

    #[test]
    fn server_name_comes_from_the_uri_host() {
        let name = |s| server_name_for(&uri(s)).unwrap();
        assert_eq!(
            name("https://example.com:8443/x"),
            ServerName::try_from("example.com").unwrap()
        );
        assert_eq!(
            name("https://192.0.2.1/"),
            ServerName::try_from("192.0.2.1").unwrap()
        );
        // The brackets are URI syntax, not part of the address.
        assert_eq!(
            name("https://[2001:db8::1]:443/"),
            ServerName::try_from("2001:db8::1").unwrap()
        );
        assert!(server_name_for(&uri("https://bad_name!/")).is_err());
    }

    /// A TLS server on loopback answering every request with the
    /// HTTP version it was asked in.  `alpn` is what it accepts.
    async fn version_echo_server(
        pki: &TestPki,
        alpn: &[&str],
    ) -> SocketAddr {
        let mut cfg = (*pki.server_config()).clone();
        cfg.alpn_protocols =
            alpn.iter().map(|p| p.as_bytes().to_vec().into()).collect();
        let cfg = Arc::new(cfg);
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let cfg = cfg.clone();
                tokio::spawn(async move {
                    let Ok(tls) = tls_io::accept_with(cfg, tcp).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(
                        |req: Request<hyper::body::Incoming>| async move {
                            let body = format!("{:?}", req.version());
                            Ok::<_, std::convert::Infallible>(Response::new(
                                Full::new(Bytes::from(body)),
                            ))
                        },
                    );
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        TokioExecutor::new(),
                    )
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
                });
            }
        });
        addr
    }

    /// The name the test certificates are issued for.
    const NAME: &str = "backend.test";

    /// A CA with one leaf for `NAME`, and the CA written to a file
    /// that is removed when the returned guard drops.
    fn pki(tag: &str) -> (TestPki, PkiFiles) {
        let pki = crate::test::certs::issue(&[NAME]);
        let files = pki.write(&format!("https-{tag}"));
        (pki, files)
    }

    fn client(
        ca: &std::path::Path,
        server_name: Option<&str>,
        alpn: Alpn,
    ) -> Client<HttpsConnector, Empty<Bytes>> {
        let tls = build_upstream_tls(&UpstreamTlsConfig {
            ca_file: Some(ca.to_string_lossy().into_owned()),
            server_name: server_name.map(str::to_owned),
            ..Default::default()
        })
        .unwrap();
        let connector = HttpsConnector::new(
            HttpConnector::new(),
            &tls.config,
            tls.server_name.clone(),
            alpn,
        );
        Client::builder(TokioExecutor::new()).build(connector)
    }

    async fn get(
        client: &Client<HttpsConnector, Empty<Bytes>>,
        url: String,
    ) -> Result<String, String> {
        let resp = client.get(uri(&url)).await.map_err(|e| {
            // The cause is what says "certificate", not the wrapper.
            let mut msg = e.to_string();
            let mut source = std::error::Error::source(&e);
            while let Some(s) = source {
                msg = format!("{msg}: {s}");
                source = s.source();
            }
            msg
        })?;
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        Ok(String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn https_negotiates_http2_when_both_sides_offer_it() {
        let (pki, files) = pki("h2");
        let ca = &files.ca;
        let addr = version_echo_server(&pki, &["h2", "http/1.1"]).await;
        let name = Some(NAME);
        let url = format!("https://{addr}/");

        let h2 = client(ca, name, Alpn::Http2AndHttp1);
        assert_eq!(get(&h2, url.clone()).await.unwrap(), "HTTP/2.0");
        // A client that offers only HTTP/1.1 gets HTTP/1.1.
        let h1 = client(ca, name, Alpn::Http1);
        assert_eq!(get(&h1, url).await.unwrap(), "HTTP/1.1");
    }

    #[tokio::test]
    async fn https_falls_back_to_http1_against_an_http1_server() {
        let (pki, files) = pki("h1");
        let addr = version_echo_server(&pki, &["http/1.1"]).await;
        let c = client(&files.ca, Some(NAME), Alpn::Http2AndHttp1);
        assert_eq!(
            get(&c, format!("https://{addr}/")).await.unwrap(),
            "HTTP/1.1"
        );
    }

    /// Without the override the certificate is checked against the
    /// URI's host, here an IP address the certificate does not name.
    #[tokio::test]
    async fn https_verifies_the_name_it_connects_under() {
        let (pki, files) = pki("name");
        let addr = version_echo_server(&pki, &["http/1.1"]).await;
        let c = client(&files.ca, None, Alpn::Http1);
        let err = get(&c, format!("https://{addr}/")).await.unwrap_err();
        assert!(err.contains("certificate"), "{err}");
    }

    /// A server signed by a CA the client does not trust is refused.
    #[tokio::test]
    async fn https_refuses_an_untrusted_issuer() {
        let (pki, _files) = pki("issuer-a");
        let (_other, other) = self::pki("issuer-b");
        let addr = version_echo_server(&pki, &["http/1.1"]).await;
        let c = client(&other.ca, Some(NAME), Alpn::Http1);
        let err = get(&c, format!("https://{addr}/")).await.unwrap_err();
        assert!(err.contains("certificate"), "{err}");
    }

    #[tokio::test]
    async fn plain_http_is_not_wrapped() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(|_req| async {
                Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                    Bytes::from_static(b"plain"),
                )))
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tcp), service)
                .await;
        });
        let c: Client<HttpsConnector, Empty<Bytes>> =
            Client::builder(TokioExecutor::new())
                .build(HttpsConnector::with_webpki_roots().unwrap());
        assert_eq!(get(&c, format!("http://{addr}/")).await.unwrap(), "plain");
    }
}
