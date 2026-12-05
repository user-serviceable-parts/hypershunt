<div align="center">
  <img src="docs/hs-logo.svg" alt="hypershunt" width="440">
  <p>HTTP server and reverse proxy.<br>
  Simple configuration. Just works. No surprises.<br>
  Written in Rust for memory safety.</p>

  <p>
  <a href="https://github.com/user-serviceable-parts/hypershunt/actions/workflows/build.yml"><img src="https://github.com/user-serviceable-parts/hypershunt/actions/workflows/build.yml/badge.svg" alt="build"></a>
  <a href="https://github.com/user-serviceable-parts/hypershunt/releases"><img src="https://img.shields.io/github/v/release/user-serviceable-parts/hypershunt?include_prereleases" alt="release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BSD--2--Clause-blue" alt="license"></a>
  </p>
</div>

> **Status:** stable — 1.5.0.  The configuration format is stable and
> the project follows semantic versioning.

hypershunt puts the whole serving stack in one coherent place: a
modern KDL configuration instead of accreted directive syntax,
first-class operations (systemd socket activation, hot config reload,
seamless binary upgrades with zero dropped connections), and
batteries-included authentication — OIDC single sign-on, JWT sessions,
PAM/LDAP/htpasswd — with no separate auth proxy to deploy.

**Post-quantum first.** Every TLS and HTTP/3 listener prefers
ML-KEM-1024 key exchange and the post-quantum hybrids before any
classical curve, with nothing to configure. The default is tuned for interoperability;
one property makes it follow NSA's CNSA 2.0 advisory strictly. See
[Post-quantum TLS](#post-quantum-tls).

A static site and an API behind automatic TLS is this:

```kdl
server state-dir="/var/lib/hypershunt"   // ACME certificate storage

listener "tcp://[::]:80"             // ACME challenges + redirects
listener "tcp://[::]:443" {
    tls "acme" email="you@example.com" {
        domain "example.com"
        domain "api.example.com"
    }
}

vhost "example.com" {
    location "/" { static root="/var/www/example" }
}

vhost "api.example.com" {
    location "/" { proxy { upstream "http://127.0.0.1:8080" } }
}
```

Or try it in one line, no root required — the container serves its own
documentation out of the box:

```sh
podman run --rm --pull=newer -p 8080:80 -p 8443:443 ghcr.io/user-serviceable-parts/hypershunt:latest
```

Open <http://localhost:8080> (or <https://localhost:8443> with the
ephemeral self-signed certificate), then walk through the
[Quick start](docs/quickstart.md).

## Post-quantum TLS

hypershunt is post-quantum first. Out of the box, every TLS listener
(HTTPS, HTTP/3 and TLS stream proxies) prefers ML-KEM-1024 key
exchange, falls back to the post-quantum hybrids (SECP384R1MLKEM1024,
X25519MLKEM768) before any classical curve, and can serve and verify
ML-DSA certificates. Traffic recorded today is protected against a
future quantum computer whenever the client supports it, with nothing
to configure.

The default is set for interoperability. It puts post-quantum and
CNSA algorithms first but still completes a handshake with clients
that have neither, so nothing breaks when you upgrade.

To follow NSA's CNSA 2.0 advisory strictly, set one property:

```kdl
server {
    tls-options crypto-profile="cnsa2"
}
```

| `crypto-profile` | Accepts |
| --- | --- |
| `"default"` | CNSA 2.0 first, then CNSA 1.0, then everything else |
| `"cnsa"` | CNSA 2.0, then CNSA 1.0; nothing else |
| `"cnsa2"` | CNSA 2.0 only: TLS 1.3, AES-256-GCM, ML-KEM-1024, ML-DSA-87 |

The strict profiles refuse any client or certificate outside the
profile. `"cnsa2"` needs an ML-DSA-87 certificate chain, which public
CAs do not issue yet. See
[`crypto-profile`](docs/reference.md#crypto-profile) for the details.

TLS and QUIC on these listeners, and on hypershunt's connections to
upstreams, run on
[scytale](https://github.com/user-serviceable-parts/scytale), a
pure-Rust cryptography library. It is not FIPS validated. Connections
to upstreams always use the interoperable default, whatever profile
the listeners use. The ACME, LDAP and OIDC clients are still on the
previous TLS stack and do not yet offer post-quantum key exchange.

## Features

- **Serving** --- static files (range, ETag, `try-files`), redirects,
  inline responses, custom error pages.
- **Routing** --- virtual hosts (literal + regex), request matchers,
  URL rewrites with regex captures.
- **Reverse proxy** --- HTTP/1, HTTP/2, HTTP/3 upstreams; load
  balancing, health checks, retries; FastCGI, SCGI, CGI.
- **Layer-4 proxy** --- TCP, UDP, and Unix-socket forwarders with
  optional TLS termination.
- **TLS** --- post-quantum key exchange by default; CNSA 2.0 and
  CNSA 1.0 profiles; ACME (HTTP-01, DNS-01, TLS-ALPN-01), file-based
  PEM, self-signed; OCSP stapling; mTLS with CRLs.
- **Auth & access control** --- HTTP Basic (PAM, LDAP, htpasswd),
  JWT sessions, OIDC SSO, firewall-style policy blocks.
- **Operations** --- compression, structured access logs, status page,
  health endpoints, hot reload, seamless binary upgrade, `.deb` /
  `.rpm` / OCI image.

…and more --- see the [configuration reference](docs/reference.md).

## Standards

| | |
|---|---|
| HTTP/1.1, HTTP/2, HTTP/3 | RFC 9112, RFC 9113, RFC 9114 |
| WebSocket; extended CONNECT | RFC 6455, RFC 8441 |
| TLS 1.2 / 1.3            | RFC 5246, RFC 8446 |
| ML-KEM key exchange; ML-DSA signatures | FIPS 203, FIPS 204 |
| CNSA 2.0 and CNSA 1.0 TLS profiles | draft-becker-cnsa2-tls-profile, RFC 9151 |
| ACME (HTTP-01, DNS-01, TLS-ALPN-01) | RFC 8555, RFC 8737 |
| OCSP stapling            | RFC 6066 §8 |
| JWT (ES256) / JWS / JWK / JWK thumbprint | RFC 7519, RFC 7515, RFC 7517, RFC 7638 |
| OAuth 2.0 PKCE, token revocation, resource indicators, `iss` param | RFC 7636, RFC 7009, RFC 8707, RFC 9207 |
| OpenID Connect 1.0 + back-channel logout | OIDC Core, OIDC Back-Channel Logout |
| HAProxy PROXY protocol v1 / v2 | HAProxy spec |
| CGI / FastCGI / SCGI     | RFC 3875, FastCGI 1.0, SCGI 1.0 |
| KDL configuration        | KDL v2 |

## Documentation

- [Quick start](docs/quickstart.md) --- five-minute container walkthrough.
- [Configuration guide](docs/guide.md) --- scenario-driven walkthroughs.
- [Configuration reference](docs/reference.md) --- every directive hypershunt accepts.
- [Grammar](docs/grammar.md) --- formal KDL syntax.
- [Manual](docs/manual.md) --- the hypershunt(1) man page.

## Install

Every [release](https://github.com/user-serviceable-parts/hypershunt/releases)
ships `.deb` and `.rpm` packages:

| Package | OS family | Architectures |
|---|---|---|
| `.deb` | Debian / Ubuntu | `amd64`, `arm64` |
| `.rpm` | RHEL / Fedora | `x86_64`, `aarch64` |

```sh
sudo dpkg -i hypershunt_<version>_<arch>.deb    # Debian/Ubuntu
sudo rpm -i  hypershunt-<version>.<arch>.rpm    # RHEL/Fedora
sudo systemctl enable --now hypershunt
```

Or install from source via crates.io:

```sh
cargo install hypershunt
```

This compiles from source and needs a C toolchain (cmake + a C compiler;
PAM headers on Unix) for the native dependencies --- the prebuilt
packages above are the lighter path.

Building from source (prerequisites, tests, and packaging) is covered in
[BUILD.md](BUILD.md).

Next steps: the [Quick start](docs/quickstart.md), then the
[configuration guide](docs/guide.md).

## fail2ban

The `.deb` / `.rpm` packages install ready-to-use (disabled) fail2ban
jails for the [security signals](docs/guide.md#security-signals-fail2ban).
For the container image they're bundled at
`/usr/share/doc/hypershunt/fail2ban/` to copy onto the host — fail2ban
runs on the host, not in the container.

## Operations notes

A fresh install ships an empty `/var/www/hypershunt/` and redirects `/`
to the bundled docs at `/docs/`; drop your own `index.html` into the
webroot and the redirect stops firing.

## License

BSD 2-Clause --- see [LICENSE](LICENSE).
