# Stage 26 — HTTPS Egress Mediation

## Concepts Learned

A sandboxed program that calls a credentialed HTTPS API faces a credential
dilemma: the application needs to reach the API, but the API token must not
enter the sandbox, where any compromised or curious workload could read it.
The resolution is to move the credential *out* of the workload entirely: the
application speaks to a mediator it trusts, and the mediator — which alone
holds the token — speaks to the API.

The stage's central lesson is that **TCP mediation and HTTP inspection are
different operations**. A TCP relay (or an ordinary `CONNECT` tunnel) carries
TLS ciphertext verbatim and can never touch a header inside it. Editing a
header requires terminating the client's TLS at the proxy — which means the
client must trust a proxy CA — and then establishing a *separate*, verified
TLS session to the real server. Two TLS sessions, two trust domains, one
HTTP conversation in the middle. This is exactly OpenShell's supervisor
network pipeline shape, and gVisor-adjacent in spirit: the sensitive
operation happens outside the sandbox kernel, in a small dedicated process.

Three smaller lessons fell out of the implementation:

- **Authority is three claims, not one.** The CONNECT target, the TLS SNI,
  and the HTTP `Host` header can each name a different host. A proxy that
  checks only one can be smuggled across hosts on a reused tunnel, so the
  gateway validates all three against the route on *every* request.
- **Client routing and enforcement are separate.** The original explicit
  CONNECT milestone could be selected by client proxy configuration, but
  current Avisor launches remove process-global proxy variables and use
  transparent policy DNS plus Sentry destination mapping. The enforcement
  half remains a default-deny egress policy at the syscall boundary.
- **A placeholder is a reference, not proof.** Replace mode lets an SDK
  carry an opaque placeholder instead of a token; the gateway substitutes
  only the exact configured placeholder and refuses anything else, because
  forwarding unrecognized credential material would launder it upstream.

## What Was Built

- **`avisor-egress` crate** — the gateway:
  - `config.rs`: a strict hand-rolled line format (`listen`, optional pinned
    CA, `[[route]]` tables with exact `host:port`, upstream dial target,
    upstream verification name, pinned upstream CA roots, header, mode,
    path prefix, and an `allow_addr` CIDR policy for resolved upstream
    addresses — mandatory for hostname upstreams, the SSRF guard).
  - `ca.rs`: an ephemeral (or pinned) rcgen CA that signs per-host leaf
    certificates on demand; the private key never leaves the process. The
    rustls certificate resolver refuses a handshake whose SNI is not the
    tunnel authority.
  - `http.rs`: bounded HTTP/1.1 head parsing (16 KiB, obs-fold refused,
    `Content-Length`+`Transfer-Encoding` refused per RFC 9112 §6.1) and
    head rewriting; bodies stream verbatim by framing.
  - `inject.rs`: inject mode (strip every copy of the header, set one) and
    replace mode (substitute the known placeholder, reject the rest).
  - `proxy.rs`: the per-connection flow — CONNECT admission, TLS
    termination, per-request authority/path/injection validation, upstream
    dial with certificate verification for the configured name, verbatim
    relay, no redirect following; 64-connection cap, 60 s idle timeout,
    10-minute lifetime cap; logs carry no credential material.
- **Supervisor integration** (`runtime/egress.rs`): the CLI forks the
  gateway before container preparation (the Gofer pattern), reads a
  socketpair handshake carrying only the public CA certificate and the
  listen address, and tears the gateway down by closing the socket (the
  gateway's watchdog exits on EOF; Drop reaps with a SIGKILL backstop).
- **Container wiring**: `--egress FILE`; the CA is injected as a read-only
  `BindFile` both at `/etc/ssl/certs/avisor-egress-ca.pem` and appended to
  the rootfs's system CA bundle (so no `SSL_CERT_FILE` is needed); the
  guest's egress policy comes from the gateway handshake; current container
  preparation removes inherited proxy environment variables.
- **`EgressPolicy`** (`kernel/egress.rs`): `Open` without `--egress`
  (unchanged behavior); with it, `connect(2)` permits only the gateway and
  every datagram send fails with `EPERM` — checked at the syscall boundary
  in `sys_connect` and the shared `send_bytes` path.
- **Verification**: `stage26_egress_gateway_injects_and_denies`, using a
  local python TLS upstream and a synthetic token.

## End-to-End Walkthrough

`avisor run --net mvX=10.203.0.2/30 --egress gateway.conf /usr/bin/curl
https://upstream.test:9443/v1/data`

1. The CLI forks the gateway. The gateway parses its config, generates a
   fresh CA, binds `10.203.0.1:8443` (the veth host address), and reports
   the public CA certificate and listen address over the socketpair.
2. `prepare()` injects the CA into the guest — standalone at
   `/etc/ssl/certs/avisor-egress-ca.pem` and appended to the system bundle
   at `/etc/ssl/certs/ca-certificates.crt` — sets the egress policy and
   removes proxy environment variables. The sandbox starts; the Gofer,
   Sentry, and guest never see the CA key or the token.
3. In the historical explicit-mode walkthrough, curl connects to the
   gateway through a direct `--proxy http://10.203.0.1:8443` argument and sends
   `CONNECT upstream.test:9443`, and the gateway admits it against the
   route table — an unconfigured authority gets 403 here.
4. The gateway terminates curl's TLS with a certificate for
   `upstream.test` signed by the per-run CA (curl verifies it against the
   injected CA; a mismatched SNI aborts the handshake).
5. Per request — including reused keep-alive requests — the gateway checks
   that `Host` matches the tunnel authority and the path matches the
   route, strips the client's duplicate `X-Api-Key` headers, and sets
   exactly one carrying the token.
6. The gateway dials the configured upstream (`127.0.0.1:9443`, validated
   against `allow_addr`), verifies its certificate for `upstream.test`
   against the pinned upstream CA, forwards the rewritten request, and
   relays the response verbatim. A 302 is relayed, never followed.
7. Sandbox exit closes the supervisor's socket; the gateway's watchdog
   exits the process and the CLI reaps it.

## Run and Verify

Build, lint, and unit tests:

```bash
cargo build
cargo clippy
cargo test -p avisor-egress
```

The end-to-end test (needs passwordless sudo, iproute2, curl, python3,
openssl):

```bash
cargo test --test syscalls stage26 -- --nocapture
```

A manual run looks like:

```bash
sudo ip link add mvh type veth peer name mvs
sudo ip link set mvh up; sudo ip link set mvs up
sudo ip addr add 10.203.0.1/30 dev mvh
# gateway.conf: listen = 10.203.0.1:8443 plus one [[route]] (see the test)
sudo ./target/debug/avisor run --net mvs=10.203.0.2/30 --egress gateway.conf \
  /usr/bin/curl -sS https://upstream.test:9443/v1/data
```

No proxy or CA environment variables are used by current transparent mode:
the Sentry maps approved destinations to the gateway, and the gateway CA is
appended to the rootfs's system bundle. To exercise the retained explicit
CONNECT protocol, pass curl `--proxy http://10.203.0.1:8443` directly.

## Known Limitations and Divergences

- **HTTP/1.1 only**, by design: no HTTP/2 or HTTP/3, no upgrades, no
  pipelining. Certificate pinning and client-held upstream mTLS keys are
  unsupported (the design doc's stated limits).
- **Sandbox authentication is listener isolation** on the dedicated veth
  pair. On a shared network this is not an identity; proxy authentication
  is follow-up work, as the design doc anticipates.
- **Managed containers** (`avisor create`) do not yet spawn the gateway;
  the shim-side wiring is the same three-line pattern and is follow-up.
- **Transparent mode is IPv4-only.** Stage 28 generalized it to multiple
  routes and ports. It uses in-Sentry policy DNS on virtual UDP 53 and direct
  TLS over a dedicated TAP. With a user-owned TAP the launch needs no `sudo`.
  DNS over TCP, shared links, and managed containers are not supported.
  See the design document for configuration and usage.
- The gateway is a boundary for *credential injection*, not a
  data-loss-prevention system: a trusted upstream could reflect the
  credential in a response body, and response redaction is out of scope.
- One upstream connection per tunnel, reused across keep-alive requests;
  cross-request pipelining is not supported.

The design record, including the implementation decisions, is in
[`docs/design/https-egress-mediation.md`](../design/https-egress-mediation.md).
The implementation landed in
[commit `5ef2b22`](https://github.com/provon/avisor/commit/5ef2b22).
