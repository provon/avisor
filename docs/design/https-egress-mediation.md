# HTTPS Egress Mediation and Credential Injection

**Status:** Stage 26 implements explicit mediation and the first,
single-route transparent mode. Multi-route transparent mediation remains
follow-up work.

## Problem

Let a sandboxed application call an approved HTTPS API without giving the
application the upstream credential. The proxy should either replace an opaque
credential placeholder supplied by an SDK or add a configured header when the
application supplies none. Preserve the original API URL for clients that
support a forward proxy; tackle clients that cannot configure one separately.

TCP mediation and HTTP inspection are different operations. A TCP proxy can
carry TLS ciphertext but cannot edit a header inside it. An ordinary HTTP
`CONNECT` tunnel does not change this. Header injection requires the client to
trust a proxy certificate, the proxy to terminate client TLS, and the proxy to
establish a separate, verified TLS connection to the upstream.

## Reference: OpenShell

OpenShell checkout `22c8e35` has both an explicit proxy entry point and a
transparent path. In its seccomp-broker path:

1. Policy DNS gives the workload a synthetic IP for an approved hostname and
   records the mapping. DNS preserves the name for later policy evaluation; it
   does not itself redirect a TCP stream.
2. The broker intercepts the workload's `connect(2)` and sends its destination
   and process identity to the Supervisor. After admission, the broker connects
   the workload socket to a local relay. It hands the relay stream to the
   Supervisor while preserving the original destination as metadata.
3. The Supervisor recovers the hostname and feeds the stream into its internal
   `CONNECT` pipeline. It can present a hostname certificate signed by a CA
   trusted by the sandbox, inspect the decrypted request, and establish a
   separate TLS session to the real server.
4. Provider policies bind static placeholder replacement and dynamic token
   grants to approved destinations. A raw TLS tunnel cannot inject a header.

Source entry points in OpenShell: `connect_socket` and `establish_relay` in
`crates/openshell-sandbox/src/network_broker.rs`, `handle_mediated_connection`
in `crates/openshell-supervisor-network/src/proxy.rs`, and the TLS and token
grant modules under `crates/openshell-supervisor-network/src/l7/`.

## Avisor Architecture

Avisor already intercepts network syscalls, but Internet sockets are
`smoltcp` objects, not native TCP file descriptors. Its Sentry network handlers
are in [`network/sock.rs`](../../crates/avisor-sentry/src/network/sock.rs), and
its container setup supplies an injected resolver configuration through
[`container.rs`](../../crates/avisor-sentry/src/container/container.rs).
Do not copy OpenShell's retained-host-socket relay into Avisor. Keep guest TCP
in `smoltcp` and run TLS, HTTP parsing, and secret loading in a separate
host-side gateway reachable over TAP. The Gofer does not handle network
traffic or credentials. The Sentry does not read gateway secret files or
perform TLS inspection.

```text
Guest application       Host-side gateway                  Upstream API
      |                         |                                |
      |-- CONNECT api:443 ----->|  authenticate + authorize      |
      |== TLS for api =========>|                                |
      |-- HTTP request in TLS ->|  check route + inject header   |
      |                         |== verified TLS for api =======>|
      |<--------- response -----|<--------- response ------------|
```

### Milestone 1: Explicit Inspection Proxy

- Run the gateway as an opt-in companion process. Reuse TAP networking and
  provision the gateway CA's public certificate through the workload's normal
  trust configuration. The CONNECT ingress protocol remains a useful
  compatibility and test surface, but Avisor does not activate it through
  process-global proxy environment variables. Do not put the CA private key
  or upstream token in the rootfs, guest environment, or CLI arguments.
- Admit one exact hostname and port initially. Use configured upstream
  identities rather than a caller-selected dial target. Check the tunnel
  authority and TLS name, then validate HTTP request authority, method, and
  path before injection on **each** request, including on reused connections.
  Reject inconsistent authorities. Validate the resolved upstream address
  against deployment policy and verify its TLS certificate for the configured
  hostname. Do not follow redirects in the gateway.
- Authenticate the sandbox before permitting a credentialed route. Do not
  assume a TAP source IP is a trustworthy identity on a shared network. For
  the first dedicated TAP deployment, use a per-sandbox gateway listener with
  host-enforced isolation, or require separate proxy authentication. A proxy
  login identifies the sandbox; the upstream Token is a separate credential.
- Start with one host-managed static token source. Support a route-level
  **inject** mode that removes all existing copies of the configured header
  before setting it, and optionally a **replace** mode that requires a known,
  sandbox-scoped placeholder in the configured header. A placeholder is a
  reference, not proof of sandbox identity. Reject unknown or out-of-scope
  placeholders rather than forwarding them. OAuth grants, caching, and
  rotation are follow-up work, not prerequisites for automatic injection.
- If mediation is mandatory, enforce a default-deny guest egress policy on
  the workload-side boundary, allowing only the gateway and required
  infrastructure. Cover IPv4 and IPv6 and deny direct TCP and UDP/QUIC;
  guest DNS to any resolver address is answered locally as policy DNS
  rather than forwarded. Keep gateway-originated upstream traffic separate.
  Client-side proxy settings alone are configuration, not enforcement.

### Milestone 2: Transparent Mediation

The first implementation takes the Sentry `connect(2)` option below. A single
static mapping fixes the gateway's route at startup, so no side channel is
needed to carry an arbitrary destination through the TAP ingress. It does
not assign the synthetic IP to a host interface or require a NAT rule.

Set `synthetic_ip = 198.18.0.1` before `[[route]]` in the existing `--egress`
config. Use a concrete IPv4 `listen` on a dedicated TAP and configure exactly
one hostname route with `port = 443`. The host TCP listener may use a high
port. With a TAP owned by the invoking user, start without `sudo`:

```sh
./target/release/avisor run \
  --net 'tap:mv-tap=10.0.0.2/30' --egress gateway.conf \
  /usr/bin/curl https://api.example.com/v1/models
```

Here `gateway.conf` listens on `10.0.0.1:8443`, and `mv-tap` is already
configured with `10.0.0.1/30` on the host. Creating or configuring TAP can
require administrator privileges once; neither Avisor nor the gateway needs
to bind host UDP 53. Run only with a dedicated and isolated TAP. The source IP
filter is not authentication on a shared link.

In this mode Avisor removes proxy environment variables and answers every
guest UDP datagram to destination port 53 locally as policy DNS, whatever
resolver address the guest's `/etc/resolv.conf` names — the Sentry's hook
runs before routing, so no resolver override is injected and the query
never crosses TAP. The reply is queued in-process on the originating
virtual socket, sourced from the queried address so the guest's stub
resolver accepts it as that server's answer. DNS returns one IPv4 A record,
NODATA for AAAA on that name, and NXDOMAIN for unknown names. The same
bounded queue drives `poll`, `FIONREAD`, and receives. The Sentry permits
UDP/53 to any address (the destination is never dialed) and maps only
`synthetic_ip:443` to the gateway TCP listener. The guest still sees the
synthetic peer from `getpeername(2)`. Raw TLS enters the same HTTP validation
and injection code as explicit CONNECT. Production Avisor launches use
transparent mode; explicit CONNECT is retained as a directly configured
compatibility and test protocol, not an environment-driven launch mode.

DNS over TCP, multi-route or IPv6 synthetic addresses, shared-link
authentication, and managed-container lifecycle are not part of this slice.
As with explicit mode, the workload must trust the gateway CA.

Run `cargo test --test syscalls stage26_egress_gateway_injects_and_denies --
--nocapture` to exercise both modes. The test uses `sudo` for temporary
interface setup and the separate AF_PACKET scenario, but runs the TAP
scenario directly as the invoking user.

#### Multi-route Follow-up

Pursue this only for clients that cannot configure a proxy. Introduce a
policy DNS resolver and a per-sandbox mapping from synthetic addresses to
approved names. Supply its address via the existing resolver-config seam.
When a guest makes a TCP connection to a mapped address, the preferred design
is to route the synthetic address range over TAP to dedicated gateway ingress
and preserve the original destination there. The DNS service and gateway must
share the sandbox's mapping scope, lifetime, and policy generation. Never
authorize or inject a credential based solely on untrusted SNI or HTTP Host.
Reject a missing or stale mapping unless it can be refreshed and reauthorized
for the same name. Do not recycle an address to another name within the
sandbox lifetime.

If the network backend cannot preserve a reliable destination identity at
gateway ingress, evaluate a narrow Sentry `connect(2)` routing hook instead.
It would map the logical guest destination to gateway ingress while retaining
the original peer for guest-visible socket queries and passing trustworthy
destination metadata to the gateway. It must preserve blocking and nonblocking
connect, `EINPROGRESS`, `SO_ERROR`, and poll/epoll readiness through the existing
reactor. Do not introduce guest host-socket descriptors or a second Sentry
runtime. Neither transparent option removes the need for a trusted client CA.

### Milestone 3: Multi-route Transparent Mediation (Stage 28)

Milestone 3 implements the follow-up above with the Sentry `connect(2)`
option, generalized from one static mapping to a per-sandbox pool:

- **Configuration.** `transparent = true` selects transparent mode;
  `synthetic_ip` becomes the optional pool *base* (default `198.18.0.1`,
  must stay inside `198.18.0.0/15`) and its presence alone still implies
  transparent mode, so Milestone-2 configs keep working unchanged. The
  single-route restriction is dropped: every `[[route]]` is admitted, with
  any port (the guest dials `synthetic:port`; DNS carries no port, so the
  port dimension is checked at connect time).
- **Address pool.** Policy DNS allocates one stable synthetic address per
  approved name on first resolution, from `base` upward. The name↔address
  map lives in the Sentry for the sandbox lifetime and addresses are never
  recycled to another name (the follow-up's anti-confusion rule); pool
  exhaustion answers NXDOMAIN rather than reusing. Unknown names remain
  NXDOMAIN; AAAA on an approved name remains NODATA.
- **Address-independent interception.** Policy DNS matches on the UDP
  destination port alone: any guest datagram to port 53 is answered
  locally, whatever resolver address the guest's configuration names
  (image-provided, host-inherited, or a loopback stub), so no
  `/etc/resolv.conf` override is injected and explicit-server queries get
  the same policy answers. The reply is sourced from the queried address.
- **Route identity: a trusted prefix.** The gateway cannot infer the route
  from client bytes (SNI/Host are untrusted), so the Sentry tells it: after
  the mapped connection is established and before any guest byte, the
  netstack prepends one line, `AVISOR-DST <host> <port>\n`, drawn from the
  Sentry's own mapping. The gateway reads that line (bounded), selects the
  route from its *own* config, and only then starts TLS; a mismatched SNI
  is still refused by the certificate resolver, so the prefix and TLS name
  must agree. The prefix is trustworthy because in transparent mode the
  guest cannot open a raw connection to the gateway listener at all —
  `connect` to it is `EPERM` — so every accepted connection arrived through
  the Sentry's mapping path. (The host can reach the listener; the host is
  trusted.) The netstack holds the prefix until the socket is established
  and flushes it ahead of guest data, preserving stream order for
  non-blocking connects; `getpeername(2)` keeps reporting the synthetic
  peer.
- **Handshake.** The gateway reports `TRANSPARENT <pool-base>` plus one
  `ROUTE <host> <port>` line per route; the Sentry builds its approved-name
  set and pool from that, never from the config file (the supervisor still
  does not parse gateway configuration).

DNS over TCP, IPv6 synthetic addresses, shared-link authentication, and
managed-container lifecycle remain out of scope, as does per-connection
policy reload.

## Limits and Verification

Start with inspectable HTTP/1.1 over TLS. Certificate pinning, client-held
upstream mTLS keys, HTTP/3, and arbitrary TCP protocols are not supported for
credential injection in this milestone. If an opaque passthrough route is
added later, make it explicit, separately authorized, and never credentialed.
Inspection or policy failure on a credentialed route must not fall back to
passthrough. Bound request headers, connection lifetimes, and concurrent
connections. Do not log tokens, placeholders, or raw authorization headers.

Verify with a sandboxed client, a local TLS upstream, and a synthetic test
token; no real provider account is required:

- The client keeps its original API URL, trusts the configured CA, and can
  call the allowed route without the upstream token. The upstream sees
  exactly one injected header, even if the client supplied duplicates.
- Wrong sandbox identity, disallowed host or path, mismatched authority,
  untrusted upstream certificate, or unavailable credentials fail without a
  credential-bearing upstream request. An upstream redirect does not trigger
  a second gateway request carrying the credential.
- Removing proxy settings does not permit direct egress in mandatory mode.
  Guest-visible environment, responses from the controlled upstream, and
  gateway logs do not contain the test token. Real upstreams must be trusted
  not to reflect credentials in responses; this is not a response-redaction
  or data-loss-prevention system.
- The transparent milestone adds a no-proxy-environment test, mapping
  isolation and policy reload checks, and native comparisons for socket
  completion and error semantics. Ordinary `avisor run` behavior without
  mediation remains unchanged.

## Implementation Record (Milestone 1, Stage 26)

The concrete decisions taken, beyond what the sections above prescribe:

- **Gateway process.** A new crate, `avisor-egress`, forked by the CLI
  before container preparation (the Gofer pattern: socketpair + fork, child
  calls `avisor_egress::serve`). The fork happens while the CLI is still
  single-threaded; the gateway then runs blocking `std::net` with one
  thread per connection (cap 64) — no async runtime, matching the Gofer's
  discipline. Teardown is EOF-driven: dropping the supervisor's socket end
  makes the gateway's watchdog exit the process.
- **TLS stack.** rustls (ring provider) for both directions; rcgen for the
  CA and per-host leaf issuance. New dependencies, approved for this stage.
- **CA provisioning.** The CA is generated inside the gateway at startup
  (ephemeral; a pinned CA may be configured) and the private key never
  leaves the process. The public certificate crosses the socketpair
  handshake, and the CLI injects it two ways: a well-known standalone file
  at `/etc/ssl/certs/avisor-egress-ca.pem`, and — so no `SSL_CERT_FILE` is
  needed — appended to the rootfs's system CA bundle
  (`etc/ssl/certs/ca-certificates.crt`, or the RHEL path when that is what
  the rootfs has), served virtually via the Stage 16 `BindFile` mechanism
  so a read-only rootfs is unaffected.
- **Client routing.** Current Avisor launches do not seed or honor
  process-global HTTP proxy variables for egress mediation. Container
  preparation removes inherited and user-supplied proxy variables whenever
  `--egress` is active. Policy DNS plus the Sentry's transparent destination
  mapping select the gateway. The explicit CONNECT ingress remains available
  for focused compatibility tests through a client's direct command-line
  option.
- **Sandbox authentication.** Listener isolation, the design's first
  option: the gateway binds the host side of the dedicated per-sandbox
  veth pair, so only that sandbox can reach it. Proxy authentication
  remains follow-up work for shared-network deployments.
- **Route model.** Exact `host:port` authorities; per-route upstream dial
  target, upstream TLS verification name (`upstream_name`, which may
  differ from the CONNECT host), pinned upstream CA roots (no system-root
  dependency), optional `path_prefix`, and an `allow_addr` CIDR list that
  resolved upstream addresses must satisfy (mandatory for hostname
  upstreams — the SSRF guard). Configuration is a hand-rolled line format
  (`--egress FILE`); unknown keys are fatal. Route keys may be hoisted
  before the first `[[route]]` as shared defaults (e.g. `port`, `upstream`,
  `upstream_ca`, `mode`, `script`, `allow_addr`); a route-level value
  overrides the default, `allow_addr` replaces the default list wholesale,
  and `secret NAME` overrides by name — `host` is the only key that must be
  written per route.
- **Injection.** `inject` strips every existing copy of the configured
  header and sets exactly one; `replace` requires every copy to carry the
  configured placeholder and substitutes it, rejecting anything else with
  403 before any upstream traffic. The token comes from a host-side file
  and is never logged.
- **Egress enforcement.** `EgressPolicy` in the Sentry
  (`kernel/egress.rs`): with `--egress`, `connect(2)` permits only the
  gateway's address and all datagram sends fail with `EPERM`; without it,
  behavior is unchanged. The check sits at the syscall boundary (the
  workload-side boundary), not in smoltcp.
- **HTTP scope.** Hand-rolled bounded HTTP/1.1 (16 KiB heads, obs-fold
  refused, Content-Length+Transfer-Encoding refused per RFC 9112 §6.1);
  bodies stream verbatim by framing; keep-alive validated per request;
  redirects relayed, never followed.
- **Managed mode.** `avisor create` does not yet spawn the gateway; the
  same three-line pattern in `run_shim` is follow-up work.
- **Verification.** `tests/syscalls.rs::stage26_egress_gateway_injects_and_denies`
  covers the gateway with a local python TLS upstream and a synthetic token:
  explicit CONNECT is selected by curl's direct `--proxy` argument, while
  transparent mode needs no client proxy configuration. The test covers a
  single injected header despite client duplicates, replace-mode placeholder
  rules, 403 for unconfigured authorities, relayed-not-followed redirects,
  EPERM for direct egress, removal of proxy environment variables, and token
  absence from the guest environment and gateway logs.

## Follow-up: Scripted Policies (Stage 27)

The declarative `inject`/`replace` modes generalize into a per-route,
sandboxed Lua hook (`mode = script`) for business-owned traffic rules —
method/path gates and arbitrary header rewrites fed by host-side secrets.
The route table stays the security boundary; the hook runs behind it, fails
closed, and cannot touch authority or framing headers. Design, hook
contract, and sandbox rules:
[`egress-scripting.md`](egress-scripting.md).
