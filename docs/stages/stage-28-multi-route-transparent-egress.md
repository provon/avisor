# Stage 28 — Multi-Route Transparent Egress

Commit:
[`7f5b093`](https://github.com/provon/avisor/commit/7f5b093).
Design record: Milestone 3 of
[`docs/design/https-egress-mediation.md`](../design/https-egress-mediation.md).
Builds on Stage 26 (the gateway and Milestone 2's single-route transparent
mode) and composes with Stage 27 (scripts run unchanged behind every route).

## What this stage is

Milestone 2 let one approved domain be reached with zero client
configuration: policy DNS answered one synthetic address, and a static
mapping sent its connections to the gateway. Real egress policies have many
domains. This stage generalizes the mechanism:

- `transparent = true` in `gateway.conf` selects the mode; **no
  `synthetic_ip` is needed** — the address pool base defaults to
  `198.18.0.1` (a bare `synthetic_ip` still works and implies the mode, so
  Milestone-2 configs are untouched).
- Every `[[route]]` is admitted, on any port. Each approved hostname gets
  its own stable synthetic address, allocated on first resolution.

## Concepts learned

### The synthetic address is a trusted identity carrier

The design doc's hard rule is that credentials must never be authorized
from untrusted SNI or HTTP Host — those are guest bytes. But then how does
the gateway know which route (which credential, which upstream) a
transparent connection belongs to? The answer is to establish the binding
at *resolution time* inside trusted components: the Sentry's policy DNS
assigns the address, the Sentry's connect hook recognizes it, and the guest
can only use what it was given. The synthetic address is not an address at
all — it is a capability-like handle that names a route. (Consumer proxies
call this "fake-ip"; Clash's default pool is the same 198.18.0.0/16 idea.)

### The never-recycle rule

The pool's name↔address map is append-only for the sandbox lifetime. If
198.18.0.5 could be rebound from api-a.example to api-b.example, a guest
holding a cached DNS answer for api-a would send its traffic into api-b's
credential route. Stability per name plus never-recycle makes stale caches
harmless. Exhaustion (2^17 addresses) answers NXDOMAIN rather than reusing.

### The trusted prefix, and why the gateway may believe it

Route identity must cross a process boundary (Sentry → gateway) without
touching guest bytes. The Sentry writes one line —
`AVISOR-DST <host> <port>\n` — into the connection before any guest data;
the gateway reads it and selects the route *from its own config*. Believing
a plaintext prefix would normally be absurd; it is sound here because of a
provable invariant: in transparent mode the egress policy refuses guest
connections to the gateway listener with `EPERM`, so **every** accepted
connection arrived through the Sentry's mapping path. (The host can reach
the listener; the host is trusted.) The TLS layer then double-checks the
claim: the certificate resolver refuses an SNI that differs from the
assigned route, so a confused or buggy Sentry cannot smuggle a mismatched
name through. This is the same trust shape as HAProxy's PROXY protocol
between trusted hops.

### Ordering the prefix ahead of guest bytes

The guest may `send` immediately after a non-blocking connect completes.
The netstack holds the prefix in `tcp_connect_start` and `tcp_send_once`
flushes it first, reporting "no room" until it is fully queued — so stream
order is preserved without touching the reactor, and `EINPROGRESS`,
`SO_ERROR`, and poll/epoll semantics are exactly the reactor's existing
ones (the Milestone-2 follow-up's constraint). On the gateway side the
mirror problem appears: the prefix line and the TLS ClientHello can arrive
in one segment, so the ingress reader replays bytes read past the line into
the TLS session (`PrefixedStream`) instead of dropping them.

## Walkthrough: what changed

- `avisor-egress/src/config.rs` — `transparent = true` switch;
  `synthetic_ip` demoted to optional pool base; single-route/port-443
  restrictions removed; every transparent route host must be a DNS name.
- `avisor-egress/src/lib.rs` — handshake v2: `TRANSPARENT <base>`, one
  `ROUTE <host> <port>` per route, `END` terminator (a partial stream read
  can never parse as a complete list).
- `avisor-egress/src/proxy.rs` — `read_dst_prefix` (bounded, pre-TLS) and
  `PrefixedStream`; both ingress modes converge on the same per-route flow.
- `avisor-sentry/src/kernel/egress.rs` — `TransparentEgress` with the
  append-only `SyntheticPool` behind a shared `Arc<Mutex<_>>`;
  `tcp_target` now returns the wire endpoint plus the trusted prefix;
  port-dimension enforcement moved to connect time (DNS is port-blind).
- `avisor-sentry/src/network/policy_dns.rs` — wire parsing split from
  policy: the caller's resolver decides approved names, the module builds
  strict replies (A / NODATA / NXDOMAIN, compression refused).
- `avisor-netstack/src/stack.rs` — `pending_prefix` per connection, flushed
  in `tcp_send_once` before guest bytes; dropped on close/abort/remove.
- `avisor-sentry/src/runtime/egress.rs` — handshake v2 parsing into
  `TransparentInfo { pool_base, routes }`, plumbed through the container
  spec into the egress policy.

## End-to-end example

```text
guest: curl https://alpha.test/v1/data        (no proxy env, URL unchanged)
 1. resolve alpha.test → Sentry policy DNS allocates 198.18.0.1 (first name)
 2. connect(198.18.0.1:443) → mapped: netstack dials gateway 10.205.0.1:8443
 3. netstack writes "AVISOR-DST alpha.test 443\n", then the ClientHello
 4. gateway: prefix → route alpha.test; TLS leaf for alpha.test (SNI must match)
 5. per-request checks + route policy (inject/script) add alpha's credential
 6. upstream dial from config (allow_addr-checked); response relayed verbatim
guest: curl https://beta.test/... → 198.18.0.2 → same pipeline, beta's credential
guest: other.test → NXDOMAIN; connect(198.18.0.1:444) → EPERM;
       connect(10.205.0.1:8443) → EPERM (the prefix-trust invariant)
```

## How to run and verify

```sh
cargo test -p avisor-sentry policy_dns      # DNS wire + pool unit tests
cargo test -p avisor-sentry egress          # policy/pool/prefix unit tests
cargo test --test syscalls stage26          # single-route config still passes
cargo test --test syscalls stage28          # two domains, per-route credentials
```

The stage28 test asserts: distinct stable pool addresses per name; NXDOMAIN
for unapproved names; `getpeername` reporting the synthetic peer; `EPERM`
for unmapped ports and for the gateway listener itself; each route's
synthetic token arriving at the shared upstream under the right Host
(exactly one credential header each); and token absence from the guest
environment and gateway logs.

## Known limitations

- DNS over UDP only; AAAA on approved names is NODATA (no IPv6 synthetic
  space yet).
- Exact hostnames only — no wildcards, by design (credential scope must be
  precise).
- The pool and mappings live for one sandbox lifetime; there is no policy
  reload and no managed-container (`avisor create`) gateway spawning yet.
- The prefix trust argument depends on the dedicated-link topology; on a
  shared link the source-IP filter is not authentication (the design doc's
  standing caveat).

## Study material

- RFC 2544 §8.1 — why 198.18.0.0/15 is guaranteed-unused address space.
- Clash/sing-box `fake-ip` — the same DNS-to-mapping technique in consumer
  proxies; HAProxy PROXY protocol — trusted prefixes between trusted hops.
- smoltcp TCP socket states — where the prefix flush must hook.
