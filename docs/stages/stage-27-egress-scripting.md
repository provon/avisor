# Stage 27 — Scripted Egress Policies

Commits:
[`b0c8780`](https://github.com/provon/avisor/commit/b0c8780) (implementation),
milestone record in the follow-up docs commit.
Design doc: [`docs/design/egress-scripting.md`](../design/egress-scripting.md).

## What this stage is

Stage 26's gateway could answer two fixed questions per route: "may this
request proceed?" (authority + path prefix) and "what single header carries
the credential?" (inject/replace). Stage 27 turns both questions over to
**business-owned Lua scripts**: a route declares `mode = script` plus a hook
file and secret files, and the gateway runs the script's `on_request(req)`
per request — behind the route table, never instead of it.

The two motivating requirements:

1. **Traffic switches** — allow/deny by method, path shape, header values,
   or any combination the operator can express, not just a path prefix.
2. **Request rewriting** — inject auth tokens (from host-side secrets the
   sandbox never sees), add tenant/routing headers, delete tracking headers.

## Concepts learned

### Why proxies embed scripts, and why Lua

Traffic mediation has a long tail of business rules that don't belong in a
proxy's core. The industry's answer is a **declarative filter chain plus a
scripted escape hatch**: Envoy embeds Lua (`on_request` can inspect, mutate,
or reply locally), OpenResty/Kong/APISIX run Lua inside nginx, HAProxy has
Lua. Lua wins this niche over JavaScript for structural reasons: the
language has almost no built-in surface (a sandbox is a *subtraction*, not
an addition), the interpreter is a few hundred KiB of C with no event loop
or JIT required, and per-call budgets are enforceable through the VM's
debug hook. V8-class JS engines are unbuildable in a repo like this one,
and QuickJS buys nothing over Lua for header-table logic. The hook is
hidden behind a small Rust interface (`ScriptDef`/`Vm`/`Decision`) so a
second engine could be added without touching the proxy loop.

### The security boundary stays declarative

The critical design decision is what scripts *cannot* do. Route admission
(CONNECT authority, SNI, `Host`, upstream dial target, `allow_addr` SSRF
policy), TLS in both directions, body streaming, and redirect pass-through
are gateway code. The hook runs *after* those checks and *before* framing
is computed, and four headers are **gateway-owned**: `host`,
`content-length`, `transfer-encoding`, `connection`. A script that changes
them is failed closed — because the authority and framing invariants were
already validated, honoring such a mutation would smuggle past checks that
ran earlier. Enforced invariants beat documented ones.

### Sandboxing an embedded interpreter

The mlua state per connection is restricted four ways:

- **Library allow-list**: only `string`, `table`, `math`, `utf8` plus base
  functions. No `io`, `os`, `debug`, `package`, `coroutine`.
- **Base-library subtraction**: Lua 5.4's *base* library contains two file
  readers, `dofile` and `loadfile` — easy to miss, since "base" sounds
  safe. Both are set to `nil`. (`load` stays: it compiles strings the
  script already holds and touches no files.)
- **Read-only `secrets`**: a proxy table whose `__index` is the data table
  and whose `__newindex` errors. Bonus property: `pairs()` over a proxy
  iterates empty, so a careless loop can't splatter every secret into a
  header.
- **Budgets**: a count hook fires every 10 000 VM instructions and debits a
  200 000-instruction budget per call (CPU); a 1 MiB allocator cap bounds
  memory. Exhaustion is a script error, i.e. a 502.

### Fail-closed is a discipline, not a default

Every failure path — runtime error, budget exhaustion, malformed return
value, protected-header mutation, invalid header name, CR/LF in a value,
oversize rewritten head — converges on one outcome: a local 502, no
upstream request, connection closed. There is no "log and forward" mode.
A broken policy must be indistinguishable from a denial; if it ever looked
like an *absence* of policy, a typo in a business script would silently
disable credential injection.

### Header-table semantics are a contract

The `req.headers` table exposes lowercase names with duplicates
comma-joined (RFC 9110 §5.3). On write-back, untouched headers are re-emitted
**byte-identical** (duplicates stay split — a read-only script changes
nothing on the wire); changed headers collapse to one line at their first
occurrence's position with original casing; new headers append sorted, so
behavior is deterministic and testable.

## What was built

- `crates/avisor-egress/src/script.rs` — `ScriptDef` (startup-validated
  source + secret files; a script that doesn't compile or lacks
  `on_request` is a *startup* error), `Vm` (one per connection, created on
  the connection's thread — no locks, no cross-connection state), the
  `Decision` contract, header exposure/write-back, and 14 unit tests.
- `config.rs` — `mode = script`, `script = FILE`, repeatable
  `secret NAME = FILE`; strict key discipline in both directions
  (declarative keys are fatal in script mode and vice versa); `header`
  moved into the `Inject`/`Replace` variants so script routes don't carry
  a meaningless field.
- `proxy.rs` — an `Inspector` enum per route (token vs script), the
  per-connection VM, deny responses carrying the script's status (400–599)
  and optional body (≤ 4 KiB), and log lines that name the route but never
  carry script values.
- `tests/syscalls.rs::stage27_scripted_egress_policy_gates_and_rewrites` —
  the end-to-end check (below).

## End-to-end walkthrough

A guest `curl --proxy http://10.204.0.1:8443
https://script.test:9444/v1/data` with the explicit compatibility ingress
runs:

1. curl uses its direct command-line proxy option and CONNECTs to the gateway
   over the dedicated veth pair; the route table admits `script.test:9444`.
2. TLS terminates with the gateway-CA leaf; the request head parses under
   the 16 KiB bound; `Host` and `path_prefix` checks pass (gateway-owned).
3. The connection's Lua VM (created on first use, script already validated
   at gateway startup) runs `on_request` under the instruction budget. The
   business policy checks method/path, sets
   `req.headers["x-api-key"] = secrets.token`, adds a tenant header,
   deletes a tracking header, returns `{ action = "allow" }`.
4. Write-back rebuilds the wire headers per the contract above; protected
   headers must be byte-identical; the head re-serializes under the cap.
5. The gateway dials the route's configured upstream (address policy
   checked), verifies its TLS name, forwards head + streamed body, and
   relays the response verbatim.

A deny short-circuits at step 3: the script's status/body go to the guest
with `Connection: close`, and the upstream sees nothing. A script that
touches `io` errors inside the VM and becomes a 502 the same way.

## How to run and verify

```sh
cargo test -p avisor-egress              # 39 unit tests: contract + sandbox
cargo test --test syscalls stage27      # end-to-end (sudo, iproute2, curl,
                                        # python3, openssl required)
```

The integration test brings up the stage26-style topology (veth pair,
python TLS upstream with a synthetic token) with a scripted route and
asserts: the upstream sees exactly one credential header equal to the token
plus the tenant header and no deleted header; `/admin` gets the script's
403 and body with no upstream request; POST gets 405; a policy touching
`io` gets 502 with the route named in the gateway log; and the token
appears in neither the guest environment nor the gateway logs.

A minimal business policy:

```lua
function on_request(req)
  if req.method ~= "POST" or not req.path:match("^/v1/messages") then
    return { action = "deny", status = 403 }
  end
  req.headers["authorization"] = "Bearer " .. secrets.api_token
  return { action = "allow" }
end
```

```text
[[route]]
host = api.example.com
port = 443
upstream = 203.0.113.10:443
upstream_ca = /run/avisor/upstream-roots.pem
mode = script
script = /etc/avisor/policies/api.lua
secret api_token = /run/avisor/api-token
allow_addr = 203.0.113.0/24
```

## Known limitations and divergences

- **Request heads only.** No `on_response`, no body rewriting (bodies
  stream verbatim by framing), no request-target or method mutation on the
  wire. All are deliberate Milestone-1 scope cuts, recorded in the design
  doc.
- **Per-connection state only.** Script globals persist across one
  connection's keep-alive requests (enough for per-connection counters)
  but not across connections; cross-connection rate limiting needs shared
  state and is follow-up work.
- **No hot reload.** Scripts load at gateway startup (validated) and are
  re-executed per connection from the validated source; changing a policy
  means restarting the sandbox's gateway.
- **Duplicate headers comma-join** on write-back if (and only if) the
  script changed that header; `Cookie`'s `; ` join convention is not
  special-cased (HTTP/1.1 clients virtually never send split Cookie
  headers; documented in the design doc).
- **Unlike Envoy**, the hook cannot reply with arbitrary headers of its
  own (only status + text body), cannot buffer or modify bodies, and
  cannot make outbound calls — the sandbox has no network or file access
  at all.
- `print` from scripts goes to the gateway log with a `[script:<host>]`
  prefix; like the deny body, its content is the script author's
  responsibility (the gateway itself never logs secret values).

## Study material

- Envoy `source/extensions/filters/http/lua/` — the reference design.
- `mlua` docs: `Lua::new_with`, `StdLib` flags, `set_hook`/`HookTriggers`,
  `set_memory_limit`.
- Lua 5.4 manual §6 — what each standard library exposes (and why `base`
  needed subtraction anyway).
- RFC 9110 §5.3 — field-line combining, the basis for the header-table
  contract.
