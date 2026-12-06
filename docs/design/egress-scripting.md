# Scripted Egress Policies

Status: Milestone 1 (Stage 27) implemented. Companion to
[`https-egress-mediation.md`](https-egress-mediation.md), which defines the
gateway, its route table, and the declarative `inject`/`replace` credential
modes this document extends.

## Problem

The declarative route modes answer two fixed questions: "may this request
proceed to the route's upstream?" (authority + path prefix) and "what single
header carries the credential?" (inject/replace). Operators need richer,
business-specific policy without new gateway code:

1. **Traffic switches** — allow or deny by more than the path prefix: the
   method, individual path segments, header presence or values, time-of-day
   independent rules composed by the operator, e.g. "POST only under
   `/v1/messages`, everything else 403".
2. **Request rewriting** — beyond one credential header: set several headers,
   derive values (e.g. a tenant header from the path), delete tracking
   headers, all without the sandbox ever holding the secret material.

Both must be expressible as *external scripts* that a business team can own
and change independently of the gateway binary, while preserving the
gateway's invariants: default-deny, no secret in the sandbox or logs, and no
request reaching an upstream that policy did not approve.

## Reference: Envoy's Lua filter and OpenResty

Scripted traffic mediation is a solved shape in the proxy world:

- **Envoy** embeds Lua (`source/extensions/filters/http/lua/`): a static
  filter chain handles routing and authentication, and a Lua hook
  (`on_request`) can inspect and mutate headers or reply locally. Header
  maps are exposed as string tables with lowercased keys.
- **OpenResty/Kong/APISIX** run Lua inside nginx for the same class of
  problems; the sandbox (no `io`/`os` by default, per-worker VM) is the
  standard deployment.

Avisor follows Envoy's split: the **route table stays declarative** (it is
the security boundary — admission, upstream identity, SSRF policy), and a
**per-route Lua hook** handles the business policy behind that boundary.
JavaScript was evaluated and rejected for this role: the Lua sandbox is
smaller and better understood, the proxy ecosystem's precedent is Lua, and
the `mlua` binding is mature with a vendored, seconds-long build — where a
comparable JS engine (QuickJS) buys nothing and V8 is unbuildable here. The
hook is hidden behind a small Rust interface so a second engine could be
added later without touching the proxy loop.

## Design

### Configuration

A route selects scripting with `mode = script`:

```text
[[route]]
host = api.example.com
port = 443
upstream = 203.0.113.10:443
upstream_ca = /run/avisor/upstream-roots.pem
mode = script
script = /etc/avisor/policies/api.lua
secret api_token = /run/avisor/api-token
secret tenant_key = /run/avisor/tenant-key
```

- `script` names a host-side Lua 5.4 file, read once at startup. A script
  that does not compile, or that does not define `on_request`, is a fatal
  startup error — policy must never half-load.
- `secret NAME = PATH` (repeatable, script mode only) loads one-line secret
  files exactly like `token_file` does. Secrets are host-side only: the
  script sees them, the sandbox never does.
- `header`, `token_file`, and `placeholder` are inject/replace keys and are
  rejected in script mode (and vice versa) — a misread credential route is a
  security bug, so the parser stays strict.
- Any route key except `host` may be hoisted above the first `[[route]]` as
  a shared default; per-route values override, `allow_addr` replaces the
  default list, and `secret NAME` overrides by name.

### The hook contract

The script defines one function, called once per request after the gateway's
own admission checks (tunnel authority, `Host`, path prefix) pass:

```lua
function on_request(req)
  -- req.method, req.host, req.path: read-only request facts.
  -- req.headers: read-write table, lowercase field names, one string per
  -- name (duplicates arrive comma-joined per RFC 9110 §5.3).
  if req.method ~= "POST" or not req.path:match("^/v1/messages") then
    return { action = "deny", status = 403 }
  end
  req.headers["authorization"] = "Bearer " .. secrets.api_token
  req.headers["x-tenant"] = secrets.tenant_key
  req.headers["x-tracker"] = nil        -- delete a header
  return { action = "allow" }
end
```

- The return value must be a table with `action = "allow"` or
  `"deny"`. A deny may carry `status` (400–599, default 403) and `body`
  (text, at most 4 KiB, sent to the guest with `Connection: close`).
- On allow, the mutated `headers` table is written back: surviving names
  keep their original wire casing and position (first occurrence);
  duplicates stay comma-joined; deleted names disappear; new names are
  appended in sorted order so behavior is deterministic.
- **Gateway-owned headers are immutable**: `host`, `content-length`,
  `transfer-encoding`, and `connection` carry the gateway's authority and
  framing invariants. A script that changes them is treated as a script
  error (deny 502), never silently honored — this is what makes it safe to
  run the framing parser and the authority check before the hook.
- The hook cannot touch the request target or method on the wire (their
  table fields are facts, not handles), cannot see the response, and cannot
  issue requests of its own.

### Sandboxing

Each proxied connection gets its own Lua state, created lazily on the
connection's thread (one connection serves exactly one route, so at most one
script is ever loaded). Per state:

- Only the `string`, `table`, `math`, and `utf8` standard libraries plus the
  base functions are loaded — no `io`, `os`, `debug`, `package`, or
  `coroutine`. The script cannot open files, sockets, or processes; the
  `secrets` table is its only input channel.
- `secrets` is a read-only table (metatable `__newindex` errors), so one
  careless assignment cannot corrupt policy for later requests on the
  connection.
- An instruction budget (200 000 VM instructions per `on_request` call,
  enforced by a count hook) bounds CPU; a 1 MiB allocator limit bounds
  memory. Exhaustion is a script error.
- `print` is rebound to the gateway log with a `[script]` prefix for
  debuggability; like the deny body, its content is the script author's
  responsibility (the gateway itself never logs secret values).

### Failure model: fail closed

Any failure — runtime error, budget exhaustion, malformed return value,
immutable-header mutation, invalid header name or CR/LF in a value —
produces a local `502` with no upstream request, and the connection closes,
matching how the declarative modes treat refusals. There is no fallback to
unscripted forwarding: a broken policy must look like a denial, never like
an absence of policy.

### What stays outside the script

Route admission (CONNECT authority, SNI, `Host`, `allow_addr` upstream
policy), TLS in both directions, body streaming, and redirect pass-through
are unchanged and unreachable from the hook. Scripts gate and rewrite
request heads; they are not a general traffic engine. Response rewriting,
hot reload, and cross-connection state (rate limiting) are deliberate
non-goals for this milestone.

## Verification

Unit tests in `script.rs` cover the contract (allow/deny shapes, header
mutation round-trips, immutable headers, sandbox absences, budgets).
The Stage 27 integration test drives the real gateway with a script route:
the upstream sees the scripted credential header; a denied path returns 403
with no upstream request; a script that touches `io` fails closed with 502;
and the token appears in neither the guest environment nor the logs.
