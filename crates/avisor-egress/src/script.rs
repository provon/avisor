//! Scripted route policies: a sandboxed Lua hook that gates and rewrites
//! request heads (design doc: `docs/design/egress-scripting.md`).
//!
//! This module mirrors Envoy's Lua HTTP filter
//! (`source/extensions/filters/http/lua/` in
//! <https://github.com/envoyproxy/envoy>): the declarative route table stays
//! the security boundary (admission, upstream identity, SSRF policy), and a
//! per-route `on_request(req)` hook handles business policy behind it —
//! allow/deny decisions and header rewrites such as credential injection.
//! Divergence from Envoy: the hook cannot touch the wire method/target and
//! cannot mutate gateway-owned headers (`host`, `content-length`,
//! `transfer-encoding`, `connection`), because Avisor's authority and
//! framing invariants are checked before the hook runs; a script that tries
//! is failed closed instead of silently honored.
//!
//! Sandboxing (per connection, one Lua state):
//!
//! - only `string`/`table`/`math`/`utf8` plus base functions — no `io`,
//!   `os`, `debug`, `package`, or `coroutine`, so the script's only input
//!   channel is the request plus the route's `secrets` table;
//! - `secrets` is read-only (a `__newindex` trap errors on assignment), and
//!   because it is a proxy table, `pairs()` over it yields nothing;
//! - an instruction budget bounds CPU per call and a memory cap bounds the
//!   allocator;
//! - every failure — runtime error, budget exhaustion, malformed return,
//!   invalid header name/value — becomes a local 502 with no upstream
//!   request: policy that cannot run must look like a denial, never like an
//!   absence of policy.

use std::cell::Cell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use mlua::{Function, HookTriggers, Lua, LuaOptions, StdLib, Table, Value};

use crate::http::{RequestHead, MAX_HEAD};

/// Log a line to stderr without any credential material.
macro_rules! log {
    ($($arg:tt)*) => {
        eprintln!("[avisor-egress] {}", format_args!($($arg)*))
    };
}

/// VM instructions one `on_request` call may execute (enforced in
/// [`INSTRUCTION_GRANULARITY`] steps by the count hook).
const INSTRUCTION_BUDGET: u64 = 200_000;
/// How often the count hook fires; the budget is debited in these steps.
const INSTRUCTION_GRANULARITY: u32 = 10_000;
/// Lua allocator cap per connection's VM (the script plus its header tables;
/// a proxied head is at most [`MAX_HEAD`]).
const MEMORY_LIMIT: usize = 1024 * 1024;
/// Largest deny body a script may return to the guest.
const MAX_DENY_BODY: usize = 4096;
/// Headers the gateway owns: authority and framing invariants are validated
/// before the hook runs, so a script changing them would smuggle past those
/// checks. Any difference is a script error.
const PROTECTED_HEADERS: [&str; 4] = ["host", "content-length", "transfer-encoding", "connection"];

/// What the hook decided for one request.
pub enum Decision {
    /// Forward the (possibly rewritten) request upstream.
    Allow,
    /// Answer locally with `status` (400–599) and an optional body; the
    /// connection closes, matching the declarative modes' refusals.
    Deny { status: u16, body: Option<String> },
}

impl Decision {
    /// The fail-closed answer for any script-side problem.
    fn fail_closed(host: &str, what: &str) -> Self {
        // The log line deliberately carries no script values — only which
        // contract rule fired — so a broken script cannot launder secret
        // material into the gateway log through its error path.
        log!("script on {host}: {what} -> 502");
        Decision::Deny {
            status: 502,
            body: None,
        }
    }
}

/// A route's loaded script policy: source plus decrypted secrets, validated
/// at startup so a broken policy is a startup error, never a serving-time
/// surprise. Cloning into per-connection VMs is just string copies.
pub struct ScriptDef {
    /// Route host, for log lines.
    host: String,
    /// The Lua source, executed once per connection VM.
    source: String,
    /// `(name, value)` secrets exposed as the read-only `secrets` table.
    secrets: Vec<(String, String)>,
}

impl ScriptDef {
    /// Load and validate a route's script and secret files.
    ///
    /// `secrets` pairs a config-declared name with its host-side file; each
    /// file must hold exactly one non-empty line (the `token_file` rule).
    /// The script must compile and define `on_request`; anything else is an
    /// `Err` the gateway treats as fatal at startup.
    pub fn load(host: &str, script: &Path, secrets: &[(String, PathBuf)]) -> Result<Self, String> {
        let source = std::fs::read_to_string(script)
            .map_err(|e| format!("read script {}: {e}", script.display()))?;
        let mut loaded = Vec::with_capacity(secrets.len());
        for (name, path) in secrets {
            if !valid_secret_name(name) {
                return Err(format!("secret name {name:?}: expected a Lua identifier"));
            }
            let raw = std::fs::read_to_string(path)
                .map_err(|e| format!("read secret file {}: {e}", path.display()))?;
            let value = raw.trim_end().to_string();
            if value.is_empty() || value.contains(['\r', '\n']) {
                return Err(format!(
                    "secret file {} must hold exactly one line",
                    path.display()
                ));
            }
            loaded.push((name.clone(), value));
        }
        let def = Self {
            host: host.to_string(),
            source,
            secrets: loaded,
        };
        // Compile check: build a throwaway VM so config mistakes surface at
        // gateway startup, not on the first request of a sandbox run.
        Vm::new(&def)?;
        Ok(def)
    }
}

/// Secret names become `secrets.<name>` in Lua, so they must lex as Lua
/// identifiers. Shared with the config parser so a bad name is a line-numbered
/// startup error.
pub(crate) fn valid_secret_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// One connection's Lua state with the route's script loaded.
///
/// Created lazily on the connection's own thread; a connection serves
/// exactly one route, so at most one script is ever loaded per VM, and
/// keep-alive requests on the connection share it (globals the script sets
/// persist across that connection's requests, and no further).
pub struct Vm {
    /// Owns the sandbox, the budget hook, and the loaded script.
    lua: Lua,
    /// The script's `on_request`, resolved once at load.
    on_request: Function,
    /// Remaining instructions for the current call; the hook debits it.
    budget: Rc<Cell<u64>>,
    /// Route host, for log lines.
    host: String,
}

impl Vm {
    /// Build a sandboxed VM and load the route's script into it.
    pub fn new(def: &ScriptDef) -> Result<Self, String> {
        // Deliberately no IO/OS/DEBUG/PACKAGE/COROUTINE: the script must not
        // touch the host, spawn anything, or introspect the VM. Base
        // functions (pcall, pairs, tostring, ...) are always present.
        let lua = Lua::new_with(
            StdLib::STRING | StdLib::TABLE | StdLib::MATH | StdLib::UTF8,
            LuaOptions::default(),
        )
        .map_err(|e| format!("lua init: {e}"))?;
        lua.set_memory_limit(MEMORY_LIMIT)
            .map_err(|e| format!("lua memory limit: {e}"))?;

        // CPU bound: the count hook fires every GRANULARITY instructions and
        // debits the budget; exhausting it aborts the call with an error.
        let budget = Rc::new(Cell::new(INSTRUCTION_BUDGET));
        let hook_budget = Rc::clone(&budget);
        lua.set_hook(
            HookTriggers {
                every_nth_instruction: Some(INSTRUCTION_GRANULARITY),
                ..Default::default()
            },
            move |_, _| {
                let left = hook_budget.get();
                match left.checked_sub(INSTRUCTION_GRANULARITY as u64) {
                    Some(remaining) => {
                        hook_budget.set(remaining);
                        Ok(mlua::VmState::Continue)
                    }
                    None => Err(mlua::Error::RuntimeError(
                        "instruction budget exceeded".into(),
                    )),
                }
            },
        )
        .map_err(|e| format!("lua hook: {e}"))?;

        let globals = lua.globals();

        // The base library is always linked, and two of its functions read
        // host files: `dofile` and `loadfile`. The sandbox's only inputs are
        // the request and the `secrets` table, so both are removed. (`load`
        // stays: it compiles strings the script already has, no host access.)
        for name in ["dofile", "loadfile"] {
            globals.set(name, Value::Nil).map_err(|e| format!("lua {name}: {e}"))?;
        }

        // `print` stays available (business teams debug with it) but is
        // routed through the gateway log with a script marker. Its content
        // is the author's responsibility, like the deny body; the gateway
        // itself never logs secret values.
        let host = def.host.clone();
        let print = lua
            .create_function(move |lua, args: mlua::Variadic<Value>| {
                let mut parts = Vec::with_capacity(args.len());
                for value in args {
                    let text = lua
                        .coerce_string(value)
                        .ok()
                        .flatten()
                        .map(|s| s.to_string_lossy())
                        .unwrap_or_else(|| "?".into());
                    parts.push(text);
                }
                log!("[script:{host}] {}", parts.join("\t"));
                Ok(())
            })
            .map_err(|e| format!("lua print: {e}"))?;
        globals
            .set("print", print)
            .map_err(|e| format!("lua print: {e}"))?;

        // The read-only `secrets` table: reads fall through to the data
        // table via __index; writes hit the __newindex trap. As a proxy it
        // also iterates empty under pairs(), so a careless loop cannot
        // splatter every secret into a header.
        let data = lua
            .create_table()
            .map_err(|e| format!("lua secrets: {e}"))?;
        for (name, value) in &def.secrets {
            data.set(name.as_str(), value.as_str())
                .map_err(|e| format!("lua secrets: {e}"))?;
        }
        let meta = lua
            .create_table()
            .map_err(|e| format!("lua secrets: {e}"))?;
        meta.set("__index", data)
            .map_err(|e| format!("lua secrets: {e}"))?;
        let trap = lua
            .create_function(|_, _: (Value, Value, Value)| -> mlua::Result<()> {
                Err(mlua::Error::RuntimeError("secrets is read-only".into()))
            })
            .map_err(|e| format!("lua secrets: {e}"))?;
        meta.set("__newindex", trap)
            .map_err(|e| format!("lua secrets: {e}"))?;
        let secrets = lua
            .create_table()
            .map_err(|e| format!("lua secrets: {e}"))?;
        secrets
            .set_metatable(Some(meta))
            .map_err(|e| format!("lua secrets: {e}"))?;
        globals
            .set("secrets", secrets)
            .map_err(|e| format!("lua secrets: {e}"))?;

        // Run the top level under the same budget, then resolve the hook.
        budget.set(INSTRUCTION_BUDGET);
        lua.load(&def.source)
            .set_name(format!("route {}", def.host))
            .exec()
            .map_err(|e| format!("script {}: {e}", def.host))?;
        let on_request: Function = globals
            .get("on_request")
            .map_err(|_| format!("script {}: must define on_request(req)", def.host))?;
        Ok(Self {
            lua,
            on_request,
            budget,
            host: def.host.clone(),
        })
    }

    /// Run `on_request` for one request head; never fails — every script
    /// problem is a fail-closed [`Decision::Deny`] with status 502.
    ///
    /// `authority` is the tunnel authority host, exposed read-only as
    /// `req.host` (the `Host` header itself rides in `req.headers`).
    pub fn on_request(&mut self, authority: &str, head: &mut RequestHead) -> Decision {
        match self.try_on_request(authority, head) {
            Ok(decision) => decision,
            Err(what) => Decision::fail_closed(&self.host, &what),
        }
    }

    /// The fallible core; `Err` carries a log-safe contract description
    /// (never script values) and maps to 502.
    fn try_on_request(&mut self, authority: &str, head: &mut RequestHead) -> Result<Decision, String> {
        let lua = &self.lua;
        let req = lua.create_table().map_err(err_text)?;
        req.set("method", head.method.as_str()).map_err(err_text)?;
        req.set("host", authority).map_err(err_text)?;
        req.set("path", head.target.as_str()).map_err(err_text)?;
        req.set("headers", headers_to_lua(lua, &head.headers).map_err(err_text)?)
            .map_err(err_text)?;

        self.budget.set(INSTRUCTION_BUDGET);
        // Table handles are refcounted; the clone lets us read the script's
        // mutations back from `req` after the call.
        let result: Value = self.on_request.call(req.clone()).map_err(err_text)?;
        let Value::Table(result) = result else {
            return Err("on_request must return a table".into());
        };
        let action: String = result
            .get("action")
            .map_err(|_| "on_request result needs a string `action`".to_string())?;
        match action.as_str() {
            "deny" => {
                let status: Option<u16> = result.get("status").map_err(err_text)?;
                let status = status.unwrap_or(403);
                if !(400..=599).contains(&status) {
                    return Err(format!("deny status {status} outside 400..=599"));
                }
                let body: Option<String> = result.get("body").map_err(err_text)?;
                if body.as_ref().is_some_and(|b| b.len() > MAX_DENY_BODY) {
                    return Err(format!("deny body exceeds {MAX_DENY_BODY} bytes"));
                }
                Ok(Decision::Deny { status, body })
            }
            "allow" => {
                // The script's mutations live on the `req` table it was
                // handed — read `headers` back from there (this also honors
                // a wholesale `req.headers = {...}` replacement).
                let headers: Table = req
                    .get("headers")
                    .map_err(|_| "req.headers is no longer a table".to_string())?;
                let rebuilt = rebuild_headers(&head.headers, &headers)?;
                head.headers = rebuilt;
                // The script cannot change method/target, so re-serializing
                // the whole head is an exact size check against the same cap
                // the wire parser enforces.
                if head.to_bytes().len() > MAX_HEAD {
                    return Err("rewritten head exceeds the head size cap".into());
                }
                Ok(Decision::Allow)
            }
            other => Err(format!("unknown action {other:?}")),
        }
    }
}

/// mlua errors can embed script values (e.g. a bad argument echoing a
/// secret); keep only the error class for the log-safe contract text.
fn err_text(error: mlua::Error) -> String {
    match error {
        mlua::Error::RuntimeError(msg) => format!("script error: {}", first_line(&msg)),
        other => format!("lua error: {}", first_line(&other.to_string())),
    }
}

/// First line only, length-capped: runtime error text can quote script data,
/// and while the message goes to the host-side log (not the guest), an
/// unbounded multi-line dump helps nobody.
fn first_line(text: &str) -> String {
    let line = text.lines().next().unwrap_or("");
    line.chars().take(200).collect()
}

/// Expose the wire headers as a Lua table: lowercase names, duplicates
/// comma-joined per RFC 9110 §5.3 (the gateway already refuses duplicated
/// framing headers, so joining cannot corrupt `Content-Length`).
fn headers_to_lua(lua: &Lua, headers: &[(String, String)]) -> mlua::Result<Table> {
    let table = lua.create_table()?;
    let mut joined: HashMap<String, String> = HashMap::new();
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        joined
            .entry(lower)
            .and_modify(|v| {
                v.push_str(", ");
                v.push_str(value);
            })
            .or_insert_with(|| value.clone());
    }
    for (lower, value) in joined {
        table.set(lower, value)?;
    }
    Ok(table)
}

/// Validate a script-supplied header name against the same rule the wire
/// parser enforces (`crate::http::parse_header_line`).
fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Apply the mutated Lua header table back onto the wire header list.
///
/// Untouched headers keep their exact wire form (duplicates stay split);
/// changed ones collapse to a single line at their first occurrence's
/// position with the original casing; deleted names vanish; new names are
/// appended sorted for determinism. Protected headers must come back
/// byte-identical.
fn rebuild_headers(
    original: &[(String, String)],
    table: &Table,
) -> Result<Vec<(String, String)>, String> {
    // Read the script's table strictly: string keys, string values, valid
    // names, no CR/LF (which would split the serialized head).
    let mut scripted: HashMap<String, (String, String)> = HashMap::new();
    for pair in table.pairs::<Value, Value>() {
        let (key, value) = pair.map_err(err_text)?;
        let Value::String(key) = key else {
            return Err("header names must be strings".into());
        };
        let key = key
            .to_str()
            .map_err(|_| "header names must be UTF-8".to_string())?
            .to_string();
        let Value::String(value) = value else {
            return Err(format!("header {key:?}: value must be a string"));
        };
        let value = value
            .to_str()
            .map_err(|_| format!("header {key:?}: value must be UTF-8"))?
            .to_string();
        if !valid_header_name(&key) {
            return Err(format!("header {key:?}: invalid name"));
        }
        if value.contains(['\r', '\n', '\0']) {
            return Err(format!("header {key:?}: CR/LF/NUL in value"));
        }
        scripted.insert(key.to_ascii_lowercase(), (key, value));
    }

    // Group the original wire headers by lowercase name, in order.
    let mut order: Vec<String> = Vec::new();
    let mut groups: HashMap<String, Vec<&(String, String)>> = HashMap::new();
    for header @ (name, _) in original {
        let lower = name.to_ascii_lowercase();
        if !groups.contains_key(&lower) {
            order.push(lower.clone());
        }
        groups.entry(lower).or_default().push(header);
    }
    let joined = |lines: &[&(String, String)]| {
        lines
            .iter()
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };

    // Protected headers carry the authority/framing invariants; the script
    // sees them comma-joined, so that is the form they must come back in.
    for protected in PROTECTED_HEADERS {
        let before = groups.get(protected).map(|lines| joined(lines));
        let after = scripted.get(protected).map(|(_, v)| v.clone());
        if before != after {
            return Err(format!("script may not modify {protected}"));
        }
    }

    let mut rebuilt: Vec<(String, String)> = Vec::with_capacity(original.len());
    for lower in &order {
        let lines = &groups[lower];
        match scripted.remove(lower) {
            // Deleted by the script.
            None => {}
            // Untouched: re-emit the original wire lines verbatim so a
            // read-only script changes nothing, duplicates included.
            Some((_, value)) if value == joined(lines) => {
                rebuilt.extend(lines.iter().map(|h| (h.0.clone(), h.1.clone())));
            }
            // Changed: one line, first occurrence's position and casing.
            Some((_, value)) => rebuilt.push((lines[0].0.clone(), value)),
        }
    }
    // New headers, sorted by name so behavior is deterministic.
    let mut added: Vec<(String, String)> = scripted.into_values().collect();
    added.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
    rebuilt.extend(added);
    Ok(rebuilt)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a ScriptDef directly (bypassing the filesystem).
    fn def(source: &str, secrets: &[(&str, &str)]) -> ScriptDef {
        ScriptDef {
            host: "api.test".into(),
            source: source.into(),
            secrets: secrets
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn vm(source: &str, secrets: &[(&str, &str)]) -> Vm {
        Vm::new(&def(source, secrets)).expect("vm")
    }

    fn head(lines: &[(&str, &str)]) -> RequestHead {
        RequestHead {
            method: "GET".into(),
            target: "/v1/x".into(),
            version: "HTTP/1.1".into(),
            headers: lines
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
        }
    }

    /// A head that satisfies the protected-header contract.
    fn guarded_head() -> RequestHead {
        head(&[
            ("Host", "api.test"),
            ("X-Api-Key", "client-a"),
            ("X-Api-Key", "client-b"),
            ("Accept", "*/*"),
        ])
    }

    fn allow(mut vm: Vm, head: &mut RequestHead) -> Decision {
        vm.on_request("api.test", head)
    }

    #[test]
    fn allow_passes_an_untouched_head_through_byte_identical() {
        let vm = vm(
            "function on_request(req) return { action = 'allow' } end",
            &[],
        );
        let mut h = guarded_head();
        let before = h.to_bytes();
        assert!(matches!(allow(vm, &mut h), Decision::Allow));
        assert_eq!(h.to_bytes(), before, "read-only script changed the wire form");
    }

    #[test]
    fn deny_carries_status_and_body() {
        let mut vm = vm(
            "function on_request(req) return { action = 'deny', status = 429, body = 'slow down' } end",
            &[],
        );
        let mut h = guarded_head();
        match vm.on_request("api.test", &mut h) {
            Decision::Deny { status, body } => {
                assert_eq!(status, 429);
                assert_eq!(body.as_deref(), Some("slow down"));
            }
            Decision::Allow => panic!("must deny"),
        }
    }

    #[test]
    fn deny_defaults_to_403() {
        let mut vm = vm("function on_request(req) return { action = 'deny' } end", &[]);
        let mut h = guarded_head();
        assert!(matches!(
            vm.on_request("api.test", &mut h),
            Decision::Deny { status: 403, .. }
        ));
    }

    #[test]
    fn script_can_gate_on_method_path_and_headers() {
        let vm = vm(
            r#"function on_request(req)
                 if req.method ~= "GET" then return { action = "deny" } end
                 if not req.path:match("^/v1/") then return { action = "deny", status = 404 } end
                 if req.headers["x-api-key"] ~= "client-a, client-b" then
                   return { action = "deny", status = 400 }
                 end
                 return { action = "allow" }
               end"#,
            &[],
        );
        let mut h = guarded_head();
        assert!(matches!(allow(vm, &mut h), Decision::Allow));
    }

    #[test]
    fn script_rewrites_and_deletes_headers_from_secrets() {
        let vm = vm(
            r#"function on_request(req)
                 req.headers["x-api-key"] = "Bearer " .. secrets.token
                 req.headers["x-tenant"] = secrets.tenant
                 req.headers["accept"] = nil
                 return { action = "allow" }
               end"#,
            &[("token", "s3cret"), ("tenant", "t-1")],
        );
        let mut h = guarded_head();
        let vm_decision = allow(vm, &mut h);
        assert!(matches!(vm_decision, Decision::Allow));
        // Duplicates collapse to one line at the first occurrence's slot.
        assert_eq!(
            h.headers,
            vec![
                ("Host".to_string(), "api.test".to_string()),
                ("X-Api-Key".to_string(), "Bearer s3cret".to_string()),
                ("x-tenant".to_string(), "t-1".to_string()),
            ]
        );
    }

    #[test]
    fn secrets_table_is_read_only() {
        let mut vm = vm(
            "function on_request(req) secrets.token = 'x'; return { action = 'allow' } end",
            &[("token", "s3cret")],
        );
        let mut h = guarded_head();
        match vm.on_request("api.test", &mut h) {
            Decision::Deny { status: 502, .. } => {}
            other => panic!("expected fail-closed 502, got {}", matches!(other, Decision::Allow)),
        }
    }

    #[test]
    fn sandbox_has_no_io_os_debug_or_coroutine() {
        for global in ["io", "os", "debug", "require", "coroutine", "dofile", "loadfile"] {
            let source = format!(
                "function on_request(req)
                   if {global} ~= nil then return {{ action = 'deny', status = 418 }} end
                   return {{ action = 'allow' }}
                 end"
            );
            let vm = vm(&source, &[]);
            let mut h = guarded_head();
            assert!(
                matches!(allow(vm, &mut h), Decision::Allow),
                "{global} must be absent from the sandbox"
            );
        }
    }

    #[test]
    fn runtime_errors_fail_closed() {
        let mut vm = vm("function on_request(req) error('boom') end", &[]);
        let mut h = guarded_head();
        assert!(matches!(
            vm.on_request("api.test", &mut h),
            Decision::Deny { status: 502, .. }
        ));
    }

    #[test]
    fn malformed_returns_fail_closed() {
        for source in [
            "function on_request(req) return nil end",
            "function on_request(req) return 'allow' end",
            "function on_request(req) return { action = 'maybe' } end",
            "function on_request(req) return { action = 'deny', status = 200 } end",
        ] {
            let mut vm = vm(source, &[]);
            let mut h = guarded_head();
            assert!(
                matches!(
                    vm.on_request("api.test", &mut h),
                    Decision::Deny { status: 502, .. }
                ),
                "must fail closed: {source}"
            );
        }
    }

    #[test]
    fn modifying_protected_headers_fails_closed() {
        for line in [
            "req.headers['host'] = 'evil.test'",
            "req.headers['content-length'] = '9999'",
            "req.headers['connection'] = nil",
        ] {
            let source = format!(
                "function on_request(req) {line}; return {{ action = 'allow' }} end"
            );
            let mut vm = vm(&source, &[]);
            let mut h = guarded_head();
            h.headers.push(("Connection".into(), "keep-alive".into()));
            assert!(
                matches!(
                    vm.on_request("api.test", &mut h),
                    Decision::Deny { status: 502, .. }
                ),
                "must fail closed: {line}"
            );
        }
    }

    #[test]
    fn header_injection_via_values_is_refused() {
        let mut vm = vm(
            "function on_request(req) req.headers['x-a'] = 'v\\r\\nX-Smuggled: 1'; return { action = 'allow' } end",
            &[],
        );
        let mut h = guarded_head();
        assert!(matches!(
            vm.on_request("api.test", &mut h),
            Decision::Deny { status: 502, .. }
        ));
    }

    #[test]
    fn infinite_loops_hit_the_instruction_budget() {
        let mut vm = vm(
            "function on_request(req) while true do end end",
            &[],
        );
        let mut h = guarded_head();
        assert!(matches!(
            vm.on_request("api.test", &mut h),
            Decision::Deny { status: 502, .. }
        ));
    }

    #[test]
    fn globals_persist_across_requests_on_one_vm() {
        // Top level runs once per connection VM; globals the hook mutates
        // (here a request counter) are visible to later requests on the
        // same connection — the basis for per-connection rate rules.
        let mut vm = vm(
            r#"count = 0
               function on_request(req)
                 count = count + 1
                 if count > 1 then return { action = "deny", status = 429 } end
                 return { action = "allow" }
               end"#,
            &[],
        );
        let mut h1 = guarded_head();
        assert!(matches!(vm.on_request("api.test", &mut h1), Decision::Allow));
        let mut h2 = guarded_head();
        assert!(matches!(
            vm.on_request("api.test", &mut h2),
            Decision::Deny { status: 429, .. }
        ));
    }

    #[test]
    fn load_validates_secret_names_and_files() {
        let dir = std::env::temp_dir().join(format!("avisor-egress-script-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("hook.lua");
        std::fs::write(&script, "function on_request(req) return { action = 'allow' } end\n").unwrap();
        let secret = dir.join("token");
        std::fs::write(&secret, "abc\n").unwrap();

        let ok = ScriptDef::load("api.test", &script, &[("token".into(), secret.clone())]);
        assert!(ok.is_ok());
        let bad_name = ScriptDef::load("api.test", &script, &[("1bad".into(), secret.clone())]);
        assert!(bad_name.is_err());

        let no_hook = dir.join("nohook.lua");
        std::fs::write(&no_hook, "x = 1\n").unwrap();
        assert!(ScriptDef::load("api.test", &no_hook, &[]).is_err());
        let bad_syntax = dir.join("bad.lua");
        std::fs::write(&bad_syntax, "function on_request(req) return { action =\n").unwrap();
        assert!(ScriptDef::load("api.test", &bad_syntax, &[]).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
