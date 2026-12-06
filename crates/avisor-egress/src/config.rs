//! Gateway configuration: a small line-based format, parsed once at startup.
//!
//! The format is deliberately hand-rolled (no serde/toml dependency) and
//! strict: unknown keys, missing required keys, and malformed values are
//! fatal startup errors, because a silently misread credential route is a
//! security bug, not a convenience issue. Example:
//!
//! ```text
//! listen = 10.0.0.1:8443
//! ca_cert = /run/avisor/egress-ca.pem      # optional; ephemeral if absent
//! ca_key = /run/avisor/egress-ca-key.pem   # required with ca_cert
//!
//! [[route]]
//! host = api.example.com
//! port = 443
//! upstream = 203.0.113.10:443
//! upstream_name = api.example.com
//! upstream_ca = /run/avisor/upstream-roots.pem
//! header = Authorization
//! mode = inject
//! token_file = /run/avisor/api-token
//! path_prefix = /v1/
//! allow_addr = 203.0.113.0/24
//! ```
//!
//! Every route is an exact `host:port` authority the proxy will admit; the
//! upstream dial target and verification name come from the config, never
//! from the caller-selected CONNECT target beyond that admission check —
//! the design doc's "configured upstream identities, not a caller-selected
//! dial target" rule. A route's `mode` selects declarative credential
//! injection (`inject`/`replace`) or a sandboxed Lua policy hook
//! (`script`, with repeatable `secret NAME = /path` entries; see
//! `docs/design/egress-scripting.md`).
//!
//! Route keys shared by every route may be hoisted before the first
//! `[[route]]` line as defaults; a route-level value overrides its default.
//! `host` is the exception — it is the route's identity and must be written
//! per route. `allow_addr` overrides wholesale (a route can *narrow* its
//! SSRF policy, not just widen it), while `secret NAME` overrides by name
//! and otherwise merges. For example, `port`, `upstream`, `upstream_ca`,
//! `mode`, `script`, and `allow_addr` can be written once above two
//! `[[route]]` sections that each declare only `host` and their own secret.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

/// A parsed gateway configuration.
pub struct Config {
    /// Host-side address the proxy listens on (the veth/tap host address).
    pub listen: SocketAddr,
    /// Transparent-mode pool base. `Some` means the Sentry serves virtual
    /// policy DNS and the gateway accepts `AVISOR-DST` prefixed raw TLS
    /// instead of CONNECT; the value is the first synthetic address handed
    /// out (design doc: Milestone 3's per-sandbox address pool).
    pub transparent: Option<Ipv4Addr>,
    /// CA provisioning: ephemeral per-run, or loaded from files.
    pub ca: CaSource,
    /// Admitted routes; at least one is required.
    pub routes: Vec<Route>,
}

/// Default first synthetic address (design doc: the pool grows upward from
/// here through 198.18.0.0/15).
pub const DEFAULT_POOL_BASE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

/// Where the TLS-interception CA comes from.
pub enum CaSource {
    /// Generate a fresh CA at startup; the public half is handed to the
    /// supervisor for guest trust provisioning. The default: no long-lived
    /// private key ever exists on disk.
    Ephemeral,
    /// Load a PEM certificate and PKCS#8 private key from host paths.
    Files { cert: PathBuf, key: PathBuf },
}

/// One admitted `host:port` and its credential-injection policy.
pub struct Route {
    /// CONNECT authority host, matched case-insensitively and exactly.
    pub host: String,
    /// CONNECT authority port.
    pub port: u16,
    /// Dial target (`host:port`, hostname or IP literal) for upstream TLS.
    pub upstream: String,
    /// Name the upstream certificate must be valid for (SNI + verification).
    pub upstream_name: String,
    /// PEM file with the root certificate(s) trusted for upstream TLS.
    pub upstream_ca: PathBuf,
    /// The route's policy: declarative injection or a Lua hook
    /// (`docs/design/egress-scripting.md`).
    pub mode: Mode,
    /// Only request targets starting with this prefix are admitted.
    pub path_prefix: String,
    /// Deployment-policy CIDRs the resolved upstream addresses must match.
    /// When empty, an IP-literal upstream is its own policy and a hostname
    /// upstream is refused (resolution without a policy is SSRF bait).
    pub allow_addr: Vec<IpNet>,
}

/// Route-level policy (design doc: inject and replace modes; scripting doc:
/// the Lua hook mode).
pub enum Mode {
    /// Remove every existing copy of `header`, then set exactly one with
    /// the token loaded from `token_file`.
    Inject { header: String, token_file: PathBuf },
    /// Require every copy of `header` to carry `placeholder`, and replace
    /// each placeholder occurrence with the token loaded from `token_file`;
    /// reject the request otherwise.
    Replace {
        header: String,
        placeholder: String,
        token_file: PathBuf,
    },
    /// Run the Lua hook in `script` per request; `secrets` pairs config
    /// names with host-side files exposed (read-only) to the hook.
    Script {
        script: PathBuf,
        secrets: Vec<(String, PathBuf)>,
    },
}

/// A tiny CIDR block (address + prefix length) for `allow_addr` matching.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IpNet {
    /// Network address (host bits masked off at parse time).
    pub addr: IpAddr,
    /// Prefix length in bits.
    pub prefix: u8,
}

impl IpNet {
    /// Does `ip` fall inside this block?
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (a, b) = (ip_to_u128(ip), ip_to_u128(self.addr));
        let bits = match (ip, self.addr) {
            (IpAddr::V4(_), IpAddr::V4(_)) => 32,
            (IpAddr::V6(_), IpAddr::V6(_)) => 128,
            _ => return false,
        };
        let shift = bits - self.prefix as u32;
        (a >> shift) == (b >> shift)
    }

    fn parse(text: &str) -> Result<Self, String> {
        let (addr, prefix) = text
            .split_once('/')
            .ok_or_else(|| format!("allow_addr {text:?}: expected CIDR a.b.c.d/len"))?;
        let addr: IpAddr = addr
            .parse()
            .map_err(|e| format!("allow_addr {text:?}: bad address: {e}"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|e| format!("allow_addr {text:?}: bad prefix: {e}"))?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max {
            return Err(format!("allow_addr {text:?}: prefix exceeds {max}"));
        }
        // Mask host bits so `contains` compares networks, not literals.
        let bits = max as u32;
        let masked = (ip_to_u128(addr) >> (bits - prefix as u32)) << (bits - prefix as u32);
        let addr = if matches!(addr, IpAddr::V4(_)) {
            IpAddr::V4(std::net::Ipv4Addr::from(masked as u32))
        } else {
            IpAddr::V6(std::net::Ipv6Addr::from(masked))
        };
        Ok(Self { addr, prefix })
    }
}

/// Widen an IP address to a comparable integer (v4 in the low 32 bits).
fn ip_to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) as u128,
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// Merge route-local secrets over top-level defaults: a route's
/// `secret NAME` overrides a same-named default (in place), and new names
/// are appended after the inherited ones. This keeps the per-route secret
/// set declarative while still letting a route swap the credential file for
/// its own token.
fn merge_secrets(
    defaults: &[(String, PathBuf)],
    local: &[(String, PathBuf)],
) -> Vec<(String, PathBuf)> {
    let mut merged = defaults.to_vec();
    for (name, path) in local {
        match merged.iter_mut().find(|(n, _)| n == name) {
            Some((_, slot)) => *slot = path.clone(),
            None => merged.push((name.clone(), path.clone())),
        }
    }
    merged
}

impl Config {
    /// Parse and validate the whole configuration; every error is fatal.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut listen: Option<SocketAddr> = None;
        let mut transparent_flag = false;
        let mut synthetic_ip: Option<Ipv4Addr> = None;
        let mut ca_cert: Option<PathBuf> = None;
        let mut ca_key: Option<PathBuf> = None;
        // Route keys written before the first `[[route]]` become defaults
        // that every route inherits unless it overrides them.
        let mut defaults = RouteBuilder::default();
        let mut routes: Vec<RouteBuilder> = Vec::new();
        let mut current: Option<RouteBuilder> = None;

        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let err = |msg: String| format!("line {}: {msg}", lineno + 1);
            if line == "[[route]]" {
                if let Some(done) = current.take() {
                    routes.push(done);
                }
                current = Some(RouteBuilder::default());
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| err(format!("expected `key = value`, got {line:?}")))?;
            let (key, value) = (key.trim(), value.trim());
            if let Some(route) = current.as_mut() {
                route.set(key, value).map_err(err)?;
            } else {
                match key {
                    "listen" => {
                        listen = Some(
                            value
                                .parse()
                                .map_err(|e| err(format!("listen {value:?}: {e}")))?,
                        );
                    }
                    "ca_cert" => ca_cert = Some(PathBuf::from(value)),
                    "ca_key" => ca_key = Some(PathBuf::from(value)),
                    "transparent" => {
                        transparent_flag = match value {
                            "true" => true,
                            "false" => false,
                            _ => return Err(err(format!("transparent {value:?}: expected true or false"))),
                        };
                    }
                    "synthetic_ip" => {
                        if synthetic_ip.is_some() {
                            return Err(err("duplicate synthetic_ip".into()));
                        }
                        synthetic_ip = Some(
                            value.parse().map_err(|error| err(format!("synthetic_ip: {error}")))?,
                        );
                    }
                    // `host` is the route identity and must be written per
                    // route; every other route key may sit here as a default.
                    "host" => {
                        return Err(err("`host` must be set inside a [[route]] section".into()));
                    }
                    other => defaults.set(other, value).map_err(err)?,
                }
            }
        }
        if let Some(done) = current.take() {
            routes.push(done);
        }

        let listen = listen.ok_or_else(|| "missing `listen`".to_string())?;
        let ca = match (ca_cert, ca_key) {
            (None, None) => CaSource::Ephemeral,
            (Some(cert), Some(key)) => CaSource::Files { cert, key },
            _ => return Err("ca_cert and ca_key must be set together".into()),
        };
        if routes.is_empty() {
            return Err("at least one [[route]] is required".into());
        }
        let routes = routes
            .into_iter()
            .enumerate()
            .map(|(i, r)| r.finish(i, &defaults))
            .collect::<Result<Vec<_>, _>>()?;
        // Transparent mode: `transparent = true` selects it and `synthetic_ip`
        // overrides the pool base; a bare `synthetic_ip` still implies the
        // mode so Milestone-2 configs keep working (design doc: Milestone 3).
        let transparent = if transparent_flag || synthetic_ip.is_some() {
            let base = synthetic_ip.unwrap_or(DEFAULT_POOL_BASE);
            if !matches!(listen.ip(), IpAddr::V4(ip) if !ip.is_unspecified()
                && !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast() && ip != base)
                || base.octets()[0] != 198
                || !(18..=19).contains(&base.octets()[1])
            {
                return Err("transparent mode requires a concrete IPv4 listener and a pool base in 198.18.0.0/15 distinct from it".into());
            }
            // Policy DNS can only answer names: every route host must be a
            // DNS hostname (no IP literals), on any port.
            if let Some(route) = routes.iter().find(|r| !valid_name(&r.host)) {
                return Err(format!(
                    "transparent mode needs DNS hostname routes, got {:?}",
                    route.host
                ));
            }
            Some(base)
        } else {
            None
        };
        Ok(Self {
            listen,
            transparent,
            ca,
            routes,
        })
    }

    /// Find the route admitting exactly `host:port` (host case-insensitive).
    pub fn route_for(&self, host: &str, port: u16) -> Option<&Route> {
        self.routes
            .iter()
            .find(|r| r.port == port && r.host.eq_ignore_ascii_case(host))
    }
}

/// Validate a DNS route hostname before sending it over the line protocol.
fn valid_name(name: &str) -> bool {
    name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Accumulator for one `[[route]]` section before validation.
#[derive(Default)]
struct RouteBuilder {
    host: Option<String>,
    port: Option<u16>,
    upstream: Option<String>,
    upstream_name: Option<String>,
    upstream_ca: Option<PathBuf>,
    header: Option<String>,
    mode: Option<String>,
    token_file: Option<PathBuf>,
    placeholder: Option<String>,
    script: Option<PathBuf>,
    secrets: Vec<(String, PathBuf)>,
    path_prefix: Option<String>,
    allow_addr: Vec<IpNet>,
}

impl RouteBuilder {
    fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        match key {
            "host" => self.host = Some(value.to_string()),
            "port" => {
                self.port = Some(
                    value
                        .parse()
                        .map_err(|e| format!("port {value:?}: {e}"))?,
                )
            }
            "upstream" => self.upstream = Some(value.to_string()),
            "upstream_name" => self.upstream_name = Some(value.to_string()),
            "upstream_ca" => self.upstream_ca = Some(PathBuf::from(value)),
            "header" => self.header = Some(value.to_string()),
            "mode" => self.mode = Some(value.to_string()),
            "token_file" => self.token_file = Some(PathBuf::from(value)),
            "placeholder" => self.placeholder = Some(value.to_string()),
            "script" => self.script = Some(PathBuf::from(value)),
            "path_prefix" => self.path_prefix = Some(value.to_string()),
            "allow_addr" => self.allow_addr.push(IpNet::parse(value)?),
            // `secret NAME = /path`: the name rides in the key half so each
            // line stays one `key = value` pair.
            other => {
                let Some(name) = other.strip_prefix("secret ") else {
                    return Err(format!("unknown route key {other:?}"));
                };
                let name = name.trim();
                if !crate::script::valid_secret_name(name) {
                    return Err(format!("secret name {name:?}: expected a Lua identifier"));
                }
                if self.secrets.iter().any(|(n, _)| n == name) {
                    return Err(format!("duplicate secret {name:?}"));
                }
                self.secrets.push((name.to_string(), PathBuf::from(value)));
            }
        }
        Ok(())
    }

    fn finish(self, index: usize, defaults: &RouteBuilder) -> Result<Route, String> {
        let err = |msg: String| format!("route #{index}: {msg}");
        let RouteBuilder {
            host,
            port,
            upstream,
            upstream_name,
            upstream_ca,
            header,
            mode,
            token_file,
            placeholder,
            script,
            secrets,
            path_prefix,
            allow_addr,
        } = self;

        // Route-local values win; unset fields inherit the top-level defaults
        // so shared scaffolding (port, upstream, CA, mode, script, CIDRs,
        // secrets) is written once instead of repeated per route.
        let host = host.ok_or_else(|| err("missing `host`".into()))?;
        let port = port
            .or(defaults.port)
            .ok_or_else(|| err("missing `port`".into()))?;
        let upstream = upstream
            .or_else(|| defaults.upstream.clone())
            .ok_or_else(|| err("missing `upstream`".into()))?;
        // The dial target must parse as host:port; resolution happens per
        // connection, but a malformed literal is a startup error.
        if upstream.rsplit_once(':').is_none() {
            return Err(err(format!("upstream {upstream:?}: expected host:port")));
        }
        let upstream_ca = upstream_ca
            .or_else(|| defaults.upstream_ca.clone())
            .ok_or_else(|| err("missing `upstream_ca`".into()))?;
        let header = header.or_else(|| defaults.header.clone());
        let token_file = token_file.or_else(|| defaults.token_file.clone());
        let placeholder = placeholder.or_else(|| defaults.placeholder.clone());
        let script = script.or_else(|| defaults.script.clone());
        let mode = mode.or_else(|| defaults.mode.clone());
        let path_prefix = path_prefix.or_else(|| defaults.path_prefix.clone());
        // `allow_addr` has replace semantics: a route-local CIDR list replaces
        // the defaults wholesale, so a route can *narrow* its upstream policy
        // (the SSRF guard) rather than only widen it.
        let allow_addr = if allow_addr.is_empty() {
            defaults.allow_addr.clone()
        } else {
            allow_addr
        };
        let secrets = merge_secrets(&defaults.secrets, &secrets);

        // Mode-specific keys are strict in both directions: a key that the
        // chosen mode ignores is a misread credential route, i.e. a security
        // bug, so it is refused rather than silently dropped.
        let mode = match mode.as_deref() {
            Some("inject") => {
                if script.is_some() || !secrets.is_empty() {
                    return Err(err("script/secret need `mode = script`".into()));
                }
                let header = header
                    .clone()
                    .ok_or_else(|| err("missing `header`".into()))?;
                if !header
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(err(format!("header {header:?}: invalid name")));
                }
                let token_file = token_file
                    .clone()
                    .ok_or_else(|| err("missing `token_file`".into()))?;
                Mode::Inject { header, token_file }
            }
            Some("replace") => {
                if script.is_some() || !secrets.is_empty() {
                    return Err(err("script/secret need `mode = script`".into()));
                }
                let header = header
                    .clone()
                    .ok_or_else(|| err("missing `header`".into()))?;
                if !header
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(err(format!("header {header:?}: invalid name")));
                }
                let placeholder = placeholder
                    .ok_or_else(|| err("replace mode needs `placeholder`".into()))?;
                if placeholder.is_empty() {
                    return Err(err("placeholder must not be empty".into()));
                }
                let token_file = token_file
                    .clone()
                    .ok_or_else(|| err("missing `token_file`".into()))?;
                Mode::Replace {
                    header,
                    placeholder,
                    token_file,
                }
            }
            Some("script") => {
                if header.is_some() || token_file.is_some() || placeholder.is_some() {
                    return Err(err(
                        "script mode takes no header/token_file/placeholder".into(),
                    ));
                }
                let script = script
                    .ok_or_else(|| err("script mode needs `script`".into()))?;
                Mode::Script { script, secrets }
            }
            other => {
                return Err(err(format!(
                    "mode must be inject, replace, or script, got {other:?}"
                )));
            }
        };
        let path_prefix = path_prefix.unwrap_or_else(|| "/".into());
        if !path_prefix.starts_with('/') {
            return Err(err(format!("path_prefix {path_prefix:?}: must start with /")));
        }
        let upstream_name = upstream_name
            .or_else(|| defaults.upstream_name.clone())
            .unwrap_or_else(|| host.clone());
        // SSRF guard: a hostname upstream without an address policy would
        // let DNS steer the gateway anywhere; refuse it at startup.
        let is_ip_literal = upstream
            .rsplit_once(':')
            .map(|(h, _)| h.parse::<IpAddr>().is_ok())
            .unwrap_or(false);
        if !is_ip_literal && allow_addr.is_empty() {
            return Err(err(format!(
                "hostname upstream {upstream:?} requires allow_addr"
            )));
        }
        Ok(Route {
            host,
            port,
            upstream,
            upstream_name,
            upstream_ca,
            mode,
            path_prefix,
            allow_addr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "\
listen = 10.0.0.1:8443

[[route]]
host = api.example.com
port = 443
upstream = 203.0.113.10:443
upstream_ca = /tmp/roots.pem
header = Authorization
mode = inject
token_file = /tmp/token
";

    #[test]
    fn parses_a_minimal_config() {
        let config = Config::parse(GOOD).expect("parse");
        assert_eq!(config.listen, "10.0.0.1:8443".parse().unwrap());
        assert!(matches!(config.ca, CaSource::Ephemeral));
        assert_eq!(config.routes.len(), 1);
        let route = &config.routes[0];
        assert_eq!(route.host, "api.example.com");
        assert_eq!(route.upstream_name, "api.example.com");
        assert_eq!(route.path_prefix, "/");
        assert!(matches!(route.mode, Mode::Inject { .. }));
    }

    #[test]
    fn route_lookup_is_exact_and_case_insensitive() {
        let config = Config::parse(GOOD).expect("parse");
        assert!(config.route_for("API.example.com", 443).is_some());
        assert!(config.route_for("api.example.com", 444).is_none());
        assert!(config.route_for("other.example.com", 443).is_none());
        assert!(config.route_for("evil-api.example.com", 443).is_none());
    }

    #[test]
    fn replace_mode_requires_a_placeholder() {
        let text = GOOD.replace("mode = inject", "mode = replace");
        assert!(Config::parse(&text).is_err());
        let text = format!("{text}placeholder = __TOKEN__\n");
        let config = Config::parse(&text).expect("parse with placeholder");
        assert!(matches!(
            config.routes[0].mode,
            Mode::Replace { ref placeholder, .. } if placeholder == "__TOKEN__"
        ));
    }

    const SCRIPT: &str = "\
listen = 10.0.0.1:8443

[[route]]
host = api.example.com
port = 443
upstream = 203.0.113.10:443
upstream_ca = /tmp/roots.pem
mode = script
script = /etc/avisor/policy.lua
secret api_token = /tmp/token
secret tenant_key = /tmp/tenant
";

    #[test]
    fn parses_a_script_route() {
        let config = Config::parse(SCRIPT).expect("parse");
        let Mode::Script { script, secrets } = &config.routes[0].mode else {
            panic!("expected script mode");
        };
        assert_eq!(script, &PathBuf::from("/etc/avisor/policy.lua"));
        assert_eq!(
            secrets,
            &[
                ("api_token".to_string(), PathBuf::from("/tmp/token")),
                ("tenant_key".to_string(), PathBuf::from("/tmp/tenant")),
            ]
        );
    }

    #[test]
    fn script_mode_key_discipline_is_strict() {
        // Declarative keys are refused in script mode...
        let text = format!("{SCRIPT}header = Authorization\n");
        assert!(Config::parse(&text).is_err());
        let text = format!("{SCRIPT}token_file = /tmp/token\n");
        assert!(Config::parse(&text).is_err());
        // ...and script keys are refused in declarative modes.
        let text = GOOD.replace("mode = inject", "mode = inject\nscript = /etc/p.lua");
        assert!(Config::parse(&text).is_err());
        let text = GOOD.replace("mode = inject", "mode = inject\nsecret a = /tmp/t");
        assert!(Config::parse(&text).is_err());
        // A script route needs the script key.
        let text = SCRIPT.replace("script = /etc/avisor/policy.lua\n", "");
        assert!(Config::parse(&text).is_err());
        // Secret names must lex as Lua identifiers and be unique.
        let text = SCRIPT.replace("secret api_token", "secret 1token");
        assert!(Config::parse(&text).is_err());
        let text = format!("{SCRIPT}secret api_token = /tmp/other\n");
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn rejects_unknown_keys_and_missing_fields() {
        assert!(Config::parse("listen = 10.0.0.1:1\nbogus = 1\n[[route]]\n").is_err());
        assert!(Config::parse("[[route]]\nhost = a\nport = 1\n").is_err());
        assert!(Config::parse("").is_err());
    }

    #[test]
    fn hostname_upstream_requires_an_address_policy() {
        let text = GOOD.replace("203.0.113.10:443", "api.internal:443");
        assert!(Config::parse(&text).is_err());
        let text = format!("{text}allow_addr = 203.0.113.0/24\n");
        assert!(Config::parse(&text).is_ok());
    }

    #[test]
    fn ip_net_matching() {
        let net = IpNet::parse("203.0.113.0/24").unwrap();
        assert!(net.contains("203.0.113.10".parse().unwrap()));
        assert!(!net.contains("203.0.114.10".parse().unwrap()));
        assert!(!net.contains("::1".parse().unwrap()));
        let v6 = IpNet::parse("fd00::/64").unwrap();
        assert!(v6.contains("fd00::2".parse().unwrap()));
        assert!(!v6.contains("fd01::2".parse().unwrap()));
        // Host bits are masked off at parse time.
        let sloppy = IpNet::parse("203.0.113.77/24").unwrap();
        assert_eq!(sloppy.addr, "203.0.113.0".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn top_level_defaults_are_inherited_and_overridable() {
        // Everything shared sits above the first `[[route]]`; each route then
        // declares only its identity and the bits that differ (its secret).
        let text = "\
listen = 10.0.0.1:8443
port = 443
upstream = 127.0.0.1:9443
upstream_ca = /tmp/roots.pem
mode = script
script = /tmp/policy.lua
secret api_token = /tmp/token
allow_addr = 127.0.0.0/8

[[route]]
host = demo.test

[[route]]
host = demo2.test
secret api_token = /tmp/token2
allow_addr = 10.0.0.0/8
";
        let config = Config::parse(text).expect("parse");
        assert_eq!(config.routes.len(), 2);

        let demo = &config.routes[0];
        assert_eq!(demo.host, "demo.test");
        assert_eq!(demo.port, 443);
        assert_eq!(demo.upstream, "127.0.0.1:9443");
        assert_eq!(demo.upstream_name, "demo.test");
        assert_eq!(demo.path_prefix, "/");
        assert_eq!(demo.allow_addr, vec![IpNet::parse("127.0.0.0/8").unwrap()]);
        let Mode::Script { script, secrets } = &demo.mode else {
            panic!("expected script mode");
        };
        assert_eq!(script, &PathBuf::from("/tmp/policy.lua"));
        assert_eq!(
            secrets,
            &[("api_token".to_string(), PathBuf::from("/tmp/token"))]
        );

        let demo2 = &config.routes[1];
        assert_eq!(demo2.host, "demo2.test");
        assert_eq!(demo2.port, 443);
        assert_eq!(demo2.upstream, "127.0.0.1:9443");
        assert_eq!(demo2.upstream_name, "demo2.test");
        // A route-local allow_addr replaces the default wholesale.
        assert_eq!(demo2.allow_addr, vec![IpNet::parse("10.0.0.0/8").unwrap()]);
        let Mode::Script { script, secrets } = &demo2.mode else {
            panic!("expected script mode");
        };
        assert_eq!(script, &PathBuf::from("/tmp/policy.lua"));
        // The route-level secret overrides the same-named default.
        assert_eq!(
            secrets,
            &[("api_token".to_string(), PathBuf::from("/tmp/token2"))]
        );
    }

    #[test]
    fn route_scalar_keys_override_defaults() {
        let text = "\
listen = 10.0.0.1:8443
port = 443
upstream = 127.0.0.1:9443
upstream_ca = /tmp/roots.pem
header = X-Api-Key
mode = inject
token_file = /tmp/token

[[route]]
host = a.test

[[route]]
host = b.test
port = 8443
upstream = 127.0.0.1:9999
";
        let config = Config::parse(text).expect("parse");
        let a = &config.routes[0];
        assert_eq!((a.port, a.upstream.as_str()), (443, "127.0.0.1:9443"));
        assert!(matches!(a.mode, Mode::Inject { .. }));
        let b = &config.routes[1];
        assert_eq!((b.port, b.upstream.as_str()), (8443, "127.0.0.1:9999"));
        assert!(matches!(b.mode, Mode::Inject { .. }));
    }

    #[test]
    fn host_must_be_written_per_route() {
        let text = "listen = 10.0.0.1:8443\nhost = a.test\n";
        assert!(Config::parse(text).is_err());
    }
}
