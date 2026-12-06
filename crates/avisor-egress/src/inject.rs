//! Route-level credential injection (design doc: inject and replace modes).
//!
//! Two modes, both applied to the configured header only:
//!
//! - **inject** removes every existing copy of the header and sets exactly
//!   one carrying the token — the upstream must see one credential even when
//!   the client supplied duplicates.
//! - **replace** requires the client to mark the header with a known,
//!   sandbox-scoped placeholder (an SDK pattern: the app is configured with
//!   an opaque reference, never the real token). Every placeholder
//!   occurrence is substituted; a request whose header lacks the known
//!   placeholder is rejected rather than forwarded, per the design doc's
//!   "reject unknown or out-of-scope placeholders" rule.
//!
//! The token is loaded from a host-side file at startup and is never logged.

use crate::config::{Mode, Route};
use crate::http::{header_values, remove_header, RequestHead};

/// Why a request was refused before any upstream traffic.
#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    /// Replace mode: the configured header is absent or carries no known
    /// placeholder (unknown credential material must not be forwarded).
    UnknownPlaceholder,
}

/// A route's loaded credential material.
pub struct Credential {
    /// The token read from the route's `token_file` at startup.
    token: String,
}

impl Credential {
    /// Load the token for a route, trimming trailing whitespace/newlines.
    /// Script-mode routes have no declarative token; the proxy builds their
    /// policy from `crate::script` instead.
    pub fn load(route: &Route) -> Result<Self, String> {
        let token_file = match &route.mode {
            Mode::Inject { token_file, .. } | Mode::Replace { token_file, .. } => token_file,
            Mode::Script { .. } => {
                return Err("script mode has no declarative token".to_string());
            }
        };
        let raw = std::fs::read_to_string(token_file)
            .map_err(|e| format!("read token file {}: {e}", token_file.display()))?;
        let token = raw.trim_end().to_string();
        if token.is_empty() {
            return Err(format!("token file {} is empty", token_file.display()));
        }
        if token.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err(format!(
                "token file {} must hold exactly one line",
                token_file.display()
            ));
        }
        Ok(Self { token })
    }
}

/// Apply the route's injection policy to `head`, or explain the refusal.
///
/// On success the configured header is present exactly once (inject) or with
/// every placeholder substituted (replace); on failure nothing was written
/// and the request must not reach the upstream. Script-mode routes never
/// reach this function; the proxy dispatches them to `crate::script`.
pub fn apply(route: &Route, head: &mut RequestHead, credential: &Credential) -> Result<(), Reject> {
    match &route.mode {
        Mode::Inject { header, .. } => {
            remove_header(&mut head.headers, header);
            head.headers.push((header.clone(), credential.token.clone()));
            Ok(())
        }
        Mode::Replace {
            header,
            placeholder,
            ..
        } => {
            let values = header_values(&head.headers, header);
            if values.is_empty() || values.iter().any(|v| !v.contains(placeholder)) {
                return Err(Reject::UnknownPlaceholder);
            }
            let token = &credential.token;
            let mut replaced = Vec::with_capacity(head.headers.len());
            for (name, value) in std::mem::take(&mut head.headers) {
                if name.eq_ignore_ascii_case(header) {
                    replaced.push((name, value.replace(placeholder.as_str(), token)));
                } else {
                    replaced.push((name, value));
                }
            }
            head.headers = replaced;
            Ok(())
        }
        Mode::Script { .. } => unreachable!("script routes are dispatched to crate::script"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CaSource, Config};
    use std::io::BufReader;

    fn route_with(mode: &str) -> Route {
        let text = format!(
            "listen = 10.0.0.1:8443\n[[route]]\nhost = api.test\nport = 443\nupstream = 127.0.0.1:9443\nupstream_ca = /tmp/roots.pem\nheader = X-Api-Key\nmode = {mode}\ntoken_file = /tmp/token\n{}",
            if mode == "replace" {
                "placeholder = __TOKEN__\n"
            } else {
                ""
            }
        );
        let config = Config::parse(&text).expect("config");
        assert!(matches!(config.ca, CaSource::Ephemeral));
        config.routes.into_iter().next().unwrap()
    }

    fn credential() -> Credential {
        Credential {
            token: "s3cret".to_string(),
        }
    }

    fn head_with(lines: &str) -> RequestHead {
        let text = format!("GET /v1/x HTTP/1.1\r\n{lines}\r\n");
        let mut reader = BufReader::new(text.as_bytes());
        RequestHead::read(&mut reader).unwrap().unwrap()
    }

    #[test]
    fn inject_strips_duplicates_and_sets_one() {
        let route = route_with("inject");
        let mut head = head_with("X-Api-Key: client-a\r\nX-Api-Key: client-b\r\n");
        apply(&route, &mut head, &credential()).expect("inject");
        assert_eq!(header_values(&head.headers, "x-api-key"), vec!["s3cret"]);
    }

    #[test]
    fn replace_substitutes_the_known_placeholder() {
        let route = route_with("replace");
        let mut head = head_with("X-Api-Key: __TOKEN__\r\n");
        apply(&route, &mut head, &credential()).expect("replace");
        assert_eq!(header_values(&head.headers, "x-api-key"), vec!["s3cret"]);
    }

    #[test]
    fn replace_rejects_missing_or_foreign_credentials() {
        let route = route_with("replace");
        let mut head = head_with("X-Other: 1\r\n");
        assert_eq!(
            apply(&route, &mut head, &credential()),
            Err(Reject::UnknownPlaceholder)
        );
        let mut head = head_with("X-Api-Key: real-looking-token\r\n");
        assert_eq!(
            apply(&route, &mut head, &credential()),
            Err(Reject::UnknownPlaceholder)
        );
        // One good copy does not launder one foreign copy.
        let mut head = head_with("X-Api-Key: __TOKEN__\r\nX-Api-Key: foreign\r\n");
        assert_eq!(
            apply(&route, &mut head, &credential()),
            Err(Reject::UnknownPlaceholder)
        );
    }

    #[test]
    fn load_reads_and_trims_the_token_file() {
        let dir = std::env::temp_dir().join(format!("avisor-egress-tok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token");
        std::fs::write(&path, "abc123\n").unwrap();
        let route = Route {
            host: "api.test".into(),
            port: 443,
            upstream: "127.0.0.1:9443".into(),
            upstream_name: "api.test".into(),
            upstream_ca: "/tmp/roots.pem".into(),
            mode: Mode::Inject {
                header: "X-Api-Key".into(),
                token_file: path.clone(),
            },
            path_prefix: "/".into(),
            allow_addr: vec![],
        };
        let credential = Credential::load(&route).expect("load");
        assert_eq!(credential.token, "abc123");
        std::fs::remove_dir_all(&dir).ok();
    }
}
