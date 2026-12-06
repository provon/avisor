//! Default-deny guest egress policy (Stage 26; Milestones 1–3 of
//! `docs/design/https-egress-mediation.md`).
//!
//! When a container runs with an egress gateway (`--egress`), the proxy
//! variables in the guest's environment are configuration, not enforcement:
//! nothing would otherwise stop the guest from opening a direct connection
//! around the gateway and exfiltrating or fetching without mediation. This
//! policy is the enforcement half: the Sentry's `connect(2)` and datagram
//! send paths refuse any destination outside the allow-list (the gateway's
//! address) with `EPERM`, so the only reachable network peer is the
//! mediating gateway. With no gateway configured the policy is `Open` and
//! behavior is exactly as before.
//!
//! The check lives at the syscall boundary — the workload-side boundary the
//! design doc names — rather than in smoltcp, because it is a per-container
//! security decision, not a protocol behavior. gVisor makes the analogous
//! choice in its netstack's `pkg/tcpip` filter hooks, driven by runsc
//! configuration.
//!
//! Milestone 3 generalized transparent mode from one static mapping to a
//! per-sandbox synthetic-address pool: policy DNS allocates one stable
//! address per approved route name (never recycled within the sandbox
//! lifetime), and a mapped `connect(2)` carries its route identity to the
//! gateway as a trusted `AVISOR-DST` prefix written by the Sentry — never
//! derived from guest bytes, per the design doc's rule that credentials are
//! not authorized from untrusted SNI or Host.
//!
//! Policy DNS is address-independent: the datagram-send hook runs before
//! routing, so any guest UDP datagram to destination port 53 is answered
//! locally whatever resolver address the guest configured — no
//! `/etc/resolv.conf` override is injected, and explicit-server queries
//! (`dig @server`) get the same policy answers.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

/// The guest's egress permission.
#[derive(Clone, Debug, Default)]
pub enum EgressPolicy {
    /// No restriction (the default; every container without `--egress`).
    #[default]
    Open,
    /// Only these (address, port) TCP destinations are reachable; all other
    /// TCP connections and every datagram send fail with `EPERM`.
    AllowOnly(Vec<(IpAddr, u16)>),
    /// Map guest connections to pooled synthetic addresses onto the gateway,
    /// and answer every guest UDP/53 datagram locally as the policy DNS.
    Transparent(TransparentEgress),
}

/// Transparent-mode state: the approved routes plus the synthetic pool.
#[derive(Clone, Debug)]
pub struct TransparentEgress {
    /// Physical TCP listener the Sentry dials for every mapped connection.
    gateway: SocketAddr,
    /// Approved route identities from the gateway handshake, host lowercased.
    routes: Vec<(String, u16)>,
    /// The per-sandbox name↔address allocation table. Shared so policy
    /// clones (the kernel takes one from the prepared container) always see
    /// the same allocations.
    pool: Arc<Mutex<SyntheticPool>>,
}

/// One sandbox's synthetic-address allocations (design doc Milestone 3).
///
/// Allocation is append-only: an address, once bound to a name, is never
/// recycled to another name within the sandbox lifetime, so a stale guest
/// DNS cache cannot steer one route's traffic into another route's
/// credential.
#[derive(Clone, Debug)]
pub struct SyntheticPool {
    /// First address handed out (config's pool base).
    base: u32,
    /// Next offset from `base` to allocate.
    next: u32,
    /// Lowercased route host → its stable synthetic address.
    by_name: HashMap<String, Ipv4Addr>,
    /// Reverse map for the connect-time route lookup.
    by_ip: HashMap<Ipv4Addr, String>,
}

/// Last allocatable address (the pool must stay inside 198.18.0.0/15).
const POOL_LAST: u32 = u32::from_be_bytes([198, 19, 255, 255]);

impl SyntheticPool {
    /// A fresh pool handing out `base` first. The caller (config validation)
    /// guarantees `base` is inside 198.18.0.0/15.
    pub fn new(base: Ipv4Addr) -> Self {
        Self {
            base: u32::from(base),
            next: 0,
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
        }
    }

    /// The stable address for an approved, lowercased name, allocating on
    /// first use. `None` when the pool is exhausted (the guest sees
    /// NXDOMAIN rather than a recycled address).
    fn allocate(&mut self, name: &str) -> Option<Ipv4Addr> {
        if let Some(ip) = self.by_name.get(name) {
            return Some(*ip);
        }
        let value = self.base.checked_add(self.next)?;
        if value > POOL_LAST {
            return None;
        }
        self.next += 1;
        let ip = Ipv4Addr::from(value);
        self.by_name.insert(name.to_string(), ip);
        self.by_ip.insert(ip, name.to_string());
        Some(ip)
    }
}

impl TransparentEgress {
    /// Build the policy state from the gateway handshake's route list.
    pub fn new(gateway: SocketAddr, pool_base: Ipv4Addr, routes: Vec<(String, u16)>) -> Self {
        Self {
            gateway,
            routes: routes
                .into_iter()
                .map(|(host, port)| (host.to_ascii_lowercase(), port))
                .collect(),
            pool: Arc::new(Mutex::new(SyntheticPool::new(pool_base))),
        }
    }

    /// The synthetic address for an approved name (`None` = NXDOMAIN).
    fn resolve(&self, name: &str) -> Option<Ipv4Addr> {
        let lower = name.to_ascii_lowercase();
        if !self.routes.iter().any(|(host, _)| *host == lower) {
            return None;
        }
        self.pool.lock().unwrap().allocate(&lower)
    }

    /// The approved route host bound to a synthetic address, if any.
    fn host_for(&self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(ip) = ip else { return None };
        self.pool.lock().unwrap().by_ip.get(&ip).cloned()
    }
}

impl EgressPolicy {
    /// Resolve an authorized `connect(2)` destination to its wire endpoint
    /// plus, for transparent mappings, the trusted ingress prefix the
    /// netstack must place ahead of all guest bytes on that connection.
    /// Return `EPERM` for any other destination under a restricted policy.
    pub fn tcp_target(&self, ip: IpAddr, port: u16) -> Result<(SocketAddr, Option<Vec<u8>>), i32> {
        let requested = SocketAddr::new(ip, port);
        match self {
            Self::Open => Ok((requested, None)),
            Self::AllowOnly(allowed) if allowed.contains(&(ip, port)) => Ok((requested, None)),
            Self::Transparent(t) => {
                let Some(host) = t.host_for(ip) else {
                    return Err(avisor_abi::errno::EPERM);
                };
                // DNS is port-blind, so the port dimension of the route is
                // enforced here, at connect time.
                if !t.routes.iter().any(|(h, p)| *p == port && *h == host) {
                    return Err(avisor_abi::errno::EPERM);
                }
                let prefix = format!("AVISOR-DST {host} {port}\n").into_bytes();
                Ok((t.gateway, Some(prefix)))
            }
            _ => Err(avisor_abi::errno::EPERM),
        }
    }

    /// Answer a guest DNS datagram locally. Every UDP destination port 53 is
    /// the policy DNS, whatever address the guest's resolver configuration
    /// names: the send path reaches this hook before routing, so the query
    /// never leaves the sandbox and no `/etc/resolv.conf` override is
    /// required. The outer option distinguishes a DNS datagram from a wire
    /// destination; an empty inner option means the malformed query must be
    /// dropped, not forwarded. The caller queues the reply from the *queried*
    /// address, so the guest's stub resolver accepts it as that server's own
    /// answer — the transparent DNS-proxy convention.
    pub(crate) fn dns_reply(&self, _ip: IpAddr, port: u16, data: &[u8]) -> Option<Option<Vec<u8>>> {
        match self {
            Self::Transparent(t) if port == 53 => {
                Some(crate::policy_dns::answer(data, |name| t.resolve(name)))
            }
            _ => None,
        }
    }

    /// Authorize a guest datagram destination. `udp` distinguishes DNS-capable
    /// sockets from ICMP; otherwise an ICMP id of 53 could match the DNS rule.
    /// UDP/53 is authorized on any address because `dns_reply` answers it
    /// locally — the destination is never dialed, so this grants no reach.
    pub fn check_datagram(&self, _ip: IpAddr, port: u16, udp: bool) -> Result<(), i32> {
        match self {
            Self::Open => Ok(()),
            Self::Transparent(_) if udp && port == 53 => Ok(()),
            _ => Err(avisor_abi::errno::EPERM),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transparent() -> EgressPolicy {
        EgressPolicy::Transparent(TransparentEgress::new(
            "10.0.0.1:8443".parse().unwrap(),
            Ipv4Addr::new(198, 18, 0, 1),
            vec![("a.test".into(), 443), ("b.test".into(), 443)],
        ))
    }

    #[test]
    fn open_policy_allows_everything() {
        let policy = EgressPolicy::Open;
        let (target, prefix) = policy.tcp_target("8.8.8.8".parse().unwrap(), 443).unwrap();
        assert_eq!(target, "8.8.8.8:443".parse().unwrap());
        assert!(prefix.is_none());
        assert!(policy.check_datagram("8.8.8.8".parse().unwrap(), 53, true).is_ok());
    }

    #[test]
    fn allow_only_permits_exactly_the_listed_destinations() {
        let policy = EgressPolicy::AllowOnly(vec![("10.0.0.1".parse().unwrap(), 8443)]);
        assert!(policy.tcp_target("10.0.0.1".parse().unwrap(), 8443).is_ok());
        assert_eq!(
            policy.tcp_target("10.0.0.1".parse().unwrap(), 443),
            Err(avisor_abi::errno::EPERM)
        );
        assert_eq!(
            policy.tcp_target("10.0.0.2".parse().unwrap(), 8443),
            Err(avisor_abi::errno::EPERM)
        );
        assert_eq!(
            policy.check_datagram("10.0.0.1".parse().unwrap(), 53, true),
            Err(avisor_abi::errno::EPERM)
        );
    }

    #[test]
    fn pool_allocates_stable_distinct_addresses() {
        let EgressPolicy::Transparent(t) = transparent() else { unreachable!() };
        let a1 = t.resolve("a.test").unwrap();
        let b = t.resolve("B.TEST").unwrap();
        let a2 = t.resolve("a.test").unwrap();
        assert_eq!(a1, Ipv4Addr::new(198, 18, 0, 1), "base first");
        assert_eq!(b, Ipv4Addr::new(198, 18, 0, 2), "next name, next address");
        assert_eq!(a1, a2, "stable per name");
        assert!(t.resolve("other.test").is_none(), "unapproved name");
    }

    #[test]
    fn connect_mapping_requires_resolution_and_route_port() {
        let policy = transparent();
        let EgressPolicy::Transparent(t) = &policy else { unreachable!() };
        // Nothing allocated yet: even an in-pool address is EPERM (the
        // mapping must come from policy DNS, not from the guest guessing).
        assert_eq!(
            policy.tcp_target(Ipv4Addr::new(198, 18, 0, 1).into(), 443),
            Err(avisor_abi::errno::EPERM)
        );
        let a = t.resolve("a.test").unwrap();
        let (target, prefix) = policy.tcp_target(a.into(), 443).unwrap();
        assert_eq!(target, "10.0.0.1:8443".parse().unwrap());
        assert_eq!(prefix.unwrap(), b"AVISOR-DST a.test 443\n".to_vec());
        // A mapped address with a port no route serves is still refused.
        assert_eq!(
            policy.tcp_target(a.into(), 444),
            Err(avisor_abi::errno::EPERM)
        );
        // The gateway listener itself is never a guest destination.
        assert_eq!(
            policy.tcp_target("10.0.0.1".parse().unwrap(), 8443),
            Err(avisor_abi::errno::EPERM)
        );
    }

    /// A hand-built DNS query for `name` (12-byte header + labels + qtype/qclass).
    fn query(name: &str) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    }

    #[test]
    fn dns_answers_allocate_from_the_pool() {
        let policy = transparent();
        let reply = policy
            .dns_reply("10.0.0.1".parse().unwrap(), 53, &query("a.test"))
            .expect("policy DNS")
            .expect("well-formed");
        assert_eq!(&reply[reply.len() - 4..], &[198, 18, 0, 1]);
        // The allocation is visible to the connect path.
        assert!(policy.tcp_target(Ipv4Addr::new(198, 18, 0, 1).into(), 443).is_ok());
    }

    #[test]
    fn policy_dns_owns_udp_53_on_any_address() {
        let policy = transparent();
        // Whatever resolver address the guest configured — public, private,
        // or a loopback stub, in either family — the answer comes from the
        // pool and the datagram is authorized.
        for addr in ["192.0.2.53", "8.8.8.8", "127.0.0.53", "2001:db8::53"] {
            let reply = policy
                .dns_reply(addr.parse().unwrap(), 53, &query("a.test"))
                .unwrap_or_else(|| panic!("{addr}:53 must be the policy DNS"))
                .expect("well-formed");
            assert_eq!(&reply[reply.len() - 4..], &[198, 18, 0, 1]);
            assert!(policy.check_datagram(addr.parse().unwrap(), 53, true).is_ok());
        }
        // Only UDP/53 is DNS: other ports and non-UDP sockets stay denied.
        assert!(policy.dns_reply("8.8.8.8".parse().unwrap(), 54, &query("a.test")).is_none());
        assert_eq!(
            policy.check_datagram("8.8.8.8".parse().unwrap(), 54, true),
            Err(avisor_abi::errno::EPERM)
        );
        assert_eq!(
            policy.check_datagram("8.8.8.8".parse().unwrap(), 53, false),
            Err(avisor_abi::errno::EPERM)
        );
    }
}
