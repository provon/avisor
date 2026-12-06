//! Default-deny guest egress policy (Stage 26; Milestone 1 of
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

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// The guest's egress permission.
#[derive(Clone, Debug, Default)]
pub enum EgressPolicy {
    /// No restriction (the default; every container without `--egress`).
    #[default]
    Open,
    /// Only these (address, port) TCP destinations are reachable; all other
    /// TCP connections and every datagram send fail with `EPERM`.
    AllowOnly(Vec<(IpAddr, u16)>),
    /// Map one logical HTTPS peer to a dedicated gateway and serve its
    /// DNS record locally at the guest-visible resolver endpoint.
    Transparent {
        /// Synthetic address returned to this sandbox by policy DNS.
        synthetic: Ipv4Addr,
        /// Physical TCP listener for the single configured TLS route.
        gateway: SocketAddr,
        /// Only this hostname has an A record in policy DNS.
        hostname: String,
    },
}

impl EgressPolicy {
    /// Resolve an authorized `connect(2)` destination to its wire endpoint.
    /// Return `EPERM` for any other destination under a restricted policy.
    pub fn tcp_target(&self, ip: IpAddr, port: u16) -> Result<SocketAddr, i32> {
        let requested = SocketAddr::new(ip, port);
        match self {
            Self::Open => Ok(requested),
            Self::AllowOnly(allowed) if allowed.contains(&(ip, port)) => Ok(requested),
            Self::Transparent { synthetic, gateway, .. }
                if ip == IpAddr::V4(*synthetic) && port == 443 => Ok(*gateway),
            _ => Err(avisor_abi::errno::EPERM),
        }
    }

    /// Answer an already-authorized DNS datagram locally. The outer option
    /// distinguishes a local DNS endpoint from a wire destination; an empty
    /// inner option means the malformed query must be dropped, not forwarded.
    pub(crate) fn dns_reply(&self, ip: IpAddr, port: u16, data: &[u8]) -> Option<Option<Vec<u8>>> {
        match self {
            Self::Transparent { synthetic, gateway, hostname }
                if ip == gateway.ip() && port == 53 =>
            {
                Some(crate::policy_dns::answer(data, hostname, *synthetic))
            }
            _ => None,
        }
    }

    /// Authorize a guest datagram destination. `udp` distinguishes DNS-capable
    /// sockets from ICMP; otherwise an ICMP port value could match the DNS rule.
    pub fn check_datagram(&self, ip: IpAddr, port: u16, udp: bool) -> Result<(), i32> {
        match self {
            Self::Open => Ok(()),
            Self::Transparent { gateway, .. } if udp && port == 53 && ip == gateway.ip() => Ok(()),
            _ => Err(avisor_abi::errno::EPERM),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_policy_allows_everything() {
        let policy = EgressPolicy::Open;
        assert!(policy.tcp_target("8.8.8.8".parse().unwrap(), 443).is_ok());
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
}
