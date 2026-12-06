//! Policy DNS for transparent HTTPS egress, following OpenShell's
//! [policy DNS model](https://github.com/NVIDIA/OpenShell/tree/main/crates/openshell-supervisor-network/src/policy_dns).
//! Unlike a forwarding resolver, this UDP-only responder answers from a
//! per-sandbox synthetic-address pool and never consults external DNS. The
//! Sentry delivers replies to the originating virtual socket without host
//! I/O.
//!
//! Milestone 3 (design doc `docs/design/https-egress-mediation.md`)
//! generalized the single static binding into a pool: the *caller* decides
//! which names are approved and which synthetic address each maps to (the
//! `EgressPolicy`'s allocation table); this module owns only the strict
//! wire parsing and reply construction.

use std::net::Ipv4Addr;

/// Answer one uncompressed IN question, consulting `resolve` for the queried
/// name: `Some(address)` (an approved name) yields an A record for A queries
/// and NOERROR/NODATA otherwise; `None` yields NXDOMAIN. Malformed queries
/// yield `None` overall (drop, per the caller's contract). EDNS options are
/// ignored; no reply ever needs more than 512 bytes.
pub(crate) fn answer(
    query: &[u8],
    resolve: impl FnOnce(&str) -> Option<Ipv4Addr>,
) -> Option<Vec<u8>> {
    if !(12..=512).contains(&query.len())
        || query[2] & !1 != 0
        || query[4..10] != [0, 1, 0, 0, 0, 0]
    {
        return None;
    }
    let mut cursor = 12;
    let mut name = String::new();
    loop {
        let size = usize::from(*query.get(cursor)?);
        cursor += 1;
        if size == 0 {
            break;
        }
        // Compression pointers are unnecessary in a single question. Refuse
        // them instead of following attacker-controlled offsets.
        if size > 63 || cursor + size >= 12 + 255 {
            return None;
        }
        let label = query.get(cursor..cursor + size)?;
        // A binary label can never equal a route hostname; lossy conversion
        // keeps it a clean NXDOMAIN instead of a drop.
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
        cursor += size;
    }
    let question = query.get(cursor..cursor + 4)?;
    if question[2..] != [0, 1] {
        return None;
    }
    let qtype_a = question[..2] == [0, 1];
    let approved = resolve(&name);
    let has_answer = approved.is_some() && qtype_a;
    let mut reply = query[..cursor + 4].to_vec();
    // Set QR and AA, preserve RD, and do not advertise recursion.
    reply[2] = 0x84 | (query[2] & 1);
    reply[3] = if approved.is_some() { 0 } else { 3 };
    reply[7] = u8::from(has_answer);
    reply[10..12].fill(0);
    if let Some(address) = approved.filter(|_| qtype_a) {
        // Pointer to the original QNAME, A/IN, TTL 1 s, four address bytes.
        reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
        reply.extend_from_slice(&address.octets());
    }
    Some(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a one-question query for `name` and `qtype`.
    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    fn two_name_resolver(name: &str) -> Option<Ipv4Addr> {
        match name.to_ascii_lowercase().as_str() {
            "a.test" => Some(Ipv4Addr::new(198, 18, 0, 1)),
            "b.test" => Some(Ipv4Addr::new(198, 18, 0, 2)),
            _ => None,
        }
    }

    #[test]
    fn approved_names_get_their_own_addresses() {
        let a = answer(&query("a.test", 1), two_name_resolver).unwrap();
        assert_eq!(&a[a.len() - 4..], &[198, 18, 0, 1]);
        assert_eq!(a[3] & 0x0f, 0, "NOERROR");
        assert_eq!(a[7], 1, "one answer");
        let b = answer(&query("B.TEST", 1), two_name_resolver).unwrap();
        assert_eq!(&b[b.len() - 4..], &[198, 18, 0, 2], "case-insensitive");
    }

    #[test]
    fn unknown_names_get_nxdomain_and_aaaa_gets_nodata() {
        let nx = answer(&query("other.test", 1), two_name_resolver).unwrap();
        assert_eq!(nx[3] & 0x0f, 3, "NXDOMAIN");
        assert_eq!(nx[7], 0);
        let nodata = answer(&query("a.test", 28), two_name_resolver).unwrap();
        assert_eq!(nodata[3] & 0x0f, 0, "NOERROR");
        assert_eq!(nodata[7], 0, "no AAAA answer");
    }

    #[test]
    fn malformed_queries_are_dropped() {
        assert!(answer(&[0u8; 4], two_name_resolver).is_none(), "short");
        let mut compressed = query("a.test", 1);
        compressed[12] = 0xc0; // compression pointer as first label
        assert!(answer(&compressed, two_name_resolver).is_none());
        let mut two_questions = query("a.test", 1);
        two_questions[5] = 2;
        assert!(answer(&two_questions, two_name_resolver).is_none());
    }
}
