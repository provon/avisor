//! Policy DNS for transparent HTTPS egress, following OpenShell's
//! [policy DNS model](https://github.com/NVIDIA/OpenShell/tree/main/crates/openshell-supervisor-network/src/policy_dns).
//! Unlike a forwarding resolver, this UDP-only responder has one static
//! name-to-address binding and never consults external DNS. The Sentry
//! delivers replies to the originating virtual socket without host I/O.

use std::net::Ipv4Addr;

/// Answer one uncompressed IN question. Unknown names receive NXDOMAIN;
/// known names queried for anything other than A receive NOERROR/NODATA.
/// EDNS options are ignored; no reply ever needs more than 512 bytes.
pub(crate) fn answer(query: &[u8], host: &str, address: Ipv4Addr) -> Option<Vec<u8>> {
    if !(12..=512).contains(&query.len())
        || query[2] & !1 != 0
        || query[4..10] != [0, 1, 0, 0, 0, 0]
    {
        return None;
    }
    let mut cursor = 12;
    let mut labels = host.split('.');
    let mut matches_host = true;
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
        matches_host &= labels.next().is_some_and(|expected| {
            label.eq_ignore_ascii_case(expected.as_bytes())
        });
        cursor += size;
    }
    matches_host &= labels.next().is_none();
    let question = query.get(cursor..cursor + 4)?;
    if question[2..] != [0, 1] {
        return None;
    }
    let has_answer = matches_host && question[..2] == [0, 1];
    let mut reply = query[..cursor + 4].to_vec();
    // Set QR and AA, preserve RD, and do not advertise recursion.
    reply[2] = 0x84 | (query[2] & 1);
    reply[3] = if matches_host { 0 } else { 3 };
    reply[7] = u8::from(has_answer);
    reply[10..12].fill(0);
    if has_answer {
        // Pointer to the original QNAME, A/IN, TTL 1 s, four address bytes.
        reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
        reply.extend_from_slice(&address.octets());
    }
    Some(reply)
}
