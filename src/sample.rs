//! Synthetic PCAP generator containing benign traffic, DNS exfiltration, SYN flood, and cleartext auth.

use crate::pcap::TCP_SYN;

pub fn build_sample_pcap() -> Vec<u8> {
    let mut buf = Vec::new();
    // Global header (little-endian microsecond libpcap, Ethernet linktype=1)
    buf.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
    buf.extend_from_slice(&2u16.to_le_bytes());
    buf.extend_from_slice(&4u16.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&65535u32.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());

    let base_sec = 1_765_500_000u32;

    // 1. Benign DNS queries
    for (idx, domain) in [
        "archlinux.org",
        "pkg.cloudflare.com",
        "docs.rs",
        "static.rust-lang.org",
    ]
    .iter()
    .enumerate()
    {
        let dns = encode_dns_query(0x1000 + idx as u16, domain, 1);
        let frame = wrap_udp([10, 0, 5, 14], [10, 0, 5, 1], 52000 + idx as u16, 53, &dns);
        append_record(&mut buf, base_sec + idx as u32, 100_000, &frame);
    }

    // 2. Cleartext HTTP Basic authentication request on port 8080
    let http_req = b"GET /admin/metrics HTTP/1.1\r\nHost: 10.0.5.40:8080\r\nAuthorization: Basic YWRtaW46c3VwZXJzZWNyZXRwYXNz\r\n\r\n";
    let http_frame = wrap_tcp([10, 0, 5, 14], [10, 0, 5, 40], 54321, 8080, 0x18, http_req);
    append_record(&mut buf, base_sec + 5, 0, &http_frame);

    // 3. DNS tunneling chunks encoded under `tun.drop-c2.net`
    let exfil_chunks = [
        "k9x2m7q4p8w1z5v3n6b0c4r7t2y9.s1.drop-c2.net",
        "f3j8h1d6g5s2a9l4k7m0p3x8v6q1.s2.drop-c2.net",
        "w7e4r9t1y6u3i8o2p5a0s7d4f1g9.s3.drop-c2.net",
        "z8x3c6v1b9n4m7q2w5e0r8t3y6u1.s4.drop-c2.net",
    ];
    for (idx, qname) in exfil_chunks.iter().enumerate() {
        let dns = encode_dns_query(0x2200 + idx as u16, qname, 16); // TXT query
        let frame = wrap_udp([10, 0, 5, 22], [10, 0, 5, 1], 55100 + idx as u16, 53, &dns);
        append_record(&mut buf, base_sec + 10 + idx as u32, 250_000, &frame);
    }

    // 4. Rapid SYN flood against 10.0.5.80:443 (30 SYNs inside 1.5s)
    for idx in 0..30u32 {
        let src = [198, 51, 100, (10 + (idx % 12)) as u8];
        let syn_frame = wrap_tcp(src, [10, 0, 5, 80], (41000 + idx) as u16, 443, TCP_SYN, &[]);
        let sec = base_sec + 20 + (idx * 40_000) / 1_000_000;
        let usec = (idx * 40_000) % 1_000_000;
        append_record(&mut buf, sec, usec, &syn_frame);
    }

    buf
}

fn append_record(buf: &mut Vec<u8>, ts_sec: u32, ts_usec: u32, frame: &[u8]) {
    let len = frame.len() as u32;
    buf.extend_from_slice(&ts_sec.to_le_bytes());
    buf.extend_from_slice(&ts_usec.to_le_bytes());
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(frame);
}

pub fn encode_dns_query(tx_id: u16, qname: &str, qtype: u16) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&tx_id.to_be_bytes());
    msg.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, recursion desired
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    for label in qname.split('.') {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // IN class
    msg
}

pub fn wrap_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut l4 = Vec::with_capacity(udp_len as usize);
    l4.extend_from_slice(&sport.to_be_bytes());
    l4.extend_from_slice(&dport.to_be_bytes());
    l4.extend_from_slice(&udp_len.to_be_bytes());
    l4.extend_from_slice(&0u16.to_be_bytes());
    l4.extend_from_slice(payload);
    wrap_ipv4(17, src_ip, dst_ip, &l4)
}

pub fn wrap_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut l4 = Vec::with_capacity(20 + payload.len());
    l4.extend_from_slice(&sport.to_be_bytes());
    l4.extend_from_slice(&dport.to_be_bytes());
    l4.extend_from_slice(&1000u32.to_be_bytes());
    l4.extend_from_slice(&0u32.to_be_bytes());
    l4.push(5 << 4);
    l4.push(flags);
    l4.extend_from_slice(&64240u16.to_be_bytes());
    l4.extend_from_slice(&0u16.to_be_bytes());
    l4.extend_from_slice(&0u16.to_be_bytes());
    l4.extend_from_slice(payload);
    wrap_ipv4(6, src_ip, dst_ip, &l4)
}

fn wrap_ipv4(proto: u8, src_ip: [u8; 4], dst_ip: [u8; 4], l4: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + 20 + l4.len());
    frame.extend_from_slice(&[0x00, 0x16, 0x3e, 0x00, 0x00, 0x01]);
    frame.extend_from_slice(&[0x00, 0x16, 0x3e, 0x00, 0x00, 0x02]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    let total_len = (20 + l4.len()) as u16;
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.push(64);
    frame.push(proto);
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    frame.extend_from_slice(l4);
    frame
}
