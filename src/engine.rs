//! Stateful and payload-level intrusion detection checks.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::dns::{decode_dns_query, shannon_entropy, split_subdomain_and_apex};
use crate::pcap::{format_ipv4, PacketView, TransportKind, TCP_ACK, TCP_SYN};

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub syn_flood_window_sec: f64,
    pub syn_flood_threshold: usize,
    pub dns_min_subdomain_len: usize,
    pub dns_min_entropy: f64,
    pub dns_min_suspicious_queries: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            syn_flood_window_sec: 5.0,
            syn_flood_threshold: 25,
            dns_min_subdomain_len: 22,
            dns_min_entropy: 3.55,
            dns_min_suspicious_queries: 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub rule: &'static str,
    pub severity: &'static str,
    pub src: String,
    pub dst: String,
    pub packet_index: usize,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub packets_inspected: usize,
    pub alerts: Vec<Alert>,
}

pub fn inspect_packets(packets: &[PacketView<'_>], cfg: &EngineConfig) -> ScanReport {
    let mut alerts = Vec::new();

    // (dst_ip, dst_port) -> sliding queue of (timestamp, src_ip) for unmatched SYNs
    type Endpoint = ([u8; 4], u16);
    type SynSample = (f64, [u8; 4]);

    let mut syn_queues: BTreeMap<Endpoint, VecDeque<SynSample>> = BTreeMap::new();
    let mut syn_ack_counts: BTreeMap<Endpoint, usize> = BTreeMap::new();
    let mut alerted_syn_targets: BTreeSet<Endpoint> = BTreeSet::new();

    // (src_ip, apex_domain) -> distinct high-entropy subdomain queries & max entropy observed
    struct DnsTrack {
        subdomains: BTreeSet<String>,
        max_entropy: f64,
        last_pkt: usize,
        dst_ip: [u8; 4],
    }
    let mut dns_tracks: BTreeMap<([u8; 4], String), DnsTrack> = BTreeMap::new();

    for pkt in packets {
        match pkt.transport {
            TransportKind::Tcp { flags } => {
                let is_syn = (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0;
                let is_syn_ack = (flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK);

                if is_syn_ack {
                    *syn_ack_counts
                        .entry((pkt.src_ip, pkt.src_port))
                        .or_insert(0) += 1;
                } else if is_syn {
                    let target = (pkt.dst_ip, pkt.dst_port);
                    let queue = syn_queues.entry(target).or_default();
                    queue.push_back((pkt.timestamp, pkt.src_ip));
                    let cutoff = pkt.timestamp - cfg.syn_flood_window_sec;
                    while let Some(&(ts, _)) = queue.front() {
                        if ts < cutoff {
                            queue.pop_front();
                        } else {
                            break;
                        }
                    }

                    if queue.len() >= cfg.syn_flood_threshold
                        && !alerted_syn_targets.contains(&target)
                    {
                        let unique_sources: BTreeSet<[u8; 4]> =
                            queue.iter().map(|(_, ip)| *ip).collect();
                        let acks = syn_ack_counts.get(&target).copied().unwrap_or(0);
                        alerted_syn_targets.insert(target);
                        alerts.push(Alert {
                            rule: "TCP_SYN_FLOOD",
                            severity: "HIGH",
                            src: if unique_sources.len() == 1 {
                                format_ipv4(pkt.src_ip)
                            } else {
                                format!("{} distinct sources", unique_sources.len())
                            },
                            dst: format!("{}:{}", format_ipv4(pkt.dst_ip), pkt.dst_port),
                            packet_index: pkt.index,
                            detail: format!(
                                "{} half-open SYNs in {:.1}s window ({} SYN-ACK replies seen)",
                                queue.len(),
                                cfg.syn_flood_window_sec,
                                acks
                            ),
                        });
                    }
                }

                if !pkt.payload.is_empty() {
                    if let Some(leak) = detect_cleartext_credential(pkt.payload) {
                        alerts.push(Alert {
                            rule: "CLEARTEXT_CREDENTIAL",
                            severity: "HIGH",
                            src: format!("{}:{}", format_ipv4(pkt.src_ip), pkt.src_port),
                            dst: format!("{}:{}", format_ipv4(pkt.dst_ip), pkt.dst_port),
                            packet_index: pkt.index,
                            detail: leak,
                        });
                    }
                }
            }
            TransportKind::Udp => {
                if pkt.dst_port == 53 && !pkt.payload.is_empty() {
                    if let Ok(query) = decode_dns_query(pkt.payload) {
                        if let Some((sub, apex)) = split_subdomain_and_apex(&query.qname) {
                            let compact_len = sub.bytes().filter(|b| *b != b'.').count();
                            let entropy = shannon_entropy(sub);
                            if compact_len >= cfg.dns_min_subdomain_len
                                && entropy >= cfg.dns_min_entropy
                            {
                                let entry = dns_tracks
                                    .entry((pkt.src_ip, apex.to_ascii_lowercase()))
                                    .or_insert_with(|| DnsTrack {
                                        subdomains: BTreeSet::new(),
                                        max_entropy: entropy,
                                        last_pkt: pkt.index,
                                        dst_ip: pkt.dst_ip,
                                    });
                                entry.subdomains.insert(sub.to_ascii_lowercase());
                                if entropy > entry.max_entropy {
                                    entry.max_entropy = entropy;
                                }
                                entry.last_pkt = pkt.index;
                            }
                        }
                    }
                }
            }
        }
    }

    for ((src_ip, apex), track) in dns_tracks {
        if track.subdomains.len() >= cfg.dns_min_suspicious_queries {
            alerts.push(Alert {
                rule: "DNS_TUNNELING_SUSPECTED",
                severity: "HIGH",
                src: format_ipv4(src_ip),
                dst: format!("{} (via {}:53)", apex, format_ipv4(track.dst_ip)),
                packet_index: track.last_pkt,
                detail: format!(
                    "{} unique high-entropy subdomain queries under '{}' (peak H={:.2} bits/char)",
                    track.subdomains.len(),
                    apex,
                    track.max_entropy
                ),
            });
        }
    }

    alerts.sort_by_key(|a| a.packet_index);

    ScanReport {
        packets_inspected: packets.len(),
        alerts,
    }
}

fn detect_cleartext_credential(payload: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(payload);
    for raw_line in text.lines() {
        let line = raw_line.trim();
        let lower = line.to_ascii_lowercase();

        if lower.starts_with("authorization: basic ") {
            let token = line[21..].trim();
            return Some(format!(
                "HTTP Basic auth header over cleartext TCP (credential=<redacted, {} chars>)",
                token.len()
            ));
        }
        if lower.starts_with("authorization: bearer ") {
            let token = line[22..].trim();
            return Some(format!(
                "HTTP Bearer token over cleartext TCP (token=<redacted, {} chars>)",
                token.len()
            ));
        }
        if lower.starts_with("pass ") && line.len() > 5 {
            let secret = line[5..].trim();
            return Some(format!(
                "Cleartext FTP/POP3 PASS command (password=<redacted, {} chars>)",
                secret.len()
            ));
        }
    }
    None
}

pub fn format_json_report(source: &str, report: &ScanReport) -> String {
    let mut out = String::from("{\n");
    out.push_str(&format!("  \"source\": \"{}\",\n", json_escape(source)));
    out.push_str(&format!(
        "  \"packets_inspected\": {},\n",
        report.packets_inspected
    ));
    out.push_str("  \"alerts\": [");
    for (i, a) in report.alerts.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("\n    {\n");
        out.push_str(&format!("      \"rule\": \"{}\",\n", a.rule));
        out.push_str(&format!("      \"severity\": \"{}\",\n", a.severity));
        out.push_str(&format!("      \"src\": \"{}\",\n", json_escape(&a.src)));
        out.push_str(&format!("      \"dst\": \"{}\",\n", json_escape(&a.dst)));
        out.push_str(&format!("      \"packet_index\": {},\n", a.packet_index));
        out.push_str(&format!(
            "      \"detail\": \"{}\"\n",
            json_escape(&a.detail)
        ));
        out.push_str("    }");
    }
    if !report.alerts.is_empty() {
        out.push('\n');
        out.push_str("  ]\n");
    } else {
        out.push_str("]\n");
    }
    out.push('}');
    out
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}
