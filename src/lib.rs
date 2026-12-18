pub mod dns;
pub mod engine;
pub mod pcap;
pub mod sample;

#[cfg(test)]
mod tests {
    use crate::dns::{decode_dns_query, shannon_entropy, DnsDecodeError};
    use crate::engine::{inspect_packets, EngineConfig};
    use crate::pcap::{decode_ipv4_frame, parse_pcap, ParseError};
    use crate::sample::build_sample_pcap;

    #[test]
    fn sample_pcap_triggers_dns_tunnel_syn_flood_and_cleartext_alerts() {
        let bytes = build_sample_pcap();
        let packets = parse_pcap(&bytes).expect("valid sample pcap");
        let report = inspect_packets(&packets, &EngineConfig::default());

        let rules: Vec<&str> = report.alerts.iter().map(|a| a.rule).collect();
        assert!(rules.contains(&"CLEARTEXT_CREDENTIAL"));
        assert!(rules.contains(&"DNS_TUNNELING_SUSPECTED"));
        assert!(rules.contains(&"TCP_SYN_FLOOD"));

        // Verify credential values are redacted from alert details.
        for alert in &report.alerts {
            assert!(!alert.detail.contains("YWRtaW46"));
        }
    }

    #[test]
    fn dns_decoder_blocks_compression_pointer_self_loop() {
        // DNS header (12 bytes) + compression pointer at offset 12 pointing back to offset 12 (0xc0 0x0c)
        let mut crafted = vec![
            0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        crafted.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(
            decode_dns_query(&crafted),
            Err(DnsDecodeError::PointerLoopOrOutOfBounds)
        );
    }

    #[test]
    fn dns_decoder_blocks_mutual_compression_pointer_cycle() {
        // Offset 12 points to 14; offset 14 points back to 12.
        let mut crafted = vec![
            0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        crafted.extend_from_slice(&[0xc0, 0x0e, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(
            decode_dns_query(&crafted),
            Err(DnsDecodeError::PointerLoopOrOutOfBounds)
        );
    }

    #[test]
    fn truncated_frames_never_panic() {
        for len in 0..40usize {
            let buf = vec![0x45u8; len];
            let _ = decode_ipv4_frame(1, 0.0, &buf);
        }
        assert_eq!(
            parse_pcap(&[0u8; 10]),
            Err(ParseError::TruncatedGlobalHeader)
        );
    }

    #[test]
    fn high_entropy_encoded_label_exceeds_normal_hostname_entropy() {
        let normal = shannon_entropy("www.api.internal");
        let tunnel = shannon_entropy("k9x2m7q4p8w1z5v3n6b0c4r7t2y9");
        assert!(tunnel > 4.0);
        assert!(tunnel > normal + 1.0);
    }
}
