# wirewatch-ids

Zero-dependency packet inspection engine in Rust for offline `.pcap` captures. Packet decoders sit on an untrusted boundary, so I wrote the Ethernet, IPv4, TCP, UDP, and RFC 1035 DNS parsers directly on checked byte slices without `unsafe` blocks or external crates.

## Usage

Requires a stable Rust toolchain (`rustc` and `cargo`).

```sh
# Run the built-in synthetic capture (DNS exfiltration + SYN flood + cleartext auth)
cargo run -- demo

# Emit structured JSON alerts
cargo run -- demo --json

# Write the sample .pcap to disk and scan it
cargo run -- gen-sample samples/mixed_traffic.pcap
cargo run -- scan samples/mixed_traffic.pcap
```

Run tests and lints:

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

## What the engine checks

- **DNS tunneling and subdomain exfiltration (`DNS_TUNNELING_SUSPECTED`)**: Decodes UDP port 53 queries, strips the two-label apex domain, and measures Shannon entropy $H(X) = -\sum p(x)\log_2 p(x)$ across the remaining subdomain prefix. Flags clients sending three or more distinct long prefixes ($\ge 22$ characters) with $H(X) \ge 3.55$ bits/char under one apex domain.
- **RFC 1035 compression pointer safety**: Bounds-checks every label length and caps `0xc0` compression pointer jumps at 16 hops so self-referential or cyclic DNS packets fail cleanly instead of spinning forever.
- **TCP SYN flood (`TCP_SYN_FLOOD`)**: Tracks half-open `SYN` bursts per `(dst_ip, dst_port)` inside a 5-second sliding window alongside observed `SYN+ACK` replies.
- **Cleartext credentials (`CLEARTEXT_CREDENTIAL`)**: Flags unencrypted `Authorization: Basic`, `Authorization: Bearer`, and FTP/POP3 `PASS` lines over TCP while redacting the secret value from alert output.

## Scope and limits

- Operates offline on Ethernet `libpcap` captures (`IPv4` non-fragmented `TCP` and `UDP`).
- Does not reassemble TCP streams split across segment boundaries or inspect TLS-encrypted payloads.
- CDN and anti-spam DNS lookups (DKIM, DANE, cloud load-balancer hashes) can carry high entropy; verify flagged apex domains against passive DNS or firewall logs before blocking.
