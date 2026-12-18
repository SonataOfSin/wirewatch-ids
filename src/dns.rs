//! RFC 1035 DNS wire-format query decoder and Shannon entropy calculator.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub tx_id: u16,
    pub qname: String,
    pub qtype: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsDecodeError {
    TooShort,
    NotAQuery,
    ZeroQuestions,
    LabelOutOfBounds,
    PointerLoopOrOutOfBounds,
    InvalidCharacters,
}

const MAX_POINTER_JUMPS: usize = 16;
const MAX_DOMAIN_LEN: usize = 253;

pub fn decode_dns_query(msg: &[u8]) -> Result<DnsQuery, DnsDecodeError> {
    if msg.len() < 12 {
        return Err(DnsDecodeError::TooShort);
    }

    let tx_id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    // QR bit (0x8000) == 0 indicates query.
    if (flags & 0x8000) != 0 {
        return Err(DnsDecodeError::NotAQuery);
    }

    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if qdcount == 0 {
        return Err(DnsDecodeError::ZeroQuestions);
    }

    let (qname, after_name) = read_qname(msg, 12)?;
    if msg.len() < after_name + 4 {
        return Err(DnsDecodeError::TooShort);
    }
    let qtype = u16::from_be_bytes([msg[after_name], msg[after_name + 1]]);

    Ok(DnsQuery {
        tx_id,
        qname,
        qtype,
    })
}

fn read_qname(msg: &[u8], start: usize) -> Result<(String, usize), DnsDecodeError> {
    let mut pos = start;
    let mut end_after_first_jump: Option<usize> = None;
    let mut jumps = 0usize;
    let mut labels: Vec<&str> = Vec::new();
    let mut total_chars = 0usize;

    loop {
        if pos >= msg.len() {
            return Err(DnsDecodeError::LabelOutOfBounds);
        }
        let len_byte = msg[pos];
        if len_byte == 0 {
            let final_pos = end_after_first_jump.unwrap_or(pos + 1);
            return Ok((labels.join("."), final_pos));
        }

        // RFC 1035 section 4.1.4 compression pointer: top two bits 11.
        if (len_byte & 0xc0) == 0xc0 {
            if pos + 1 >= msg.len() {
                return Err(DnsDecodeError::PointerLoopOrOutOfBounds);
            }
            let target = (((len_byte & 0x3f) as usize) << 8) | (msg[pos + 1] as usize);
            if target >= msg.len() || target == pos {
                return Err(DnsDecodeError::PointerLoopOrOutOfBounds);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return Err(DnsDecodeError::PointerLoopOrOutOfBounds);
            }
            if end_after_first_jump.is_none() {
                end_after_first_jump = Some(pos + 2);
            }
            pos = target;
            continue;
        }

        if (len_byte & 0xc0) != 0 {
            return Err(DnsDecodeError::LabelOutOfBounds);
        }

        let label_len = len_byte as usize;
        pos += 1;
        if pos + label_len > msg.len() {
            return Err(DnsDecodeError::LabelOutOfBounds);
        }

        let raw_label = &msg[pos..pos + label_len];
        if !raw_label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err(DnsDecodeError::InvalidCharacters);
        }
        let label =
            core::str::from_utf8(raw_label).map_err(|_| DnsDecodeError::InvalidCharacters)?;
        total_chars += label.len() + usize::from(!labels.is_empty());
        if total_chars > MAX_DOMAIN_LEN {
            return Err(DnsDecodeError::LabelOutOfBounds);
        }

        labels.push(label);
        pos += label_len;
    }
}

/// Split `a.b.example.com` into `(subdomain_prefix, apex_domain)` -> `("a.b", "example.com")`.
pub fn split_subdomain_and_apex(qname: &str) -> Option<(&str, &str)> {
    let parts: Vec<&str> = qname.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 2 {
        return None;
    }
    let apex_len = parts[parts.len() - 2].len() + 1 + parts[parts.len() - 1].len();
    let split_idx = qname.len().checked_sub(apex_len + 1)?;
    Some((&qname[..split_idx], &qname[split_idx + 1..]))
}

pub fn shannon_entropy(s: &str) -> f64 {
    let bytes: Vec<u8> = s
        .bytes()
        .filter(|b| *b != b'.')
        .map(|b| b.to_ascii_lowercase())
        .collect();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in &bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}
