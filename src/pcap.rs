//! Bounds-checked libpcap, Ethernet II, IPv4, TCP, and UDP parser.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    TruncatedGlobalHeader,
    UnsupportedMagic([u8; 4]),
    UnsupportedLinkType(u32),
    TruncatedRecordHeader(usize),
    TruncatedRecordPayload(usize),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedGlobalHeader => write!(f, "pcap global header shorter than 24 bytes"),
            Self::UnsupportedMagic(m) => write!(
                f,
                "unsupported pcap magic {:02x}{:02x}{:02x}{:02x}",
                m[0], m[1], m[2], m[3]
            ),
            Self::UnsupportedLinkType(lt) => {
                write!(f, "unsupported link type {lt}; expected Ethernet (1)")
            }
            Self::TruncatedRecordHeader(idx) => {
                write!(f, "truncated record header at packet {idx}")
            }
            Self::TruncatedRecordPayload(idx) => {
                write!(f, "truncated record payload at packet {idx}")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Tcp { flags: u8 },
    Udp,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PacketView<'a> {
    pub index: usize,
    pub timestamp: f64,
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub transport: TransportKind,
    pub payload: &'a [u8],
}

pub const TCP_SYN: u8 = 0x02;
pub const TCP_ACK: u8 = 0x10;

pub fn format_ipv4(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u32(self, bytes: &[u8]) -> u32 {
        let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
        match self {
            Self::Little => u32::from_le_bytes(arr),
            Self::Big => u32::from_be_bytes(arr),
        }
    }
}

pub fn parse_pcap(data: &[u8]) -> Result<Vec<PacketView<'_>>, ParseError> {
    if data.len() < 24 {
        return Err(ParseError::TruncatedGlobalHeader);
    }

    let magic = [data[0], data[1], data[2], data[3]];
    let (endian, subsec_scale) = match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => (Endian::Little, 1_000_000.0),
        [0xa1, 0xb2, 0xc3, 0xd4] => (Endian::Big, 1_000_000.0),
        [0x4d, 0x3c, 0xb2, 0xa1] => (Endian::Little, 1_000_000_000.0),
        [0xa1, 0xb2, 0x3c, 0x4d] => (Endian::Big, 1_000_000_000.0),
        _ => return Err(ParseError::UnsupportedMagic(magic)),
    };

    let network = endian.u32(&data[20..24]);
    if network != 1 {
        return Err(ParseError::UnsupportedLinkType(network));
    }

    let mut offset = 24usize;
    let mut index = 0usize;
    let mut out = Vec::new();

    while offset < data.len() {
        if data.len() - offset < 16 {
            return Err(ParseError::TruncatedRecordHeader(index + 1));
        }
        let ts_sec = endian.u32(&data[offset..offset + 4]) as f64;
        let ts_sub = endian.u32(&data[offset + 4..offset + 8]) as f64;
        let incl_len = endian.u32(&data[offset + 8..offset + 12]) as usize;
        offset += 16;

        if data.len() - offset < incl_len {
            return Err(ParseError::TruncatedRecordPayload(index + 1));
        }
        let frame = &data[offset..offset + incl_len];
        offset += incl_len;
        index += 1;

        let timestamp = ts_sec + (ts_sub / subsec_scale);
        if let Some(pkt) = decode_ipv4_frame(index, timestamp, frame) {
            out.push(pkt);
        }
    }

    Ok(out)
}

pub fn decode_ipv4_frame(index: usize, timestamp: f64, frame: &[u8]) -> Option<PacketView<'_>> {
    if frame.len() < 14 {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut l3 = &frame[14..];

    if ethertype == 0x8100 {
        if l3.len() < 4 {
            return None;
        }
        ethertype = u16::from_be_bytes([l3[2], l3[3]]);
        l3 = &l3[4..];
    }

    if ethertype != 0x0800 || l3.len() < 20 {
        return None;
    }

    let version = l3[0] >> 4;
    let ihl = ((l3[0] & 0x0f) as usize) * 4;
    if version != 4 || ihl < 20 || l3.len() < ihl {
        return None;
    }

    let total_len = u16::from_be_bytes([l3[2], l3[3]]) as usize;
    let frag_field = u16::from_be_bytes([l3[6], l3[7]]);
    if (frag_field & 0x1fff) != 0 {
        return None;
    }

    let proto = l3[9];
    let src_ip = [l3[12], l3[13], l3[14], l3[15]];
    let dst_ip = [l3[16], l3[17], l3[18], l3[19]];

    let bounded_end = if total_len >= ihl && total_len <= l3.len() {
        total_len
    } else {
        l3.len()
    };
    let l4 = &l3[ihl..bounded_end];

    match proto {
        6 => {
            if l4.len() < 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let data_offset = ((l4[12] >> 4) as usize) * 4;
            if data_offset < 20 || data_offset > l4.len() {
                return None;
            }
            let flags = l4[13];
            Some(PacketView {
                index,
                timestamp,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                transport: TransportKind::Tcp { flags },
                payload: &l4[data_offset..],
            })
        }
        17 => {
            if l4.len() < 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            let end = if udp_len >= 8 && udp_len <= l4.len() {
                udp_len
            } else {
                l4.len()
            };
            Some(PacketView {
                index,
                timestamp,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                transport: TransportKind::Udp,
                payload: &l4[8..end],
            })
        }
        _ => None,
    }
}
