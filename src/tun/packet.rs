use std::net::Ipv4Addr;

/// Transport protocol parsed from an IPv4 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProto {
    Tcp,
    Udp,
    Other(u8),
}

impl TransportProto {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Other(_) => "other",
        }
    }
}

/// Parsed L3/L4/L7-metadata view of an IPv4 packet arriving on the TUN interface.
#[derive(Debug, Clone)]
pub struct ParsedIpv4Packet {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub ttl: u8,
    pub proto: TransportProto,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload_offset: usize,
    pub tls_sni: Option<String>,
    pub http_host: Option<String>,
    pub is_quic_candidate: bool,
}

/// Parse a raw IPv4 packet (starting at byte 0 of IPv4 header) and extract L4 ports + TLS SNI / HTTP Host.
pub fn parse_ipv4_packet(raw: &[u8]) -> Option<ParsedIpv4Packet> {
    if raw.len() < 20 {
        return None;
    }
    let version = raw[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = ((raw[0] & 0x0f) as usize) * 4;
    if ihl < 20 || raw.len() < ihl {
        return None;
    }

    let ttl = raw[8];
    let proto_num = raw[9];
    let src_ip = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
    let dst_ip = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);

    let (proto, src_port, dst_port, payload_offset) = match proto_num {
        6 => {
            // TCP
            if raw.len() < ihl + 20 {
                return None;
            }
            let src_p = u16::from_be_bytes([raw[ihl], raw[ihl + 1]]);
            let dst_p = u16::from_be_bytes([raw[ihl + 2], raw[ihl + 3]]);
            let data_offset = ((raw[ihl + 12] >> 4) as usize) * 4;
            let off = (ihl + data_offset.max(20)).min(raw.len());
            (TransportProto::Tcp, src_p, dst_p, off)
        }
        17 => {
            // UDP
            if raw.len() < ihl + 8 {
                return None;
            }
            let src_p = u16::from_be_bytes([raw[ihl], raw[ihl + 1]]);
            let dst_p = u16::from_be_bytes([raw[ihl + 2], raw[ihl + 3]]);
            let off = (ihl + 8).min(raw.len());
            (TransportProto::Udp, src_p, dst_p, off)
        }
        other => (TransportProto::Other(other), 0, 0, ihl),
    };

    let payload = &raw[payload_offset..];
    let tls_sni = if proto == TransportProto::Tcp {
        extract_tls_sni(payload)
    } else {
        None
    };
    let http_host = if proto == TransportProto::Tcp && tls_sni.is_none() {
        extract_http_host(payload)
    } else {
        None
    };
    let is_quic_candidate = proto == TransportProto::Udp && dst_port == 443;

    Some(ParsedIpv4Packet {
        src_ip,
        dst_ip,
        ttl,
        proto,
        src_port,
        dst_port,
        payload_offset,
        tls_sni,
        http_host,
        is_quic_candidate,
    })
}

/// Default upper bound (64 KiB) for initial TLS ClientHello reassembly across TCP segments
/// and multi-record TLS handshakes (covers RFC 8446 16-bit extensions + large Post-Quantum suites).
pub const DEFAULT_MAX_TLS_CLIENT_HELLO_BYTES: usize = 65_536;

/// If `payload` begins with a TLS Handshake (`0x16`) record whose ClientHello spans beyond the
/// currently buffered bytes (either due to TCP segmentation or multi-record fragmentation),
/// returns the minimum total buffer length needed to complete the ClientHello (capped at `max_bytes`).
pub fn tls_client_hello_expected_len_with_limit(payload: &[u8], max_bytes: usize) -> Option<usize> {
    if payload.len() < 5 || payload[0] != 0x16 {
        return None;
    }
    let cap = max_bytes.max(4_096);
    let first_rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let first_total = 5 + first_rec_len;
    if payload.len() < first_total {
        return Some(first_total.min(cap));
    }
    // Check if the handshake message itself spans multiple TLS records
    let first_frag = &payload[5..first_total];
    if first_frag.len() >= 4 && first_frag[0] == 0x01 {
        let hs_len = ((first_frag[1] as usize) << 16)
            | ((first_frag[2] as usize) << 8)
            | (first_frag[3] as usize);
        let needed_hs = 4 + hs_len;
        let mut pos = 0usize;
        let mut collected_hs = 0usize;
        while pos + 5 <= payload.len() && payload[pos] == 0x16 {
            let rlen = u16::from_be_bytes([payload[pos + 3], payload[pos + 4]]) as usize;
            if pos + 5 + rlen > payload.len() {
                return Some((pos + 5 + rlen).min(cap));
            }
            collected_hs += rlen;
            pos += 5 + rlen;
            if collected_hs >= needed_hs {
                return None;
            }
        }
        if collected_hs < needed_hs {
            return Some((payload.len() + (needed_hs - collected_hs) + 5).min(cap));
        }
    }
    None
}

pub fn tls_client_hello_expected_len(payload: &[u8]) -> Option<usize> {
    tls_client_hello_expected_len_with_limit(payload, DEFAULT_MAX_TLS_CLIENT_HELLO_BYTES)
}

/// Extract Server Name Indication (SNI) from a TLS ClientHello record (including multi-record >16 KiB
/// or TCP-reassembled ClientHellos, capped at `max_bytes`) without decrypting.
pub fn extract_tls_sni_with_limit(payload: &[u8], max_bytes: usize) -> Option<String> {
    // TLS record header: [ContentType=0x16 (Handshake), Major, Minor, LenHi, LenLo]
    if payload.len() < 5 || payload[0] != 0x16 {
        return None;
    }
    let cap = max_bytes.max(4_096);
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let first_end = 5 + record_len;

    // Multi-record handshake reassembly (up to `cap`)
    if first_end <= payload.len()
        && payload.get(first_end) == Some(&0x16)
        && payload[5..first_end].first() == Some(&0x01)
    {
        let mut combined = Vec::with_capacity(payload.len().min(cap));
        let mut pos = 0usize;
        while pos + 5 <= payload.len() && payload[pos] == 0x16 && combined.len() < cap {
            let rlen = u16::from_be_bytes([payload[pos + 3], payload[pos + 4]]) as usize;
            let end = (pos + 5 + rlen).min(payload.len());
            let avail = cap - combined.len();
            let frag = &payload[pos + 5..end];
            combined.extend_from_slice(&frag[..frag.len().min(avail)]);
            pos += 5 + rlen;
            if end < pos {
                break;
            }
        }
        return extract_tls_sni_from_handshake(&combined);
    }

    let record = &payload[5..first_end.min(payload.len())];
    extract_tls_sni_from_handshake(record)
}

/// Extract Server Name Indication (SNI) using `DEFAULT_MAX_TLS_CLIENT_HELLO_BYTES` (64 KiB).
pub fn extract_tls_sni(payload: &[u8]) -> Option<String> {
    extract_tls_sni_with_limit(payload, DEFAULT_MAX_TLS_CLIENT_HELLO_BYTES)
}

fn extract_tls_sni_from_handshake(record: &[u8]) -> Option<String> {
    // Handshake header: [HandshakeType=0x01 (ClientHello), Len(3 bytes)]
    if record.len() < 4 || record[0] != 0x01 {
        return None;
    }
    let mut pos = 4;
    // ClientVersion (2) + Random (32)
    pos += 34;
    if pos >= record.len() {
        return None;
    }
    // SessionID
    let sess_len = *record.get(pos)? as usize;
    pos += 1 + sess_len;
    if pos + 2 > record.len() {
        return None;
    }
    // CipherSuites
    let cs_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > record.len() {
        return None;
    }
    // CompressionMethods
    let comp_len = *record.get(pos)? as usize;
    pos += 1 + comp_len;
    if pos + 2 > record.len() {
        return None;
    }
    // Extensions
    let ext_total = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(record.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let ext_len = u16::from_be_bytes([record[pos + 2], record[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension
            let ext_data = &record[pos..pos + ext_len];
            if ext_data.len() < 5 {
                return None;
            }
            let mut epos = 2; // skip server_name_list length
            while epos + 3 <= ext_data.len() {
                let name_type = ext_data[epos];
                let name_len = u16::from_be_bytes([ext_data[epos + 1], ext_data[epos + 2]]) as usize;
                epos += 3;
                if name_type == 0x00 && epos + name_len <= ext_data.len() {
                    if let Ok(host) = std::str::from_utf8(&ext_data[epos..epos + name_len]) {
                        return Some(host.to_ascii_lowercase());
                    }
                }
                epos += name_len;
            }
        }
        pos += ext_len;
    }

    None
}

/// Extract the `Host:` header from a plaintext HTTP/1.x request payload.
pub fn extract_http_host(payload: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(payload).ok()?;
    let first_line = text.lines().next()?;
    let is_http = first_line.starts_with("GET ")
        || first_line.starts_with("POST ")
        || first_line.starts_with("PUT ")
        || first_line.starts_with("DELETE ")
        || first_line.starts_with("PATCH ")
        || first_line.starts_with("HEAD ")
        || first_line.starts_with("OPTIONS ")
        || first_line.starts_with("CONNECT ");
    if !is_http {
        return None;
    }
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let host = v.trim().split(':').next().unwrap_or("").trim();
                if !host.is_empty() {
                    return Some(host.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

/// Build a synthetic IPv4 + TCP packet with a valid TLS ClientHello SNI extension (for sandbox testing).
pub fn build_sandbox_tls_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    sni: &str,
) -> Vec<u8> {
    let tls_payload = build_tls_client_hello_with_sni(sni);
    build_ipv4_tcp_packet(src_ip, src_port, dst_ip, dst_port, &tls_payload)
}

/// Build a synthetic IPv4 + TCP packet with an arbitrary payload (e.g. HTTP/1.1 request) for sandbox testing.
pub fn build_ipv4_tcp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + 20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    // IPv4 header (20 bytes)
    pkt.push(0x45); // Version 4, IHL 5
    pkt.push(0x00); // DSCP/ECN
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01, 0x40, 0x00]); // ID + DF
    pkt.push(64); // TTL
    pkt.push(6); // Protocol = TCP
    pkt.extend_from_slice(&[0x00, 0x00]); // Checksum placeholder
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());
    // TCP header (20 bytes)
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0, 1]); // Seq
    pkt.extend_from_slice(&[0, 0, 0, 0]); // Ack
    pkt.push(0x50); // Data offset = 5 (20 bytes)
    pkt.push(0x18); // PSH + ACK
    pkt.extend_from_slice(&[0xff, 0xff]); // Window
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Checksum + Urgent
    pkt.extend_from_slice(payload);
    pkt
}

/// Build a synthetic IPv4 + UDP packet (e.g. QUIC UDP/443) for sandbox testing.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x02, 0x40, 0x00]);
    pkt.push(64);
    pkt.push(17); // UDP
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());
    // UDP header
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(payload);
    pkt
}

/// Build an IPv4 + UDP packet with valid RFC 791 IPv4 header checksum and RFC 768 UDP checksum
/// so Windows TCP/IP stack accepts relayed UDP/DNS responses injected back into Wintun.
pub fn build_ipv4_udp_packet_with_checksum(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = build_ipv4_udp_packet(src_ip, src_port, dst_ip, dst_port, payload);
    // 1. Compute IPv4 header checksum (bytes 10..12)
    let ip_sum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    // 2. Compute UDP checksum over IPv4 pseudo-header + UDP header + payload (bytes 26..28)
    let udp_len = (8 + payload.len()) as u16;
    let mut sum: u32 = 0;
    for chunk in src_ip.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst_ip.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    sum += 17u32; // Protocol UDP
    sum += udp_len as u32;
    let udp_bytes = &pkt[20..];
    let mut i = 0;
    while i + 1 < udp_bytes.len() {
        sum += u16::from_be_bytes([udp_bytes[i], udp_bytes[i + 1]]) as u32;
        i += 2;
    }
    if i < udp_bytes.len() {
        sum += (udp_bytes[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let mut udp_sum = !(sum as u16);
    if udp_sum == 0 {
        udp_sum = 0xffff; // RFC 768: 0x0000 means no checksum; transmitted 0 becomes 0xffff
    }
    pkt[26..28].copy_from_slice(&udp_sum.to_be_bytes());
    pkt
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_tls_client_hello_with_sni(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    // server_name entry: [0x00, len(2), host...]
    let mut sni_list = Vec::with_capacity(3 + sni_bytes.len());
    sni_list.push(0x00);
    sni_list.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_list.extend_from_slice(sni_bytes);

    let mut sni_ext_data = Vec::with_capacity(2 + sni_list.len());
    sni_ext_data.extend_from_slice(&(sni_list.len() as u16).to_be_bytes());
    sni_ext_data.extend_from_slice(&sni_list);

    let mut extensions = Vec::with_capacity(4 + sni_ext_data.len());
    extensions.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI ext type
    extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_ext_data);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0xaa; 32]); // Random
    body.push(0x00); // SessionID len = 0
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // CipherSuite TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // Compression methods
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01); // ClientHello
    let b_len = body.len();
    handshake.push(((b_len >> 16) & 0xff) as u8);
    handshake.push(((b_len >> 8) & 0xff) as u8);
    handshake.push((b_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16); // Handshake
    record.extend_from_slice(&[0x03, 0x01]); // Record version
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Check if an IPv4 address falls inside a CIDR string (e.g., "10.0.0.0/8" or "1.2.3.4").
pub fn ipv4_matches_cidr(ip: Ipv4Addr, cidr: &str) -> bool {
    let trimmed = cidr.trim();
    if trimmed == "*" || trimmed.is_empty() {
        return true;
    }
    let (base_str, prefix_len) = match trimmed.split_once('/') {
        Some((b, p)) => match p.trim().parse::<u32>() {
            Ok(len) if len <= 32 => (b.trim(), len),
            _ => return false,
        },
        None => (trimmed, 32),
    };
    let Ok(base_ip) = base_str.parse::<Ipv4Addr>() else {
        return false;
    };
    if prefix_len == 0 {
        return true;
    }
    let mask = !0u32 << (32 - prefix_len);
    (u32::from(ip) & mask) == (u32::from(base_ip) & mask)
}
