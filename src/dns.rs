use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::time::timeout;

const GOOGLE_DNS_PRIMARY: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53));
const GOOGLE_DNS_SECONDARY: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 4, 4), 53));
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CACHE_ENTRIES: usize = 256;

static NEXT_TX_ID: AtomicU16 = AtomicU16::new(1);

struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

static DNS_CACHE: std::sync::OnceLock<Mutex<HashMap<String, CacheEntry>>> = std::sync::OnceLock::new();

fn cache() -> &'static Mutex<HashMap<String, CacheEntry>> {
    DNS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn build_dns_query(host: &str, tx_id: u16) -> Option<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // Standard query, recursion desired
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    pkt.extend_from_slice(&[0x00, 0x00]); // ANCOUNT = 0
    pkt.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
    pkt.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0

    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root label
    pkt.extend_from_slice(&[0x00, 0x01]); // QTYPE = A (1)
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN (1)
    Some(pkt)
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0;
    loop {
        if offset >= pkt.len() || jumps > 16 {
            return None;
        }
        let len = pkt[offset];
        if len & 0xC0 == 0xC0 {
            if offset + 1 >= pkt.len() {
                return None;
            }
            return Some(offset + 2);
        }
        if len == 0 {
            return Some(offset + 1);
        }
        offset += 1 + (len as usize);
        jumps += 1;
    }
}

fn parse_dns_response(pkt: &[u8], expected_tx_id: u16) -> Option<(Vec<IpAddr>, u32)> {
    if pkt.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if tx_id != expected_tx_id {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);

    let mut offset = 12;
    for _ in 0..qdcount {
        offset = skip_dns_name(pkt, offset)?;
        if offset + 4 > pkt.len() {
            return None;
        }
        offset += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    let mut min_ttl = 300u32;

    for _ in 0..ancount {
        offset = skip_dns_name(pkt, offset)?;
        if offset + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[offset], pkt[offset + 1]]);
        let rclass = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
        let ttl = u32::from_be_bytes([
            pkt[offset + 4],
            pkt[offset + 5],
            pkt[offset + 6],
            pkt[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([pkt[offset + 8], pkt[offset + 9]]) as usize;
        offset += 10;

        if offset + rdlength > pkt.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(
                pkt[offset],
                pkt[offset + 1],
                pkt[offset + 2],
                pkt[offset + 3],
            );
            if !ip.is_loopback() && !ip.is_unspecified() {
                ips.push(IpAddr::V4(ip));
                min_ttl = min_ttl.min(ttl.clamp(60, 600));
            }
        }
        offset += rdlength;
    }

    if ips.is_empty() {
        None
    } else {
        Some((ips, min_ttl))
    }
}

async fn query_server(host: &str, server: SocketAddr) -> Option<(Vec<IpAddr>, u32)> {
    let seq = NEXT_TX_ID.fetch_add(1, Ordering::Relaxed);
    let tx_id = seq ^ (Instant::now().elapsed().subsec_nanos() as u16) ^ 0x5A3C;
    let query = build_dns_query(host, tx_id)?;
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.connect(server).await.ok()?;
    sock.send(&query).await.ok()?;

    let mut resp = [0u8; 512];
    let n = timeout(DNS_TIMEOUT, sock.recv(&mut resp)).await.ok()?.ok()?;
    parse_dns_response(&resp[..n], tx_id)
}

pub async fn resolve_via_google(host: &str) -> Option<Vec<IpAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(vec![ip]);
    }

    let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let now = Instant::now();
    {
        let guard = cache().lock().unwrap();
        if let Some(entry) = guard.get(&key) {
            if entry.expires_at > now {
                return Some(entry.ips.clone());
            }
        }
    }

    let result = match query_server(&key, GOOGLE_DNS_PRIMARY).await {
        Some(res) => Some(res),
        None => query_server(&key, GOOGLE_DNS_SECONDARY).await,
    };

    if let Some((ips, ttl)) = result {
        let mut guard = cache().lock().unwrap();
        if guard.len() >= MAX_CACHE_ENTRIES {
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= MAX_CACHE_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(
            key,
            CacheEntry {
                ips: ips.clone(),
                expires_at: now + Duration::from_secs(ttl as u64),
            },
        );
        return Some(ips);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_dns_packet() {
        let query = build_dns_query("store.steampowered.com", 0x1234).unwrap();
        assert_eq!(&query[0..2], &[0x12, 0x34]);

        // Synthetic response echoing 1 answer: 23.15.142.182
        let mut resp = query.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 0x01; // ANCOUNT = 1
        resp.extend_from_slice(&[
            0xC0, 0x0C, // Name pointer to offset 12
            0x00, 0x01, // Type A
            0x00, 0x01, // Class IN
            0x00, 0x00, 0x00, 0x78, // TTL 120s
            0x00, 0x04, // RDLENGTH 4
            23, 15, 142, 182,
        ]);

        let (ips, ttl) = parse_dns_response(&resp, 0x1234).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(23, 15, 142, 182))]);
        assert_eq!(ttl, 120);
    }

    #[test]
    fn rejects_loopback_dns_poisoning() {
        let query = build_dns_query("store.steampowered.com", 0x4321).unwrap();
        let mut resp = query.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 0x01;
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 127, 0, 0, 1,
        ]);
        assert!(parse_dns_response(&resp, 0x4321).is_none());
    }
}
