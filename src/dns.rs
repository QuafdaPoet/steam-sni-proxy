use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};

type Answer = (Vec<IpAddr>, u32);
type Result<T> = std::result::Result<T, &'static str>;
const BAD: &str = "malformed DNS response";
const TC: &str = "truncated DNS response";
const NX: &str = "NXDOMAIN";
const EMPTY: &str = "no usable DNS records";
const LIMIT: Duration = Duration::from_secs(2);
type Cache = HashMap<String, (Instant, Vec<IpAddr>)>;
static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();

fn query(host: &str, id: u16, kind: u16) -> Vec<u8> {
    let mut b = id.to_be_bytes().to_vec();
    b.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.split('.') {
        b.push(label.len() as u8);
        b.extend(label.as_bytes())
    }
    b.push(0);
    b.extend(kind.to_be_bytes());
    b.extend([0, 1]);
    b
}
struct Packet<'a> {
    data: &'a [u8],
    pos: usize,
}
impl<'a> Packet<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let b = self.data.get(self.pos..self.pos + n).ok_or(BAD)?;
        self.pos += n;
        Ok(b)
    }
    fn word(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn name(&mut self) -> Result<String> {
        let mut p = Packet {
            data: self.data,
            pos: self.pos,
        };
        let mut end = None;
        let mut out = String::new();
        for _ in 0..128 {
            let at = p.pos;
            let len = p.take(1)?[0];
            match len {
                0 => {
                    self.pos = end.unwrap_or(p.pos);
                    return Ok(out.to_ascii_lowercase());
                }
                1..=63 => {
                    let label = p.take(len as usize)?;
                    if !label
                        .iter()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
                    {
                        return Err(BAD);
                    }
                    if !out.is_empty() {
                        out.push('.')
                    }
                    out.push_str(std::str::from_utf8(label).map_err(|_| BAD)?);
                    if out.len() > 253 {
                        return Err(BAD);
                    }
                }
                192..=255 => {
                    let offset = ((len as usize & 63) << 8) | p.take(1)?[0] as usize;
                    if offset < 12 || offset >= at {
                        return Err(BAD);
                    }
                    end.get_or_insert(p.pos);
                    p.pos = offset;
                }
                _ => return Err(BAD),
            }
        }
        Err(BAD)
    }
}
fn usable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !v.is_loopback()
                && !v.is_private()
                && !v.is_documentation()
                && !v.is_link_local()
                && !matches!(
                    v.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0 | 2, ..]
                        | [192, 88, 99, _]
                        | [198, 18 | 19, ..]
                )
        }
        IpAddr::V6(v) => {
            matches!(v.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}
fn parse(data: &[u8], id: u16, host: &str, kind: u16) -> Result<Answer> {
    let mut p = Packet { data, pos: 0 };
    if p.word()? != id {
        return Err(BAD);
    }
    let flags = p.word()?;
    if flags & 0xf840 != 0x8000 || p.word()? != 1 {
        return Err(BAD);
    }
    let count = p.word()? as usize;
    let extra = p.word()? as usize + p.word()? as usize;
    if p.name()? != host || p.word()? != kind || p.word()? != 1 {
        return Err(BAD);
    }
    if flags & 512 != 0 {
        return Err(TC);
    }
    match flags & 15 {
        0 => {}
        3 => return Err(NX),
        _ => return Err("DNS server error"),
    }
    let mut aliases = HashMap::new();
    let mut records = Vec::new();
    for i in 0..count + extra {
        let name = p.name()?;
        let ty = p.word()?;
        let class = p.word()?;
        let ttl = u32::from_be_bytes(p.take(4)?.try_into().unwrap());
        let len = p.word()? as usize;
        let start = p.pos;
        let bytes = p.take(len)?;
        if i >= count {
            continue;
        }
        if class != 1 {
            return Err(BAD);
        }
        if ty == 5 {
            let mut r = Packet { data, pos: start };
            let dest = r.name()?;
            if r.pos != p.pos || dest.is_empty() || aliases.insert(name, (dest, ttl)).is_some() {
                return Err(BAD);
            }
        } else if ty == kind {
            let addr = match (ty, len) {
                (1, 4) => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).unwrap())),
                (28, 16) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap())),
                _ => return Err(BAD),
            };
            records.push((name, addr, ttl));
        }
    }
    if p.pos != data.len() {
        return Err(BAD);
    }
    let mut owner = host;
    let mut ttl = 600;
    for _ in 0..16 {
        if let Some((next, t)) = aliases.get(owner) {
            owner = next;
            ttl = ttl.min(*t)
        } else {
            break;
        }
    }
    if aliases.contains_key(owner) {
        return Err(BAD);
    }
    let mut ips = vec![];
    for (n, ip, t) in records {
        if n == owner && usable(ip) {
            ttl = ttl.min(t);
            ips.push(ip)
        }
    }
    if ips.is_empty() {
        Err(EMPTY)
    } else {
        Ok((ips, ttl))
    }
}

async fn exchange(host: &str, kind: u16, server: SocketAddr) -> Result<Answer> {
    let mut random = [0; 2];
    if unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            random.as_mut_ptr(),
            2,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Err("DNS randomness unavailable");
    }
    let id = u16::from_be_bytes(random);
    let q = query(host, id, kind);
    let udp = "UDP DNS unavailable";
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|_| udp)?;
    sock.connect(server).await.map_err(|_| udp)?;
    sock.send(&q).await.map_err(|_| udp)?;
    let mut b = vec![0; 4096];
    let n = sock.recv(&mut b).await.map_err(|_| udp)?;
    match parse(&b[..n], id, host, kind) {
        Err(TC) => {
            let tcp = "TCP DNS unavailable";
            let mut s = TcpStream::connect(server).await.map_err(|_| tcp)?;
            s.write_u16(q.len() as u16).await.map_err(|_| tcp)?;
            s.write_all(&q).await.map_err(|_| tcp)?;
            let len = s.read_u16().await.map_err(|_| tcp)? as usize;
            if len > b.len() {
                return Err(TC);
            }
            s.read_exact(&mut b[..len]).await.map_err(|_| tcp)?;
            parse(&b[..len], id, host, kind)
        }
        result => result,
    }
}
async fn family(host: &str, kind: u16) -> Result<Answer> {
    let mut error = "DNS timeout";
    for ip in [[8, 8, 8, 8], [8, 8, 4, 4]] {
        match timeout(LIMIT, exchange(host, kind, (ip, 53).into())).await {
            Ok(result @ (Ok(_) | Err(NX))) => return result,
            Ok(Err(e)) => error = e,
            Err(_) => error = "DNS timeout",
        }
    }
    Err(error)
}
pub async fn resolve_via_google(host: &str) -> Result<Vec<IpAddr>> {
    let cache = CACHE.get_or_init(Default::default);
    let now = Instant::now();
    if let Some((expiry, ips)) = cache.lock().unwrap().get(host) {
        if *expiry > now {
            return Ok(ips.clone());
        }
    }
    let (a, b) = tokio::join!(family(host, 1), family(host, 28));
    let (ips, ttl) = match (a, b) {
        (Ok((mut a, t)), Ok((b, u))) => {
            a.extend(b);
            (a, t.min(u))
        }
        (Ok(v), _) | (_, Ok(v)) => v,
        (Err(EMPTY), Err(e)) | (Err(e), _) => return Err(e),
    };
    let mut map = cache.lock().unwrap();
    if map.len() >= 128 {
        map.retain(|_, e| e.0 > now);
        if map.len() >= 128 {
            map.clear()
        }
    }
    if ttl > 0 {
        map.insert(
            host.into(),
            (now + Duration::from_secs(ttl.into()), ips.clone()),
        );
    }
    Ok(ips)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn reply(mut q: Vec<u8>, kind: u8, data: &[u8]) -> Vec<u8> {
        q[2] = 129;
        q[7] = 1;
        q.extend([192, 12, 0, kind, 0, 1, 0, 0, 0, 9, 0, data.len() as u8]);
        q.extend(data);
        q
    }
    #[test]
    fn malformed_and_negative() {
        let mut b = reply(query("x.org", 7, 1), 1, &[8; 4]);
        assert_eq!(parse(&b, 7, "x.org", 1).unwrap().1, 9);
        for i in 0..b.len() {
            assert!(parse(&b[..i], 7, "x.org", 1).is_err())
        }
        assert!(parse(&b, 7, "y.org", 1).is_err());
        assert!(parse(&b, 8, "x.org", 1).is_err());
        b[2] |= 2;
        assert_eq!(parse(&b, 7, "x.org", 1), Err(TC));
        b[2] = 129;
        b[3] = 3;
        assert_eq!(parse(&b, 7, "x.org", 1), Err(NX));
        b[3] = 0;
        b[12] = 192;
        b[13] = 12;
        assert!(parse(&b, 7, "x.org", 1).is_err());
    }
    #[test]
    fn chained_ipv6() {
        let mut b = reply(query("x.org", 2, 28), 5, &[1, b'y', 192, 14]);
        b[7] = 3;
        b.extend([
            1, b'y', 192, 14, 0, 5, 0, 1, 0, 0, 0, 2, 0, 4, 1, b'z', 192, 14,
        ]);
        b.extend([1, b'z', 192, 14, 0, 28, 0, 1, 0, 0, 0, 50, 0, 16]);
        let ip: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        b.extend(ip.octets());
        assert_eq!(parse(&b, 2, "x.org", 28), Ok((vec![ip.into()], 2)));
        for s in [
            "::",
            "::1",
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "10.1.2.3",
            "169.254.1.1",
            "fc00::1",
            "fe80::1",
            "224.1.1.1",
            "0.0.0.0",
        ] {
            assert!(!usable(s.parse().unwrap()))
        }
    }
    #[tokio::test]
    async fn concurrent_and_timeout() {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap();
        let serve = async {
            for _ in 0..2 {
                let mut b = [0; 512];
                let (n, a) = s.recv_from(&mut b).await.unwrap();
                s.send_to(&reply(b[..n].to_vec(), 1, &[8; 4]), a)
                    .await
                    .unwrap();
            }
        };
        let (a, b, _) = tokio::join!(
            exchange("x.org", 1, addr),
            exchange("y.org", 1, addr),
            serve
        );
        assert!(a.is_ok() && b.is_ok());
        assert!(
            timeout(Duration::from_millis(20), exchange("x.org", 1, addr))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn truncated_reply_retries_with_framed_tcp() {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(addr).await.unwrap();
        let server = async {
            let mut buf = [0; 512];
            let (n, client) = udp.recv_from(&mut buf).await.unwrap();
            let query = buf[..n].to_vec();
            buf[2] |= 0x82;
            udp.send_to(&buf[..n], client).await.unwrap();
            let (mut stream, _) = tcp.accept().await.unwrap();
            assert_eq!(stream.read_u16().await.unwrap() as usize, n);
            stream.read_exact(&mut buf[..n]).await.unwrap();
            assert_eq!(&buf[..n], &query);
            let response = reply(query, 1, &[8; 4]);
            stream.write_u16(response.len() as u16).await.unwrap();
            stream.write_all(&response).await.unwrap();
        };
        timeout(LIMIT, async {
            let (answer, _) = tokio::join!(exchange("x.org", 1, addr), server);
            assert_eq!(answer.unwrap().0, [IpAddr::from([8; 4])]);
        })
        .await
        .unwrap();
    }
    #[test]
    fn unrelated_records_never_supply_the_address() {
        let mut b = query("x.org", 2, 1);
        b[2] = 129;
        b[7] = 1;
        b.extend([1, b'y', 192, 14, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 8, 8, 8, 8]);
        assert_eq!(parse(&b, 2, "x.org", 1), Err(EMPTY));
    }
}
