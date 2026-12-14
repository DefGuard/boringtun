// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use std::{
    net::{IpAddr, Shutdown, SocketAddr},
    str::FromStr,
    time::{Duration, Instant},
};

use parking_lot::{Mutex, RwLock};
use socket2::{Domain, Protocol, Type};

use crate::{
    device::{AllowedIps, Error},
    noise::{Tunn, TunnResult},
};

/// How often a connected socket is checked against the route.
const ROUTE_CHECK_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default, Debug)]
pub struct Endpoint {
    pub addr: Option<SocketAddr>,
    pub conn: Option<socket2::Socket>,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        // Also ends the connected handler's event, which holds a clone of this socket.
        if let Some(conn) = &self.conn {
            let _ = conn.shutdown(Shutdown::Both);
        }
    }
}

pub struct Peer {
    /// The associated tunnel struct
    pub(crate) tunnel: Tunn,
    /// The index the tunnel uses
    index: u32,
    endpoint: RwLock<Endpoint>,
    route_checked: Mutex<Option<Instant>>,
    allowed_ips: AllowedIps<()>,
    preshared_key: Option<[u8; 32]>,
}

#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
pub struct AllowedIP {
    pub addr: IpAddr,
    pub cidr: u8,
}

impl FromStr for AllowedIP {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ip: Vec<&str> = s.split('/').collect();
        if ip.len() != 2 {
            return Err("Invalid IP format".to_owned());
        }

        let (addr, cidr) = (ip[0].parse::<IpAddr>(), ip[1].parse::<u8>());
        match (addr, cidr) {
            (Ok(addr @ IpAddr::V4(_)), Ok(cidr)) if cidr <= 32 => Ok(AllowedIP { addr, cidr }),
            (Ok(addr @ IpAddr::V6(_)), Ok(cidr)) if cidr <= 128 => Ok(AllowedIP { addr, cidr }),
            _ => Err("Invalid IP format".to_owned()),
        }
    }
}

/// Address for a socket connected to `addr` that shares the listen socket's `port`.
/// Linux allows a second wildcard bind with SO_REUSEADDR; looking up the route there would ignore
/// the fwmark and could pick the tunnel's own address.
#[cfg(target_os = "linux")]
fn local_bind_addr(addr: SocketAddr, port: u16) -> std::io::Result<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    Ok(if addr.is_ipv4() {
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into()
    } else {
        SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into()
    })
}

/// BSDs only let SO_REUSEADDR share the listen socket's port on a specific address, so use the
/// one the route to `addr` picks.
#[cfg(not(target_os = "linux"))]
fn local_bind_addr(addr: SocketAddr, port: u16) -> std::io::Result<SocketAddr> {
    // Link-local addresses need their scope id to bind.
    let mut local = route_source(addr, None)?;
    local.set_port(port);
    Ok(local)
}

/// Source address the route to `addr` picks now.
fn route_source(
    addr: SocketAddr,
    #[allow(unused)] fwmark: Option<u32>,
) -> std::io::Result<SocketAddr> {
    let probe = socket2::Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    if let Some(fwmark) = fwmark {
        probe.set_mark(fwmark)?;
    }
    // Connecting a UDP socket only selects the route; nothing is sent.
    probe.connect(&addr.into())?;
    probe
        .local_addr()?
        .as_socket()
        .ok_or_else(|| std::io::Error::other("not an inet socket"))
}

impl Peer {
    pub fn new(
        tunnel: Tunn,
        index: u32,
        endpoint: Option<SocketAddr>,
        allowed_ips: &[AllowedIP],
        preshared_key: Option<[u8; 32]>,
    ) -> Peer {
        Peer {
            tunnel,
            index,
            endpoint: RwLock::new(Endpoint {
                addr: endpoint,
                conn: None,
            }),
            route_checked: Mutex::new(None),
            allowed_ips: allowed_ips.iter().map(|ip| (ip, ())).collect(),
            preshared_key,
        }
    }

    pub fn update_timers<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        self.tunnel.update_timers(dst)
    }

    pub fn endpoint(&self) -> parking_lot::RwLockReadGuard<'_, Endpoint> {
        self.endpoint.read()
    }

    pub fn shutdown_endpoint(&self) {
        if let Some(conn) = self.endpoint.write().conn.take() {
            tracing::info!("Disconnecting from endpoint");
            conn.shutdown(Shutdown::Both).unwrap();
        }
    }

    /// Whether the route to `addr` no longer uses `conn`'s source, e.g. after an uplink change.
    fn is_conn_stale(&self, conn: &socket2::Socket, addr: SocketAddr, fwmark: Option<u32>) -> bool {
        // Not per packet: a peer may keep sending to an address the route doesn't pick.
        {
            let mut checked = self.route_checked.lock();
            if checked.is_some_and(|at| at.elapsed() < ROUTE_CHECK_INTERVAL) {
                return false;
            }
            *checked = Some(Instant::now());
        }
        let local = conn.local_addr().ok().and_then(|a| a.as_socket());
        route_source(addr, fwmark).is_ok_and(|mut source| {
            // Ports differ by design; ip and scope id must match.
            source.set_port(local.map_or(0, |l| l.port()));
            Some(source) != local
        })
    }

    /// Records where a valid listener packet came from; returns whether to connect a socket.
    pub fn set_endpoint(&self, addr: SocketAddr, fwmark: Option<u32>) -> bool {
        // Hot path: check under the read lock first.
        let stale = {
            let endpoint = self.endpoint.read();
            match &endpoint.conn {
                _ if endpoint.addr != Some(addr) => false,
                None => return true,
                // On an unchanged path the connected socket would have got this packet.
                Some(conn) if self.is_conn_stale(conn, addr, fwmark) => true,
                Some(_) => return false,
            }
        };
        let mut endpoint = self.endpoint.write();
        if !stale && endpoint.addr == Some(addr) {
            // Another thread recorded this address meanwhile.
            return endpoint.conn.is_none();
        }
        if let Some(conn) = endpoint.conn.take() {
            conn.shutdown(Shutdown::Both).unwrap();
        }
        endpoint.addr = Some(addr);
        true
    }

    pub fn connect_endpoint(
        &self,
        port: u16,
        #[allow(unused)] fwmark: Option<u32>,
    ) -> Result<(socket2::Socket, SocketAddr), Error> {
        let mut endpoint = self.endpoint.write();

        if endpoint.conn.is_some() {
            return Err(Error::Connect("Connected".to_owned()));
        }

        let addr = endpoint
            .addr
            .expect("Attempt to connect to undefined endpoint");

        let udp_conn =
            socket2::Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        udp_conn.set_reuse_address(true)?;
        // Before connecting: connect picks the route and source address using the mark.
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        if let Some(fwmark) = fwmark {
            udp_conn.set_mark(fwmark)?;
        }
        udp_conn.bind(&local_bind_addr(addr, port)?.into())?;
        udp_conn.connect(&addr.into())?;
        udp_conn.set_nonblocking(true)?;
        super::set_socket_buffers(&udp_conn);

        tracing::info!(
            message="Connected endpoint",
            port=port,
            endpoint=?endpoint.addr.unwrap()
        );

        endpoint.conn = Some(udp_conn.try_clone().unwrap());

        Ok((udp_conn, addr))
    }

    pub fn is_allowed_ip<I: Into<IpAddr>>(&self, addr: I) -> bool {
        self.allowed_ips.find(addr.into()).is_some()
    }

    pub fn allowed_ips(&self) -> impl Iterator<Item = (IpAddr, u8)> + '_ {
        self.allowed_ips.iter().map(|((), ip, cidr)| (ip, cidr))
    }

    pub fn time_since_last_handshake(&self) -> Option<std::time::Duration> {
        self.tunnel.time_since_last_handshake()
    }

    pub fn last_handshake_time(&self) -> Option<std::time::Duration> {
        self.tunnel.last_handshake_time()
    }

    pub fn persistent_keepalive(&self) -> Option<u16> {
        self.tunnel.persistent_keepalive()
    }

    pub fn preshared_key(&self) -> Option<&[u8; 32]> {
        self.preshared_key.as_ref()
    }

    pub fn index(&self) -> u32 {
        self.index
    }
}

#[cfg(test)]
pub(super) fn test_peer(index: u32, endpoint: Option<SocketAddr>) -> Peer {
    use crate::x25519::{PublicKey, StaticSecret};

    let tunnel = Tunn::new(
        StaticSecret::random(),
        PublicKey::from(&StaticSecret::random()),
        None,
        None,
        index,
        None,
    );
    Peer::new(tunnel, index, endpoint, &[], None)
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddrV4, UdpSocket},
        time::Duration,
    };

    use super::*;

    #[test]
    fn connected_socket_shares_listen_port() {
        let listen = socket2::Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        listen.set_reuse_address(true).unwrap();
        listen
            .bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())
            .unwrap();
        let port = listen.local_addr().unwrap().as_socket().unwrap().port();

        let remote = UdpSocket::bind("127.0.0.1:0").unwrap();
        remote
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let peer = test_peer(0, Some(remote.local_addr().unwrap()));

        let (conn, connected) = peer.connect_endpoint(port, None).unwrap();
        assert_eq!(connected, remote.local_addr().unwrap());

        // Traffic from the endpoint reaches the connected socket, and replies leave the listen port.
        conn.set_nonblocking(false).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        remote.send_to(b"ping", ("127.0.0.1", port)).unwrap();
        let mut buf = [std::mem::MaybeUninit::new(0u8); 8];
        assert_eq!(conn.recv(&mut buf).unwrap(), 4);
        conn.send(b"pong").unwrap();
        let mut reply = [0u8; 8];
        let (n, from) = remote.recv_from(&mut reply).unwrap();
        assert_eq!((&reply[..n], from.port()), (&b"pong"[..], port));
    }

    #[test]
    fn conn_on_old_local_path_is_replaced() {
        // Linux routes all of 127/8 locally; elsewhere use the address of the default route.
        #[cfg(target_os = "linux")]
        let old_source = IpAddr::from([127, 0, 0, 2]);
        #[cfg(not(target_os = "linux"))]
        let Ok(old_source) = route_source("192.0.2.1:9".parse().unwrap(), None).map(|a| a.ip())
        else {
            eprintln!("skipped: no default route to borrow a second local address from");
            return;
        };

        let remote: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let peer = test_peer(0, Some(remote));
        peer.connect_endpoint(0, None).unwrap();
        assert!(!peer.set_endpoint(remote, None));

        // Same remote address, but the socket still uses a source the route no longer picks.
        let old = socket2::Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        old.bind(&SocketAddr::new(old_source, 0).into()).unwrap();
        old.connect(&remote.into()).unwrap();
        peer.endpoint.write().conn = Some(old);
        *peer.route_checked.lock() = None;

        assert!(peer.set_endpoint(remote, None));
        assert!(peer.endpoint().conn.is_none());
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn link_local_bind_keeps_scope() {
        use std::net::{Ipv6Addr, SocketAddrV6};

        // Any interface with a link-local address will do.
        let Some(remote) = (1..64)
            .map(|scope| SocketAddrV6::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), 9, 0, scope))
            .find(|remote| route_source((*remote).into(), None).is_ok())
        else {
            eprintln!("skipped: no interface with a link-local address");
            return;
        };

        let SocketAddr::V6(local) = local_bind_addr(remote.into(), 0).unwrap() else {
            panic!("IPv6 peer got a non-IPv6 bind address");
        };
        assert_eq!(local.scope_id(), remote.scope_id());
        test_peer(0, Some(remote.into()))
            .connect_endpoint(0, None)
            .unwrap();
    }
}
