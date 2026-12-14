// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(not(target_os = "linux"))]
use std::net::UdpSocket;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6},
    str::FromStr,
};

use parking_lot::RwLock;
use socket2::{Domain, Protocol, Type};

use crate::{
    device::{AllowedIps, Error},
    noise::{Tunn, TunnResult},
};

#[derive(Default, Debug)]
pub struct Endpoint {
    pub addr: Option<SocketAddr>,
    pub conn: Option<socket2::Socket>,
}

pub struct Peer {
    /// The associated tunnel struct
    pub(crate) tunnel: Tunn,
    /// The index the tunnel uses
    index: u32,
    endpoint: RwLock<Endpoint>,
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
    let unspecified: SocketAddr = if addr.is_ipv4() {
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0).into()
    };
    let probe = UdpSocket::bind(unspecified)?;
    probe.connect(addr)?;
    let mut local = probe.local_addr()?;
    local.set_port(port);
    Ok(local)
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

    pub fn set_endpoint(&self, addr: SocketAddr) -> bool {
        // Hot path: the address rarely changes, so check under the read lock first.
        if self.endpoint.read().addr == Some(addr) {
            return false;
        }
        let mut endpoint = self.endpoint.write();
        if endpoint.addr == Some(addr) {
            false
        } else {
            // We only need to update the endpoint if it differs from the current one
            if let Some(conn) = endpoint.conn.take() {
                conn.shutdown(Shutdown::Both).unwrap();
            }

            endpoint.addr = Some(addr);
            true
        }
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
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::x25519::{PublicKey, StaticSecret};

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
        let tunnel = Tunn::new(
            StaticSecret::random(),
            PublicKey::from(&StaticSecret::random()),
            None,
            None,
            0,
            None,
        );
        let peer = Peer::new(tunnel, 0, Some(remote.local_addr().unwrap()), &[], None);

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
}
