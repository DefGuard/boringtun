// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

pub mod allowed_ips;
pub mod api;
mod dev_lock;
pub mod drop_privileges;
#[cfg(test)]
mod integration_tests;
pub mod peer;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "freebsd",
    target_os = "netbsd"
))]
#[path = "kqueue.rs"]
pub mod poll;

#[cfg(target_os = "linux")]
#[path = "epoll.rs"]
pub mod poll;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
#[path = "tun_darwin.rs"]
pub mod tun;

#[cfg(target_os = "linux")]
#[path = "tun_linux.rs"]
pub mod tun;

#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
#[path = "tun_bsd.rs"]
pub mod tun;

use std::{
    collections::HashMap,
    io,
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::unix::io::AsRawFd,
    sync::{
        Arc, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use allowed_ips::AllowedIps;
use parking_lot::{RwLock, RwLockWriteGuard};
use peer::{AllowedIP, Peer};
use poll::{EventPoll, EventRef, WaitResult};
use ring::rand::{SystemRandom, generate};
use socket2::{Domain, Protocol, Type};
use tun::TunSocket;

use crate::{
    noise::{
        DATA_OVERHEAD_SZ, Packet, PacketData, Tunn, TunnResult, errors::WireGuardError,
        handshake::parse_handshake_anon, rate_limiter::RateLimiter,
    },
    x25519,
};

use dev_lock::{Lock, LockReadGuard};

const HANDSHAKE_RATE_LIMIT: u64 = 100; // The number of handshakes per second we can tolerate before using cookies

const MAX_UDP_SIZE: usize = (1 << 16) - 1;
const MAX_ITR: usize = 100; // Number of packets to handle per handler call
const PEER_TIMER_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    IoError(#[from] io::Error),
    #[error("{0}")]
    Socket(io::Error),
    #[error("{0}")]
    Bind(String),
    #[error("{0}")]
    FCntl(io::Error),
    #[error("{0}")]
    EventQueue(io::Error),
    #[error("{0}")]
    IOCtl(io::Error),
    #[error("{0}")]
    Connect(String),
    #[error("{0}")]
    SetSockOpt(String),
    #[error("Invalid tunnel name")]
    InvalidTunnelName,
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    #[error("{0}")]
    GetSockOpt(io::Error),
    #[error("{0}")]
    GetSockName(String),
    #[cfg(target_os = "linux")]
    #[error("{0}")]
    Timer(io::Error),
    #[error("iface read: {0}")]
    IfaceRead(io::Error),
    #[error("{0}")]
    DropPrivileges(String),
    #[error("API socket error: {0}")]
    ApiSocket(io::Error),
}

// What the event loop should do after a handler returns
enum Action {
    Continue, // Continue the loop
    Yield,    // Yield the read lock and acquire it again
    Exit,     // Stop the loop
}

// Event handler function
type Handler = Box<dyn Fn(&mut LockReadGuard<Device>, &mut ThreadData) -> Action + Send + Sync>;

pub struct DeviceHandle {
    device: Arc<Lock<Device>>, // The interface this handle owns
    threads: Vec<JoinHandle<()>>,
}

#[derive(Debug, Clone, Copy)]
pub struct DeviceConfig {
    pub n_threads: usize,
    pub use_connected_socket: bool,
    #[cfg(target_os = "linux")]
    pub use_multi_queue: bool,
    #[cfg(target_os = "linux")]
    pub uapi_fd: i32,
}

impl Default for DeviceConfig {
    fn default() -> Self {
        DeviceConfig {
            n_threads: 4,
            use_connected_socket: true,
            #[cfg(target_os = "linux")]
            use_multi_queue: true,
            #[cfg(target_os = "linux")]
            uapi_fd: -1,
        }
    }
}

pub struct Device {
    key_pair: Option<(x25519::StaticSecret, x25519::PublicKey)>,
    queue: Arc<EventPoll<Handler>>,

    listen_port: u16,
    fwmark: Option<u32>,

    iface: Arc<TunSocket>,
    udp4: Option<socket2::Socket>,
    udp6: Option<socket2::Socket>,

    yield_notice: Option<EventRef>,
    exit_notice: Option<EventRef>,

    peers: HashMap<x25519::PublicKey, Arc<RwLock<Peer>>>,
    peers_by_ip: AllowedIps<Arc<RwLock<Peer>>>,
    peers_by_idx: HashMap<u32, Arc<RwLock<Peer>>>,
    next_index: IndexLfsr,

    config: DeviceConfig,

    cleanup_paths: Vec<String>,

    mtu: AtomicUsize,

    rate_limiter: Option<Arc<RateLimiter>>,

    #[cfg(target_os = "linux")]
    uapi_fd: i32,
}

struct ThreadData {
    iface: Arc<TunSocket>,
    src_buf: [u8; MAX_UDP_SIZE],
    dst_buf: [u8; MAX_UDP_SIZE],
}

impl DeviceHandle {
    pub fn new(name: &str, config: DeviceConfig) -> Result<DeviceHandle, Error> {
        let n_threads = config.n_threads;
        let mut wg_interface = Device::new(name, config)?;
        wg_interface.open_listen_socket(0)?; // Start listening on a random port

        let interface_lock = Arc::new(Lock::new(wg_interface));

        let mut threads = Vec::new();

        for i in 0..n_threads {
            threads.push({
                let dev = Arc::clone(&interface_lock);
                thread::spawn(move || DeviceHandle::event_loop(i, &dev))
            });
        }

        Ok(DeviceHandle {
            device: interface_lock,
            threads,
        })
    }

    pub fn wait(&mut self) {
        while let Some(thread) = self.threads.pop() {
            thread.join().unwrap();
        }
    }

    pub fn clean(&mut self) {
        for path in &self.device.read().cleanup_paths {
            // attempt to remove any file we created in the work dir
            let _ = std::fs::remove_file(path);
        }
    }

    fn event_loop(_i: usize, device: &Lock<Device>) {
        #[cfg(target_os = "linux")]
        let mut thread_local = ThreadData {
            src_buf: [0u8; MAX_UDP_SIZE],
            dst_buf: [0u8; MAX_UDP_SIZE],
            iface: {
                let device_read = device.read();
                if _i == 0 || !device_read.config.use_multi_queue {
                    // For the first thread use the original iface
                    Arc::clone(&device_read.iface)
                } else {
                    // For for the rest create a new iface queue
                    let iface_local = Arc::new(
                        TunSocket::new(&device_read.iface.name().unwrap())
                            .unwrap()
                            .set_non_blocking()
                            .unwrap(),
                    );

                    device_read
                        .register_iface_handler(Arc::clone(&iface_local))
                        .ok();

                    iface_local
                }
            },
        };

        #[cfg(not(target_os = "linux"))]
        let mut thread_local = ThreadData {
            src_buf: [0u8; MAX_UDP_SIZE],
            dst_buf: [0u8; MAX_UDP_SIZE],
            iface: Arc::clone(&device.read().iface),
        };

        #[cfg(not(target_os = "linux"))]
        let uapi_fd = -1;
        #[cfg(target_os = "linux")]
        let uapi_fd = device.read().uapi_fd;

        loop {
            // The event loop keeps a read lock on the device, because we assume write access is rarely needed
            let mut device_lock = device.read();
            let queue = Arc::clone(&device_lock.queue);

            let mut prev = None;
            loop {
                match queue.wait(prev.take()) {
                    WaitResult::Ok(handler) => {
                        let action = (*handler)(&mut device_lock, &mut thread_local);
                        match action {
                            Action::Continue => prev = Some(handler),
                            // Dropping the guard re-enables its event before the writer runs.
                            Action::Yield => break,
                            Action::Exit => {
                                device_lock.trigger_exit();
                                return;
                            }
                        }
                    }
                    WaitResult::EoF(handler) => {
                        if uapi_fd >= 0 && uapi_fd == handler.fd() {
                            device_lock.trigger_exit();
                            return;
                        }
                        handler.cancel();
                    }
                    WaitResult::Error(e) => tracing::error!(message = "Poll error", error = ?e),
                }
            }
        }
    }
}

impl Drop for DeviceHandle {
    fn drop(&mut self) {
        self.device.read().trigger_exit();
        self.clean();
    }
}

impl Device {
    fn next_index(&mut self) -> u32 {
        self.next_index.next()
    }

    fn remove_peer(&mut self, pub_key: &x25519::PublicKey) {
        if let Some(peer) = self.peers.remove(pub_key) {
            // Found a peer to remove, now purge all references to it:
            {
                let p = peer.read();
                p.shutdown_endpoint(); // close open udp socket and free the closure
                self.peers_by_idx.remove(&p.index());
            }
            self.peers_by_ip
                .remove(&|p: &Arc<RwLock<Peer>>| Arc::ptr_eq(&peer, p));

            tracing::info!("Peer removed");
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn update_peer(
        &mut self,
        pub_key: x25519::PublicKey,
        remove: bool,
        _replace_ips: bool,
        endpoint: Option<SocketAddr>,
        allowed_ips: &[AllowedIP],
        keepalive: Option<u16>,
        preshared_key: Option<[u8; 32]>,
    ) {
        if remove {
            // Completely remove a peer
            self.remove_peer(&pub_key);
            return;
        }

        // Update an existing peer
        // We already have a peer, we need to merge the existing config into the newly created one
        assert!(
            !self.peers.contains_key(&pub_key),
            "Modifying existing peers is not yet supported. Remove and add again instead."
        );

        let next_index = self.next_index();
        let Some(device_key_pair) = self.key_pair.as_ref() else {
            tracing::error!("Private key must be set first");
            return;
        };

        let tunn = Tunn::new(
            device_key_pair.0.clone(),
            pub_key,
            preshared_key,
            keepalive,
            next_index,
            None,
        );

        let peer = Peer::new(tunn, next_index, endpoint, allowed_ips, preshared_key);

        let peer = Arc::new(RwLock::new(peer));
        self.peers.insert(pub_key, Arc::clone(&peer));
        self.peers_by_idx.insert(next_index, Arc::clone(&peer));

        for AllowedIP { addr, cidr } in allowed_ips {
            self.peers_by_ip
                .insert(*addr, (*cidr).into(), Arc::clone(&peer));
        }

        tracing::info!("Peer added");
    }

    pub fn new(name: &str, config: DeviceConfig) -> Result<Device, Error> {
        let poll = EventPoll::<Handler>::new()?;

        // Create a tunnel device
        let iface = Arc::new(TunSocket::new(name)?.set_non_blocking()?);
        let mtu = iface.mtu()?;

        #[cfg(not(target_os = "linux"))]
        let uapi_fd = -1;
        #[cfg(target_os = "linux")]
        let uapi_fd = config.uapi_fd;

        let mut device = Device {
            queue: Arc::new(poll),
            iface,
            config,
            exit_notice: Option::default(),
            yield_notice: Option::default(),
            fwmark: Option::default(),
            key_pair: Option::default(),
            listen_port: Default::default(),
            next_index: IndexLfsr::default(),
            peers: HashMap::default(),
            peers_by_idx: HashMap::default(),
            peers_by_ip: AllowedIps::new(),
            udp4: Option::default(),
            udp6: Option::default(),
            cleanup_paths: Vec::default(),
            mtu: AtomicUsize::new(mtu),
            rate_limiter: None,
            #[cfg(target_os = "linux")]
            uapi_fd,
        };

        if uapi_fd >= 0 {
            device.register_api_fd(uapi_fd)?;
        } else {
            device.register_api_handler()?;
        }
        device.register_iface_handler(Arc::clone(&device.iface))?;
        device.register_notifiers()?;
        device.register_timers()?;

        #[cfg(target_os = "macos")]
        {
            // Only for macOS write the actual socket name into WG_TUN_NAME_FILE
            if let Ok(name_file) = std::env::var("WG_TUN_NAME_FILE")
                && name == "utun"
            {
                std::fs::write(&name_file, device.iface.name().unwrap().as_bytes()).unwrap();
                device.cleanup_paths.push(name_file);
            }
        }

        Ok(device)
    }

    fn open_listen_socket(&mut self, mut port: u16) -> Result<(), Error> {
        // Binds the network facing interfaces
        // First close any existing open socket, and remove them from the event loop
        if let Some(s) = self.udp4.take() {
            unsafe {
                // This is safe because the event loop is not running yet
                self.queue.clear_event_by_fd(s.as_raw_fd());
            }
        }

        if let Some(s) = self.udp6.take() {
            unsafe { self.queue.clear_event_by_fd(s.as_raw_fd()) };
        }

        self.shutdown_endpoints();

        // Then open new sockets and bind to the port
        let udp_sock4 = socket2::Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        udp_sock4.set_reuse_address(true)?;
        udp_sock4.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
        udp_sock4.set_nonblocking(true)?;
        set_socket_buffers(&udp_sock4);

        if port == 0 {
            // Random port was assigned
            port = udp_sock4.local_addr()?.as_socket().unwrap().port();
        }

        let udp_sock6 = socket2::Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        udp_sock6.set_reuse_address(true)?;
        udp_sock6.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into())?;
        udp_sock6.set_nonblocking(true)?;
        set_socket_buffers(&udp_sock6);

        self.register_udp_handler(udp_sock4.try_clone().unwrap())?;
        self.register_udp_handler(udp_sock6.try_clone().unwrap())?;
        self.udp4 = Some(udp_sock4);
        self.udp6 = Some(udp_sock6);

        self.listen_port = port;

        Ok(())
    }

    fn set_key(&mut self, private_key: &x25519::StaticSecret) {
        let public_key = x25519::PublicKey::from(private_key);
        let key_pair = Some((private_key.clone(), public_key));

        // x25519 (rightly) doesn't let us expose secret keys for comparison.
        // If the public keys are the same, then the private keys are the same.
        if Some(&public_key) == self.key_pair.as_ref().map(|p| &p.1) {
            return;
        }

        let rate_limiter = Arc::new(RateLimiter::new(&public_key, HANDSHAKE_RATE_LIMIT));

        for peer in self.peers.values_mut() {
            peer.write().tunnel.set_static_private(
                private_key.clone(),
                public_key,
                Some(Arc::clone(&rate_limiter)),
            );
        }

        self.key_pair = key_pair;
        self.rate_limiter = Some(rate_limiter);
    }

    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    fn set_fwmark(&mut self, mark: u32) -> Result<(), Error> {
        self.fwmark = Some(mark);

        // First set fwmark on listeners
        if let Some(ref sock) = self.udp4 {
            sock.set_mark(mark)?;
        }

        if let Some(ref sock) = self.udp6 {
            sock.set_mark(mark)?;
        }

        // Connected sockets fixed their route at connect; the next packet reconnects them.
        self.shutdown_endpoints();

        Ok(())
    }

    fn shutdown_endpoints(&self) {
        for peer in self.peers.values() {
            peer.read().shutdown_endpoint();
        }
    }

    fn clear_peers(&mut self) {
        // In case something still holds a removed peer.
        self.shutdown_endpoints();
        self.peers.clear();
        self.peers_by_idx.clear();
        self.peers_by_ip.clear();
    }

    fn register_notifiers(&mut self) -> Result<(), Error> {
        let yield_ev = self
            .queue
            // The notification event handler simply returns Action::Yield
            .new_notifier(Box::new(|_, _| Action::Yield))?;
        self.yield_notice = Some(yield_ev);

        let exit_ev = self
            .queue
            // The exit event handler simply returns Action::Exit
            .new_notifier(Box::new(|_, _| Action::Exit))?;
        self.exit_notice = Some(exit_ev);
        Ok(())
    }

    fn register_timers(&self) -> Result<(), Error> {
        self.queue.new_periodic_event(
            // Reset the rate limiter every second give or take
            Box::new(|d, _| {
                if let Some(r) = d.rate_limiter.as_ref() {
                    r.reset_count();
                }
                Action::Continue
            }),
            Duration::from_secs(1),
        )?;

        self.queue.new_periodic_event(
            // Execute the timed function of every peer in the list
            Box::new(|d, t| {
                let peer_map = &d.peers;

                let (Some(udp4), Some(udp6)) = (d.udp4.as_ref(), d.udp6.as_ref()) else {
                    return Action::Continue;
                };

                // Go over each peer and invoke the timer function
                for peer in peer_map.values() {
                    let mut p = peer.write();
                    let Some(endpoint_addr) = p.endpoint().addr else {
                        continue;
                    };

                    match p.update_timers(&mut t.dst_buf[..]) {
                        TunnResult::Done => {}
                        TunnResult::Err(WireGuardError::ConnectionExpired) => {
                            p.shutdown_endpoint(); // close open udp socket
                        }
                        TunnResult::Err(e) => tracing::error!(message = "Timer error", error = ?e),
                        TunnResult::WriteToNetwork(packet) => {
                            match endpoint_addr {
                                SocketAddr::V4(_) => {
                                    udp4.send_to(packet, &endpoint_addr.into()).ok()
                                }
                                SocketAddr::V6(_) => {
                                    udp6.send_to(packet, &endpoint_addr.into()).ok()
                                }
                            };
                        }
                        _ => panic!("Unexpected result from update_timers"),
                    }
                }
                Action::Continue
            }),
            // This used to be 250ms.
            // Peer timers in `noise::timers` are tracked at second-level granularity,
            // so scanning all peers four times per second just adds lock traffic.
            PEER_TIMER_INTERVAL,
        )?;
        Ok(())
    }

    pub(crate) fn trigger_yield(&self) {
        self.queue
            .trigger_notification(self.yield_notice.as_ref().unwrap());
    }

    pub(crate) fn trigger_exit(&self) {
        self.queue
            .trigger_notification(self.exit_notice.as_ref().unwrap());
    }

    pub(crate) fn cancel_yield(&self) {
        self.queue
            .stop_notification(self.yield_notice.as_ref().unwrap());
    }

    fn register_udp_handler(&self, udp: socket2::Socket) -> Result<(), Error> {
        self.queue.new_event(
            udp.as_raw_fd(),
            Box::new(move |d, t| {
                // Handler that handles anonymous packets over UDP
                let mut iter = MAX_ITR;
                let (private_key, public_key) = d.key_pair.as_ref().expect("Key not set");

                let rate_limiter = d.rate_limiter.as_ref().unwrap();

                // Loop while we have packets on the anonymous connection

                // Safety: the `recv_from` implementation promises not to write uninitialised
                // bytes to the buffer, so this casting is safe.
                let src_buf = unsafe { &mut *(&raw mut t.src_buf[..] as *mut [MaybeUninit<u8>]) };
                while let Ok((packet_len, addr)) = udp.recv_from(src_buf) {
                    let packet = &t.src_buf[..packet_len];
                    // The rate limiter initially checks mac1 and mac2, and optionally asks to send a cookie
                    let parsed_packet = match rate_limiter.verify_packet(
                        Some(addr.as_socket().unwrap().ip()),
                        packet,
                        &mut t.dst_buf,
                    ) {
                        Ok(packet) => packet,
                        Err(TunnResult::WriteToNetwork(cookie)) => {
                            let _: Result<_, _> = udp.send_to(cookie, &addr);
                            continue;
                        }
                        Err(_) => continue,
                    };

                    let peer = match &parsed_packet {
                        Packet::HandshakeInit(p) => {
                            parse_handshake_anon(private_key, public_key, p)
                                .ok()
                                .and_then(|hh| {
                                    d.peers.get(&x25519::PublicKey::from(hh.peer_static_public))
                                })
                        }
                        Packet::HandshakeResponse(p) => d.peers_by_idx.get(&(p.receiver_idx >> 8)),
                        Packet::PacketCookieReply(p) => d.peers_by_idx.get(&(p.receiver_idx >> 8)),
                        Packet::PacketData(p) => d.peers_by_idx.get(&(p.receiver_idx >> 8)),
                    };

                    let Some(peer) = peer else { continue };

                    let result = match parsed_packet {
                        Packet::PacketData(PacketData {
                            receiver_idx,
                            counter,
                            ..
                        }) => decapsulate_data(
                            peer,
                            receiver_idx,
                            counter,
                            &mut t.src_buf[..packet_len],
                        ),
                        packet => handle_verified_packet(peer, packet, &mut t.dst_buf),
                    };
                    match result {
                        TunnResult::Done => {}
                        TunnResult::Err(_) => continue,
                        TunnResult::WriteToNetwork(packet) => {
                            let _: Result<_, _> = udp.send_to(packet, &addr);
                            flush_queue(peer, &mut t.dst_buf[..], |packet| {
                                let _: Result<_, _> = udp.send_to(packet, &addr);
                            });
                        }
                        TunnResult::WriteToTunnelV4(packet, _) => {
                            let _ = t.iface.write4(packet);
                        }
                        TunnResult::WriteToTunnelV6(packet, _) => {
                            let _ = t.iface.write6(packet);
                        }
                    }

                    // This packet was OK, that means we want to create a connected socket for this peer
                    let p = peer.read();
                    // Record the endpoint even when connected sockets are off.
                    let connect = p.set_endpoint(addr.as_socket().unwrap(), d.fwmark);
                    // The endpoint may change concurrently; trust the connected address.
                    if d.config.use_connected_socket
                        && connect
                        && let Ok((sock, connected)) = p.connect_endpoint(d.listen_port, d.fwmark)
                    {
                        d.register_conn_handler(Arc::downgrade(peer), sock, connected.ip())
                            .unwrap();
                    }

                    iter -= 1;
                    if iter == 0 {
                        break;
                    }
                }
                Action::Continue
            }),
        )?;
        Ok(())
    }

    fn register_conn_handler(
        &self,
        peer: Weak<RwLock<Peer>>,
        udp: socket2::Socket,
        peer_addr: IpAddr,
    ) -> Result<(), Error> {
        self.queue.new_event(
            udp.as_raw_fd(),
            Box::new(move |_, t| {
                // The conn_handler handles packet received from a connected UDP socket, associated
                // with a known peer, this saves us the hustle of finding the right peer. If another
                // peer gets the same ip, it will be ignored until the socket does not expire.
                // Dropping a removed peer shuts this socket down, ending the event.
                let Some(peer) = peer.upgrade() else {
                    return Action::Continue;
                };
                let iface = &t.iface;
                let mut iter = MAX_ITR;

                // Safety: the `recv_from` implementation promises not to write uninitialised
                // bytes to the buffer, so this casting is safe.
                let src_buf = unsafe { &mut *(&raw mut t.src_buf[..] as *mut [MaybeUninit<u8>]) };

                while let Ok(read_bytes) = udp.recv(src_buf) {
                    match decapsulate_datagram(
                        &peer,
                        peer_addr,
                        &mut t.src_buf[..read_bytes],
                        &mut t.dst_buf,
                    ) {
                        TunnResult::Done => {}
                        TunnResult::Err(e) => {
                            tracing::debug!(message = "Decapsulate error", error = ?e);
                        }
                        TunnResult::WriteToNetwork(packet) => {
                            let _: Result<_, _> = udp.send(packet);
                            flush_queue(&peer, &mut t.dst_buf[..], |packet| {
                                let _: Result<_, _> = udp.send(packet);
                            });
                        }
                        TunnResult::WriteToTunnelV4(packet, _) => {
                            let _ = iface.write4(packet);
                        }
                        TunnResult::WriteToTunnelV6(packet, _) => {
                            let _ = iface.write6(packet);
                        }
                    }

                    iter -= 1;
                    if iter == 0 {
                        break;
                    }
                }
                Action::Continue
            }),
        )?;
        Ok(())
    }

    fn register_iface_handler(&self, iface: Arc<TunSocket>) -> Result<(), Error> {
        self.queue.new_event(
            iface.as_raw_fd(),
            Box::new(move |d, t| {
                // The iface_handler handles packets received from the WireGuard virtual network
                // interface. The flow is as follows:
                // * Read a packet
                // * Determine peer based on packet destination ip
                // * Encapsulate the packet for the given peer
                // * Send encapsulated packet to the peer's endpoint
                let mtu = d
                    .mtu
                    .load(Ordering::Relaxed)
                    .min(MAX_UDP_SIZE - DATA_OVERHEAD_SZ);

                let udp4 = d.udp4.as_ref().expect("Not connected");
                let udp6 = d.udp6.as_ref().expect("Not connected");

                let peers = &d.peers_by_ip;
                for _ in 0..MAX_ITR {
                    // Read past the header space so the packet can be encrypted where it lies.
                    let src = match iface.read(&mut t.src_buf[Tunn::payload_range(mtu)]) {
                        Ok(src) => src,
                        Err(Error::IfaceRead(e)) => {
                            let ek = e.kind();
                            if ek == io::ErrorKind::Interrupted || ek == io::ErrorKind::WouldBlock {
                                break;
                            }
                            eprintln!("Fatal read error on tun interface: {e:?}");
                            return Action::Exit;
                        }
                        Err(e) => {
                            eprintln!("Unexpected error on tun interface: {e:?}");
                            return Action::Exit;
                        }
                    };

                    let len = src.len();
                    let Some(dst_addr) = Tunn::dst_address(src) else {
                        continue;
                    };

                    let Some(peer_lock) = peers.find(dst_addr) else {
                        continue;
                    };

                    let mut peer = peer_lock.read();
                    let result = if let Some(packet) =
                        peer.tunnel.encapsulate_in_place(&mut t.src_buf, len)
                    {
                        TunnResult::WriteToNetwork(packet)
                    } else {
                        // Queueing and handshaking need the write lock.
                        drop(peer);
                        let mut writer = peer_lock.write();
                        let src = &t.src_buf[Tunn::payload_range(len)];
                        let result = writer.tunnel.encapsulate(src, &mut t.dst_buf);
                        peer = RwLockWriteGuard::downgrade(writer);
                        result
                    };

                    match result {
                        TunnResult::Done => {}
                        TunnResult::Err(e) => {
                            tracing::error!(message = "Encapsulate error", error = ?e);
                        }
                        TunnResult::WriteToNetwork(packet) => {
                            let endpoint = peer.endpoint();
                            if let Some(conn) = endpoint.conn.as_ref() {
                                // Prefer to send using the connected socket
                                let _: Result<_, _> = conn.send(packet);
                            } else if let Some(addr @ SocketAddr::V4(_)) = endpoint.addr {
                                let _: Result<_, _> = udp4.send_to(packet, &addr.into());
                            } else if let Some(addr @ SocketAddr::V6(_)) = endpoint.addr {
                                let _: Result<_, _> = udp6.send_to(packet, &addr.into());
                            } else {
                                tracing::error!("No endpoint");
                            }
                        }
                        _ => panic!("Unexpected result from encapsulate"),
                    }
                }
                Action::Continue
            }),
        )?;
        Ok(())
    }
}

/// Same as wireguard-go; large buffers absorb bursts while one thread drains the socket.
const SOCKET_BUFFER_SIZE: usize = 7 << 20;

/// Best effort: raises the socket's buffers as far as the system allows.
pub(crate) fn set_socket_buffers(sock: &socket2::Socket) {
    #[cfg(target_os = "linux")]
    let (rcv_force, snd_force) = (Some(libc::SO_RCVBUFFORCE), Some(libc::SO_SNDBUFFORCE));
    #[cfg(not(target_os = "linux"))]
    let (rcv_force, snd_force) = (None, None);

    raise_socket_buffer(sock, rcv_force, |size| sock.set_recv_buffer_size(size));
    raise_socket_buffer(sock, snd_force, |size| sock.set_send_buffer_size(size));
}

fn raise_socket_buffer(
    sock: &socket2::Socket,
    force_opt: Option<libc::c_int>,
    set: impl Fn(usize) -> io::Result<()>,
) {
    // Root may exceed net.core.{r,w}mem_max, which otherwise silently caps the size.
    if let Some(opt) = force_opt {
        let size = SOCKET_BUFFER_SIZE as libc::c_int;
        let ret = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                (&raw const size).cast(),
                std::mem::size_of_val(&size) as libc::socklen_t,
            )
        };
        if ret == 0 {
            return;
        }
    }
    // macOS rejects sizes above kern.ipc.maxsockbuf instead of capping them, so halve until accepted.
    let mut size = SOCKET_BUFFER_SIZE;
    while set(size).is_err() && size > 1 << 16 {
        size /= 2;
    }
}

/// Drops packets from IPs the peer isn't allowed to use.
fn filter_allowed_ips<'a>(peer: &Peer, result: TunnResult<'a>) -> TunnResult<'a> {
    match result {
        TunnResult::WriteToTunnelV4(_, addr) if !peer.is_allowed_ip(addr) => TunnResult::Done,
        TunnResult::WriteToTunnelV6(_, addr) if !peer.is_allowed_ip(addr) => TunnResult::Done,
        result => result,
    }
}

/// Decrypts a data packet in its receive buffer.
/// Takes only the read lock, so threads decrypt in parallel.
fn decapsulate_data<'a>(
    peer: &RwLock<Peer>,
    receiver_idx: u32,
    counter: u64,
    datagram: &'a mut [u8],
) -> TunnResult<'a> {
    let p = peer.read();
    let result = p
        .tunnel
        .decapsulate_data_in_place(receiver_idx, counter, datagram);
    filter_allowed_ips(&p, result)
}

/// Handles a handshake or cookie packet that passed the rate limiter.
fn handle_verified_packet<'a>(
    peer: &RwLock<Peer>,
    packet: Packet<'_>,
    dst: &'a mut [u8],
) -> TunnResult<'a> {
    let mut p = peer.write();
    let result = p.tunnel.handle_verified_packet(packet, dst);
    filter_allowed_ips(&p, result)
}

/// Decapsulates a datagram from a peer's connected socket.
fn decapsulate_datagram<'a>(
    peer: &RwLock<Peer>,
    src_addr: IpAddr,
    datagram: &'a mut [u8],
    dst: &'a mut [u8],
) -> TunnResult<'a> {
    match Tunn::parse_incoming_packet(datagram) {
        // The rate limiter only checks handshakes.
        Ok(Packet::PacketData(PacketData {
            receiver_idx,
            counter,
            ..
        })) => decapsulate_data(peer, receiver_idx, counter, datagram),
        Ok(_) => {
            let mut p = peer.write();
            let result = p.tunnel.decapsulate(Some(src_addr), datagram, dst);
            filter_allowed_ips(&p, result)
        }
        Err(e) => TunnResult::Err(e),
    }
}

/// Sends packets queued during the handshake.
fn flush_queue(peer: &RwLock<Peer>, dst: &mut [u8], mut send: impl FnMut(&[u8])) {
    loop {
        // The temporary guard is dropped before sending.
        let result = peer.write().tunnel.decapsulate(None, &[], dst);
        let TunnResult::WriteToNetwork(packet) = result else {
            break;
        };
        send(packet);
    }
}

/// A basic linear-feedback shift register implemented as xorshift, used to
/// distribute peer indexes across the 24-bit address space reserved for peer
/// identification.
/// The purpose is to obscure the total number of peers using the system and to
/// ensure it requires a non-trivial amount of processing power and/or samples
/// to guess other peers' indices. Anything more ambitious than this is wasted
/// with only 24 bits of space.
struct IndexLfsr {
    initial: u32,
    lfsr: u32,
    mask: u32,
}

impl IndexLfsr {
    /// Generate a random 24-bit nonzero integer
    fn random_index() -> u32 {
        const LFSR_MAX: u32 = 0xff_ffff; // 24-bit seed
        let rng = SystemRandom::new();
        loop {
            let bytes: [u8; 4] = generate(&rng).unwrap().expose();
            let i = u32::from_ne_bytes(bytes) & LFSR_MAX;
            if i > 0 {
                // LFSR seed must be non-zero
                return i;
            }
        }
    }

    /// Generate the next value in the pseudorandom sequence
    fn next(&mut self) -> u32 {
        // 24-bit polynomial for randomness. This is arbitrarily chosen to
        // inject bitflips into the value.
        const LFSR_POLY: u32 = 0xd8_0000; // 24-bit polynomial
        let value = self.lfsr - 1; // lfsr will never have value of 0
        self.lfsr = (self.lfsr >> 1) ^ ((0u32.wrapping_sub(self.lfsr & 1u32)) & LFSR_POLY);
        assert!(self.lfsr != self.initial, "Too many peers created");
        value ^ self.mask
    }
}

impl Default for IndexLfsr {
    fn default() -> Self {
        let seed = Self::random_index();
        IndexLfsr {
            initial: seed,
            lfsr: seed,
            mask: Self::random_index(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Connects `peer` like the UDP handler does; the returned socket keeps the event alive.
    fn connected_event(peer: &RwLock<Peer>) -> (EventPoll<u32>, socket2::Socket) {
        let (conn, _) = peer.read().connect_endpoint(0, None).unwrap();
        let poll = EventPoll::new().unwrap();
        poll.new_event(conn.as_raw_fd(), 1).unwrap();
        (poll, conn)
    }

    #[test]
    fn shutdown_endpoint_retires_connected_event() {
        let peer = RwLock::new(peer::test_peer(1, Some("127.0.0.1:9".parse().unwrap())));
        let (poll, _conn) = connected_event(&peer);
        peer.read().shutdown_endpoint();
        assert!(matches!(poll.wait(None), WaitResult::EoF(_)));
    }

    #[test]
    fn dropped_peer_retires_connected_event() {
        // As after replace_peers.
        let peer = RwLock::new(peer::test_peer(1, Some("127.0.0.1:9".parse().unwrap())));
        let (poll, _conn) = connected_event(&peer);
        drop(peer);
        assert!(matches!(poll.wait(None), WaitResult::EoF(_)));
    }

    #[test]
    fn socket_buffers_are_raised() {
        let sock = socket2::Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let before = sock.recv_buffer_size().unwrap();
        set_socket_buffers(&sock);
        assert!(sock.recv_buffer_size().unwrap() >= before);
        // The default kern.ipc.maxsockbuf (8 MiB) admits the full size.
        #[cfg(target_os = "macos")]
        assert!(sock.recv_buffer_size().unwrap() >= SOCKET_BUFFER_SIZE);
    }
}
