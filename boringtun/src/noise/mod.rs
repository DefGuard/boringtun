// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

pub mod errors;
pub mod handshake;
pub mod rate_limiter;

mod session;
mod timers;

use std::{
    collections::VecDeque,
    convert::{TryFrom, TryInto},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use self::{
    errors::WireGuardError,
    handshake::Handshake,
    rate_limiter::RateLimiter,
    timers::{TimerName, Timers},
};
use crate::x25519;

/// The default value to use for rate limiting, when no other rate limiter is defined
const PEER_HANDSHAKE_RATE_LIMIT: u64 = 10;

const IPV4_MIN_HEADER_SIZE: usize = 20;
const IPV4_LEN_OFF: usize = 2;
const IPV4_SRC_IP_OFF: usize = 12;
const IPV4_DST_IP_OFF: usize = 16;
const IPV4_IP_SZ: usize = 4;

const IPV6_MIN_HEADER_SIZE: usize = 40;
const IPV6_LEN_OFF: usize = 4;
const IPV6_SRC_IP_OFF: usize = 8;
const IPV6_DST_IP_OFF: usize = 24;
const IPV6_IP_SZ: usize = 16;

const IP_LEN_SZ: usize = 2;

const MAX_QUEUE_DEPTH: usize = 256;
/// number of sessions in the ring, better keep a PoT
const N_SESSIONS: usize = 8;

#[derive(Debug)]
pub enum TunnResult<'a> {
    Done,
    Err(WireGuardError),
    WriteToNetwork(&'a mut [u8]),
    WriteToTunnelV4(&'a mut [u8], Ipv4Addr),
    WriteToTunnelV6(&'a mut [u8], Ipv6Addr),
}

impl<'a> From<WireGuardError> for TunnResult<'a> {
    fn from(err: WireGuardError) -> TunnResult<'a> {
        TunnResult::Err(err)
    }
}

/// Tunnel represents a point-to-point WireGuard connection
pub struct Tunn {
    /// The handshake currently in progress
    handshake: handshake::Handshake,
    /// The N_SESSIONS most recent sessions, index is session id modulo N_SESSIONS
    sessions: [Option<session::Session>; N_SESSIONS],
    /// Index of most recently used session
    current: AtomicUsize,
    /// Queue to store blocked packets
    packet_queue: VecDeque<Box<[u8]>>,
    /// Keeps tabs on the expiring timers
    timers: timers::Timers,
    tx_bytes: AtomicUsize,
    rx_bytes: AtomicUsize,
    rate_limiter: Arc<RateLimiter>,
}

type MessageType = u32;
const HANDSHAKE_INIT: MessageType = 1;
const HANDSHAKE_RESP: MessageType = 2;
const COOKIE_REPLY: MessageType = 3;
const DATA: MessageType = 4;

const HANDSHAKE_INIT_SZ: usize = 148;
const HANDSHAKE_RESP_SZ: usize = 92;
const COOKIE_REPLY_SZ: usize = 64;
/// Size of a packet header: 4-byte type + 4-byte receiver index + 8-byte counter.
const DATA_MSG_HEADER_SZ: usize = 16;
const AEAD_SIZE: usize = 16;
pub(crate) const DATA_OVERHEAD_SZ: usize = DATA_MSG_HEADER_SZ + AEAD_SIZE;

#[derive(Debug)]
pub struct HandshakeInit<'a> {
    sender_idx: u32,
    unencrypted_ephemeral: &'a [u8; 32],
    encrypted_static: &'a [u8],
    encrypted_timestamp: &'a [u8],
}

#[derive(Debug)]
pub struct HandshakeResponse<'a> {
    sender_idx: u32,
    pub receiver_idx: u32,
    unencrypted_ephemeral: &'a [u8; 32],
    encrypted_nothing: &'a [u8],
}

#[derive(Debug)]
pub struct PacketCookieReply<'a> {
    pub receiver_idx: u32,
    nonce: &'a [u8],
    encrypted_cookie: &'a [u8],
}

#[derive(Debug)]
pub struct PacketData<'a> {
    pub receiver_idx: u32,
    pub(crate) counter: u64,
    encrypted_encapsulated_packet: &'a [u8],
}

/// Describes a packet from network
#[derive(Debug)]
pub enum Packet<'a> {
    HandshakeInit(HandshakeInit<'a>),
    HandshakeResponse(HandshakeResponse<'a>),
    PacketCookieReply(PacketCookieReply<'a>),
    PacketData(PacketData<'a>),
}

impl Tunn {
    #[inline(always)]
    pub fn parse_incoming_packet(src: &[u8]) -> Result<Packet<'_>, WireGuardError> {
        if src.len() < 4 {
            return Err(WireGuardError::InvalidPacket);
        }

        // Checks the type, as well as the reserved zero fields
        let packet_type = u32::from_le_bytes(src[0..4].try_into().unwrap());

        Ok(match (packet_type, src.len()) {
            (HANDSHAKE_INIT, HANDSHAKE_INIT_SZ) => Packet::HandshakeInit(HandshakeInit {
                sender_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                unencrypted_ephemeral: <&[u8; 32] as TryFrom<&[u8]>>::try_from(&src[8..40])
                    .expect("length already checked above"),
                encrypted_static: &src[40..88],
                encrypted_timestamp: &src[88..116],
            }),
            (HANDSHAKE_RESP, HANDSHAKE_RESP_SZ) => Packet::HandshakeResponse(HandshakeResponse {
                sender_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                receiver_idx: u32::from_le_bytes(src[8..12].try_into().unwrap()),
                unencrypted_ephemeral: <&[u8; 32] as TryFrom<&[u8]>>::try_from(&src[12..44])
                    .expect("length already checked above"),
                encrypted_nothing: &src[44..60],
            }),
            (COOKIE_REPLY, COOKIE_REPLY_SZ) => Packet::PacketCookieReply(PacketCookieReply {
                receiver_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                nonce: &src[8..32],
                encrypted_cookie: &src[32..64],
            }),
            (DATA, DATA_OVERHEAD_SZ..=usize::MAX) => Packet::PacketData(PacketData {
                receiver_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                counter: u64::from_le_bytes(src[8..16].try_into().unwrap()),
                encrypted_encapsulated_packet: &src[16..],
            }),
            _ => return Err(WireGuardError::InvalidPacket),
        })
    }

    #[must_use]
    pub fn dst_address(packet: &[u8]) -> Option<IpAddr> {
        if packet.is_empty() {
            return None;
        }

        match packet[0] >> 4 {
            4 if packet.len() >= IPV4_MIN_HEADER_SIZE => {
                let addr_bytes: [u8; IPV4_IP_SZ] = packet
                    [IPV4_DST_IP_OFF..IPV4_DST_IP_OFF + IPV4_IP_SZ]
                    .try_into()
                    .unwrap();
                Some(IpAddr::from(addr_bytes))
            }
            6 if packet.len() >= IPV6_MIN_HEADER_SIZE => {
                let addr_bytes: [u8; IPV6_IP_SZ] = packet
                    [IPV6_DST_IP_OFF..IPV6_DST_IP_OFF + IPV6_IP_SZ]
                    .try_into()
                    .unwrap();
                Some(IpAddr::from(addr_bytes))
            }
            _ => None,
        }
    }
}

impl Tunn {
    pub fn is_expired(&self) -> bool {
        self.handshake.is_expired()
    }

    /// Create a new tunnel using own private key and the peer public key
    #[must_use]
    pub fn new(
        static_private: x25519::StaticSecret,
        peer_static_public: x25519::PublicKey,
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        index: u32,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) -> Self {
        let static_public = x25519::PublicKey::from(&static_private);

        Tunn {
            handshake: Handshake::new(
                static_private,
                static_public,
                peer_static_public,
                index << 8,
                preshared_key,
            ),
            sessions: Default::default(),
            current: AtomicUsize::default(),
            tx_bytes: AtomicUsize::default(),
            rx_bytes: AtomicUsize::default(),

            packet_queue: VecDeque::with_capacity(MAX_QUEUE_DEPTH),
            timers: Timers::new(persistent_keepalive, rate_limiter.is_none()),

            rate_limiter: rate_limiter.unwrap_or_else(|| {
                Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
            }),
        }
    }

    /// Update the private key and clear existing sessions
    pub fn set_static_private(
        &mut self,
        static_private: x25519::StaticSecret,
        static_public: x25519::PublicKey,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) {
        self.timers.should_reset_rr = rate_limiter.is_none();
        self.rate_limiter = rate_limiter.unwrap_or_else(|| {
            Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
        });
        self.handshake
            .set_static_private(static_private, static_public);
        for s in &mut self.sessions {
            *s = None;
        }
    }

    /// Encapsulate a single packet from the tunnel interface.
    /// Returns TunnResult.
    ///
    /// # Panics
    /// Panics if dst buffer is too small.
    /// Size of dst should be at least src.len() + 32, and no less than 148 bytes.
    pub fn encapsulate<'a>(&mut self, src: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        if let Some(len) = self.encapsulate_len(src, dst) {
            return TunnResult::WriteToNetwork(&mut dst[..len]);
        }

        // If there is no session, queue the packet for future retry
        self.queue_packet(src);
        // Initiate a new handshake if none is in progress
        self.format_handshake_initiation(dst, false)
    }

    /// Encrypts the `len`-byte packet at `buf[Tunn::payload_range(len)]` in place with the
    /// current session; returns `None` if there is none.
    ///
    /// # Panics
    /// Panics if buf is shorter than len + 32 bytes.
    pub(crate) fn encapsulate_in_place<'a>(
        &self,
        buf: &'a mut [u8],
        len: usize,
    ) -> Option<&'a mut [u8]> {
        let n = self.seal(self.current_session()?, buf, len);
        Some(&mut buf[..n])
    }

    /// Where [`Tunn::encapsulate_in_place`] expects a `len`-byte packet.
    pub(crate) const fn payload_range(len: usize) -> Range<usize> {
        DATA_MSG_HEADER_SZ..DATA_MSG_HEADER_SZ + len
    }

    // Returns a length so `encapsulate` can reuse `dst` on `None`.
    fn encapsulate_len(&self, src: &[u8], dst: &mut [u8]) -> Option<usize> {
        let session = self.current_session()?;
        dst[Self::payload_range(src.len())].copy_from_slice(src);
        Some(self.seal(session, dst, src.len()))
    }

    fn current_session(&self) -> Option<&session::Session> {
        let current = self.current.load(Ordering::Relaxed);
        self.sessions[current % N_SESSIONS].as_ref()
    }

    fn seal(&self, session: &session::Session, buf: &mut [u8], len: usize) -> usize {
        let n = session.seal(buf, len);
        self.timer_tick(TimerName::TimeLastPacketSent);
        // Exclude KeepAlive packets from timer update.
        if len != 0 {
            self.timer_tick(TimerName::TimeLastDataPacketSent);
        }
        // Include KeepAlive packets in the statistics.
        self.tx_bytes.fetch_add(n, Ordering::Relaxed);
        n
    }

    /// Receives a UDP datagram from the network and parses it.
    /// Returns TunnResult.
    ///
    /// If the result is of type TunnResult::WriteToNetwork, should repeat the call with empty datagram,
    /// until TunnResult::Done is returned. If batch processing packets, it is OK to defer until last
    /// packet is processed.
    pub fn decapsulate<'a>(
        &mut self,
        src_addr: Option<IpAddr>,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        if datagram.is_empty() {
            // Indicates a repeated call
            return self.send_queued_packet(dst);
        }

        let mut cookie = [0u8; COOKIE_REPLY_SZ];
        let packet = match self
            .rate_limiter
            .verify_packet(src_addr, datagram, &mut cookie)
        {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                if dst.len() < cookie.len() {
                    return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
                }
                dst[..cookie.len()].copy_from_slice(cookie);
                return TunnResult::WriteToNetwork(&mut dst[..cookie.len()]);
            }
            Err(TunnResult::Err(e)) => return TunnResult::Err(e),
            _ => unreachable!(),
        };

        self.handle_verified_packet(packet, dst)
    }

    pub(crate) fn handle_verified_packet<'a>(
        &mut self,
        packet: Packet,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        match packet {
            Packet::HandshakeInit(p) => self.handle_handshake_init(&p, dst),
            Packet::HandshakeResponse(p) => self.handle_handshake_response(&p, dst),
            Packet::PacketCookieReply(p) => self.handle_cookie_reply(&p),
            Packet::PacketData(p) => self.handle_data(&p, dst),
        }
        .unwrap_or_else(TunnResult::from)
    }

    fn handle_handshake_init<'a>(
        &mut self,
        p: &HandshakeInit,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received handshake_initiation",
            remote_idx = p.sender_idx
        );

        let (packet, session) = self.handshake.receive_handshake_initialization(p, dst)?;

        // Store new session in ring buffer
        let index = session.local_index();
        self.sessions[index % N_SESSIONS] = Some(session);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeLastPacketSent);
        self.timer_tick_session_established(false, index); // New session established, we are not the initiator

        tracing::debug!(message = "Sending handshake_response", local_idx = index);

        Ok(TunnResult::WriteToNetwork(packet))
    }

    fn handle_handshake_response<'a>(
        &mut self,
        p: &HandshakeResponse,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received handshake_response",
            local_idx = p.receiver_idx,
            remote_idx = p.sender_idx
        );

        // Accepting the response ends the pending handshake, so the buffer for
        // the keepalive that answers it is checked first.
        if dst.len() < DATA_OVERHEAD_SZ {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }
        let session = self.handshake.receive_handshake_response(p)?;

        let n = session.seal(dst, 0);
        let keepalive_packet = &mut dst[..n];
        // Store new session in ring buffer
        let l_idx = session.local_index();
        let index = l_idx % N_SESSIONS;
        self.sessions[index] = Some(session);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick_session_established(true, index); // New session established, we are the initiator
        self.set_current_session(l_idx);

        tracing::debug!("Sending keepalive");

        Ok(TunnResult::WriteToNetwork(keepalive_packet)) // Send a keepalive as a response
    }

    fn handle_cookie_reply<'a>(
        &mut self,
        p: &PacketCookieReply,
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received cookie_reply",
            local_idx = p.receiver_idx
        );

        self.handshake.receive_cookie_reply(p)?;
        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeCookieReceived);

        tracing::debug!("Did set cookie");

        Ok(TunnResult::Done)
    }

    /// Update the index of the currently used session, if needed
    fn set_current_session(&self, new_idx: usize) {
        // CAS so a racing thread can't replace a newer session with an older one.
        let updated = self
            .current
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur_idx| {
                let newer = self.sessions[cur_idx % N_SESSIONS].is_none()
                    || self.timers.session_timers[new_idx % N_SESSIONS]
                        >= self.timers.session_timers[cur_idx % N_SESSIONS];
                (cur_idx != new_idx && newer).then_some(new_idx)
            })
            .is_ok();
        if updated {
            tracing::debug!(message = "New session", session = new_idx);
        }
    }

    /// Decrypts a data packet in its own buffer, with shared access.
    /// `receiver_idx` and `counter` come from the [`PacketData`] parsed from `datagram`.
    pub(crate) fn decapsulate_data_in_place<'a>(
        &self,
        receiver_idx: u32,
        counter: u64,
        datagram: &'a mut [u8],
    ) -> TunnResult<'a> {
        self.open(receiver_idx, counter, &mut datagram[DATA_MSG_HEADER_SZ..])
            .unwrap_or_else(TunnResult::from)
    }

    fn handle_data<'a>(
        &self,
        packet: &PacketData,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let ciphertext = packet.encrypted_encapsulated_packet;
        // This is a very incorrect use of the library, therefore panic and not error
        assert!(
            dst.len() >= ciphertext.len(),
            "The destination buffer is too small"
        );
        let dst = &mut dst[..ciphertext.len()];
        dst.copy_from_slice(ciphertext);
        self.open(packet.receiver_idx, packet.counter, dst)
    }

    fn open<'a>(
        &self,
        receiver_idx: u32,
        counter: u64,
        ciphertext: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let r_idx = receiver_idx as usize;
        let idx = r_idx % N_SESSIONS;

        // Get the (probably) right session
        let decapsulated_packet = {
            let session = self.sessions[idx].as_ref();
            let session = session.ok_or_else(|| {
                tracing::trace!(message = "No current session available", remote_idx = r_idx);
                WireGuardError::NoCurrentSession
            })?;
            session.open(receiver_idx, counter, ciphertext)?
        };

        self.set_current_session(r_idx);

        self.timer_tick(TimerName::TimeLastPacketReceived);

        Ok(self.validate_decapsulated_packet(decapsulated_packet))
    }

    /// Formats a new handshake initiation message and store it in dst. If force_resend is true will send
    /// a new handshake, even if a handshake is already in progress (for example when a handshake times out)
    pub fn format_handshake_initiation<'a>(
        &mut self,
        dst: &'a mut [u8],
        force_resend: bool,
    ) -> TunnResult<'a> {
        if self.handshake.is_in_progress() && !force_resend {
            return TunnResult::Done;
        }

        if self.handshake.is_expired() {
            self.timers.clear();
        }

        let starting_new_handshake = !self.handshake.is_in_progress();

        match self.handshake.format_handshake_initiation(dst) {
            Ok(packet) => {
                tracing::debug!("Sending handshake_initiation");

                if starting_new_handshake {
                    self.timer_tick(TimerName::TimeLastHandshakeStarted);
                }
                self.timer_tick(TimerName::TimeLastPacketSent);
                TunnResult::WriteToNetwork(packet)
            }
            Err(e) => TunnResult::Err(e),
        }
    }

    /// Check if an IP packet is v4 or v6, truncate to the length indicated by the length field
    /// Returns the truncated packet and the source IP as TunnResult
    fn validate_decapsulated_packet<'a>(&self, packet: &'a mut [u8]) -> TunnResult<'a> {
        // Include KeepAlive packets in the statistics.
        self.rx_bytes
            .fetch_add(DATA_MSG_HEADER_SZ + packet.len(), Ordering::Relaxed);

        let (computed_len, src_ip_address) = match packet.len() {
            0 => return TunnResult::Done, // This is keepalive, and not an error
            _ if packet[0] >> 4 == 4 && packet.len() >= IPV4_MIN_HEADER_SIZE => {
                let len_bytes: [u8; IP_LEN_SZ] = packet[IPV4_LEN_OFF..IPV4_LEN_OFF + IP_LEN_SZ]
                    .try_into()
                    .unwrap();
                let addr_bytes: [u8; IPV4_IP_SZ] = packet
                    [IPV4_SRC_IP_OFF..IPV4_SRC_IP_OFF + IPV4_IP_SZ]
                    .try_into()
                    .unwrap();
                (
                    u16::from_be_bytes(len_bytes) as usize,
                    IpAddr::from(addr_bytes),
                )
            }
            _ if packet[0] >> 4 == 6 && packet.len() >= IPV6_MIN_HEADER_SIZE => {
                let len_bytes: [u8; IP_LEN_SZ] = packet[IPV6_LEN_OFF..IPV6_LEN_OFF + IP_LEN_SZ]
                    .try_into()
                    .unwrap();
                let addr_bytes: [u8; IPV6_IP_SZ] = packet
                    [IPV6_SRC_IP_OFF..IPV6_SRC_IP_OFF + IPV6_IP_SZ]
                    .try_into()
                    .unwrap();
                (
                    u16::from_be_bytes(len_bytes) as usize + IPV6_MIN_HEADER_SIZE,
                    IpAddr::from(addr_bytes),
                )
            }
            _ => return TunnResult::Err(WireGuardError::InvalidPacket),
        };

        if computed_len > packet.len() {
            return TunnResult::Err(WireGuardError::InvalidPacket);
        }

        self.timer_tick(TimerName::TimeLastDataPacketReceived);

        match src_ip_address {
            IpAddr::V4(addr) => TunnResult::WriteToTunnelV4(&mut packet[..computed_len], addr),
            IpAddr::V6(addr) => TunnResult::WriteToTunnelV6(&mut packet[..computed_len], addr),
        }
    }

    /// Get a packet from the queue, and try to encapsulate it
    fn send_queued_packet<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        if let Some(packet) = self.dequeue_packet() {
            match self.encapsulate(&packet, dst) {
                TunnResult::Err(_) => {
                    // On error, return packet to the queue
                    self.requeue_packet(packet);
                }
                r => return r,
            }
        }
        TunnResult::Done
    }

    /// Push packet to the back of the queue
    fn queue_packet(&mut self, packet: &[u8]) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            // Drop if too many are already in queue
            self.packet_queue
                .push_back(packet.to_vec().into_boxed_slice());
        }
    }

    /// Push packet to the front of the queue
    fn requeue_packet(&mut self, packet: Box<[u8]>) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            // Drop if too many are already in queue
            self.packet_queue.push_front(packet);
        }
    }

    fn dequeue_packet(&mut self) -> Option<Box<[u8]>> {
        self.packet_queue.pop_front()
    }

    fn estimate_loss(&self) -> f32 {
        let session_idx = self.current.load(Ordering::Relaxed);

        let mut weight = 9.0;
        let mut cur_avg = 0.0;
        let mut total_weight = 0.0;

        for i in 0..N_SESSIONS {
            if let Some(ref session) = self.sessions[(session_idx.wrapping_sub(i)) % N_SESSIONS] {
                let (expected, received) = session.current_packet_cnt();

                let loss = if expected == 0 {
                    0.0
                } else {
                    1.0 - received as f32 / expected as f32
                };

                cur_avg += loss * weight;
                total_weight += weight;
                weight /= 3.0;
            }
        }

        if total_weight == 0.0 {
            0.0
        } else {
            cur_avg / total_weight
        }
    }

    /// Return stats from the tunnel:
    /// * Time since last handshake in seconds
    /// * Data bytes sent
    /// * Data bytes received
    pub fn stats(&self) -> (Option<Duration>, usize, usize, f32, Option<u32>) {
        let time = self.time_since_last_handshake();
        let tx_bytes = self.tx_bytes.load(Ordering::Relaxed);
        let rx_bytes = self.rx_bytes.load(Ordering::Relaxed);
        let loss = self.estimate_loss();
        let rtt = self.handshake.last_rtt;

        (time, tx_bytes, rx_bytes, loss, rtt)
    }

    pub fn last_handshake_time(&self) -> Option<Duration> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .checked_sub(self.time_since_last_handshake()?)
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, thread::scope};

    #[cfg(feature = "mock-instant")]
    use crate::noise::timers::{REKEY_AFTER_TIME, REKEY_TIMEOUT};

    use super::*;
    use ring::rand::{SystemRandom, generate};

    fn random_u32() -> u32 {
        u32::from_ne_bytes(generate(&SystemRandom::new()).unwrap().expose())
    }

    fn create_two_tuns() -> (Tunn, Tunn) {
        let my_secret_key = x25519_dalek::StaticSecret::random();
        let my_public_key = x25519_dalek::PublicKey::from(&my_secret_key);
        let my_idx = random_u32();

        let their_secret_key = x25519_dalek::StaticSecret::random();
        let their_public_key = x25519_dalek::PublicKey::from(&their_secret_key);
        let their_idx = random_u32();

        let my_tun = Tunn::new(my_secret_key, their_public_key, None, None, my_idx, None);

        let their_tun = Tunn::new(their_secret_key, my_public_key, None, None, their_idx, None);

        (my_tun, their_tun)
    }

    fn create_handshake_init(tun: &mut Tunn) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_init = tun.format_handshake_initiation(&mut dst, false);
        assert!(matches!(handshake_init, TunnResult::WriteToNetwork(_)));
        let TunnResult::WriteToNetwork(handshake_init) = handshake_init else {
            unreachable!();
        };

        handshake_init.into()
    }

    fn create_handshake_response(tun: &mut Tunn, handshake_init: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_resp = tun.decapsulate(None, handshake_init, &mut dst);
        assert!(matches!(handshake_resp, TunnResult::WriteToNetwork(_)));

        let TunnResult::WriteToNetwork(handshake_resp) = handshake_resp else {
            unreachable!();
        };

        handshake_resp.into()
    }

    fn parse_handshake_resp(tun: &mut Tunn, handshake_resp: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, handshake_resp, &mut dst);
        assert!(matches!(keepalive, TunnResult::WriteToNetwork(_)));

        let TunnResult::WriteToNetwork(keepalive) = keepalive else {
            unreachable!();
        };

        keepalive.into()
    }

    fn parse_keepalive(tun: &mut Tunn, keepalive: &[u8]) {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, keepalive, &mut dst);
        assert!(matches!(keepalive, TunnResult::Done));
    }

    fn create_two_tuns_and_handshake() -> (Tunn, Tunn) {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);

        (my_tun, their_tun)
    }

    fn create_ipv4_udp_packet() -> Vec<u8> {
        let header =
            etherparse::PacketBuilder::ipv4([192, 168, 1, 2], [192, 168, 1, 3], 5).udp(5678, 23);
        let payload = [0, 1, 2, 3];
        let mut packet = Vec::<u8>::with_capacity(header.size(payload.len()));
        header.write(&mut packet, &payload).unwrap();
        packet
    }

    #[cfg(feature = "mock-instant")]
    fn update_timer_results_in_handshake(tun: &mut Tunn) {
        let mut dst = vec![0u8; 2048];
        let result = tun.update_timers(&mut dst);
        assert!(matches!(result, TunnResult::WriteToNetwork(_)));
        let packet_data = if let TunnResult::WriteToNetwork(data) = result {
            data
        } else {
            unreachable!();
        };
        let packet = Tunn::parse_incoming_packet(packet_data).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    fn create_two_tunnels_linked_to_eachother() {
        let (_my_tun, _their_tun) = create_two_tuns();
    }

    #[test]
    fn handshake_init() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    fn handshake_init_and_response() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let packet = Tunn::parse_incoming_packet(&resp).unwrap();
        assert!(matches!(packet, Packet::HandshakeResponse(_)));
    }

    #[test]
    fn full_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        let packet = Tunn::parse_incoming_packet(&keepalive).unwrap();
        assert!(matches!(packet, Packet::PacketData(_)));
    }

    #[test]
    fn full_handshake_plus_timers() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        // Time has not yet advanced so their is nothing to do
        assert!(matches!(my_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn new_handshake_after_two_mins() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];

        // Advance time 1 second and "send" 1 packet so that we send a handshake
        // after the timeout
        mock_instant::MockClock::advance(Duration::from_secs(1));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Done
        ));
        let sent_packet_buf = create_ipv4_udp_packet();
        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));

        //Advance to timeout
        mock_instant::MockClock::advance(REKEY_AFTER_TIME);
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        update_timer_results_in_handshake(&mut my_tun);
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn handshake_no_resp_rekey_timeout() {
        let (mut my_tun, _their_tun) = create_two_tuns();

        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));

        mock_instant::MockClock::advance(REKEY_TIMEOUT);
        update_timer_results_in_handshake(&mut my_tun)
    }

    #[test]
    fn one_ip_packet() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];
        let mut their_dst = [0u8; 1024];

        let sent_packet_buf = create_ipv4_udp_packet();

        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));
        let TunnResult::WriteToNetwork(data) = data else {
            unreachable!();
        };

        let data = their_tun.decapsulate(None, data, &mut their_dst);
        assert!(matches!(data, TunnResult::WriteToTunnelV4(..)));
        let TunnResult::WriteToTunnelV4(recv_packet_buf, _addr) = data else {
            unreachable!();
        };
        assert_eq!(sent_packet_buf, recv_packet_buf);
    }

    #[test]
    fn concurrent_data_packets_with_shared_access() {
        // Total stays under N_BITS, so any order fits the replay window.
        const THREADS: usize = 4;
        const PER_THREAD: usize = 200;

        let (my_tun, their_tun) = create_two_tuns_and_handshake();
        let sent_packet_buf = create_ipv4_udp_packet();
        let tx_before = my_tun.stats().1;
        let rx_before = their_tun.stats().2;

        let encrypted = scope(|s| {
            let handles = (0..THREADS)
                .map(|_| {
                    s.spawn(|| {
                        let mut buf = [0u8; 1024];
                        let len = sent_packet_buf.len();
                        (0..PER_THREAD)
                            .map(|_| {
                                buf[Tunn::payload_range(len)].copy_from_slice(&sent_packet_buf);
                                my_tun
                                    .encapsulate_in_place(&mut buf, len)
                                    .expect("session is established")
                                    .to_vec()
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });

        // Counters are nonces, so they must be unique.
        let counters = encrypted
            .iter()
            .map(|p| p[8..16].to_vec())
            .collect::<HashSet<_>>();
        assert_eq!(counters.len(), THREADS * PER_THREAD);

        scope(|s| {
            for chunk in encrypted.chunks(PER_THREAD) {
                let their_tun = &their_tun;
                let sent_packet_buf = &sent_packet_buf;
                s.spawn(move || {
                    for packet in chunk {
                        let mut packet = packet.clone();
                        let Ok(Packet::PacketData(PacketData {
                            receiver_idx,
                            counter,
                            ..
                        })) = Tunn::parse_incoming_packet(&packet)
                        else {
                            panic!("not a data packet");
                        };
                        let TunnResult::WriteToTunnelV4(recv, _) =
                            their_tun.decapsulate_data_in_place(receiver_idx, counter, &mut packet)
                        else {
                            panic!("decryption failed");
                        };
                        assert_eq!(sent_packet_buf, recv);
                    }
                });
            }
        });

        let sent: usize = encrypted.iter().map(Vec::len).sum();
        assert_eq!(my_tun.stats().1 - tx_before, sent);
        let received = THREADS * PER_THREAD * (DATA_MSG_HEADER_SZ + sent_packet_buf.len());
        assert_eq!(their_tun.stats().2 - rx_before, received);
    }

    #[test]
    fn handshake_init_with_small_buffer_is_not_consumed() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);

        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        let mut dst = vec![0u8; HANDSHAKE_RESP_SZ - 1];
        let result = their_tun.handle_verified_packet(packet, &mut dst);
        assert!(
            matches!(
                result,
                TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
            ),
            "{result:?}"
        );

        // The same initiation is still answered once there is room.
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
    }

    #[test]
    fn handshake_response_with_small_buffer_is_not_consumed() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);

        let packet = Tunn::parse_incoming_packet(&resp).unwrap();
        let mut dst = vec![0u8; DATA_OVERHEAD_SZ - 1];
        let result = my_tun.handle_verified_packet(packet, &mut dst);
        assert!(
            matches!(
                result,
                TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
            ),
            "{result:?}"
        );

        // The same response still completes the handshake once there is room.
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
    }

    /// The identity and small-order Curve25519 points, their encodings that
    /// differ by a multiple of the field prime, and each of those with bit 255
    /// set, which X25519 ignores: X25519 with any of them yields an all-zero
    /// shared secret.
    fn low_order_encodings() -> Vec<[u8; 32]> {
        let points: [[u8; 32]; 7] = [
            [0; 32],
            {
                let mut p = [0; 32];
                p[0] = 1;
                p
            },
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ],
            [
                0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
                0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
                0xd0, 0x9f, 0x11, 0x57,
            ],
            {
                // p - 1
                let mut p = [0xff; 32];
                p[0] = 0xec;
                p[31] = 0x7f;
                p
            },
            {
                // p
                let mut p = [0xff; 32];
                p[0] = 0xed;
                p[31] = 0x7f;
                p
            },
            {
                // p + 1
                let mut p = [0xff; 32];
                p[0] = 0xee;
                p[31] = 0x7f;
                p
            },
        ];
        points
            .into_iter()
            .flat_map(|p| {
                let mut high = p;
                high[31] |= 0x80;
                [p, high]
            })
            .collect()
    }

    #[test]
    fn handshake_init_with_low_order_ephemeral_is_rejected() {
        for point in low_order_encodings() {
            let (mut my_tun, mut their_tun) = create_two_tuns();
            let mut init = create_handshake_init(&mut my_tun);
            // type (4) and sender index (4), then the unencrypted ephemeral
            init[8..40].copy_from_slice(&point);

            let packet = Tunn::parse_incoming_packet(&init).unwrap();
            let mut dst = vec![0u8; 2048];
            let result = their_tun.handle_verified_packet(packet, &mut dst);
            assert!(
                matches!(result, TunnResult::Err(WireGuardError::WrongKey)),
                "{point:02x?}: {result:?}"
            );
        }
    }

    #[test]
    fn anonymous_handshake_init_with_low_order_ephemeral_is_rejected() {
        let their_secret = x25519_dalek::StaticSecret::random();
        let their_public = x25519_dalek::PublicKey::from(&their_secret);
        for point in low_order_encodings() {
            let my_secret = x25519_dalek::StaticSecret::random();
            let mut my_tun = Tunn::new(my_secret, their_public, None, None, 1, None);
            let mut init = create_handshake_init(&mut my_tun);
            init[8..40].copy_from_slice(&point);

            let Packet::HandshakeInit(packet) = Tunn::parse_incoming_packet(&init).unwrap() else {
                unreachable!();
            };
            let result = handshake::parse_handshake_anon(&their_secret, &their_public, &packet);
            assert!(
                matches!(result, Err(WireGuardError::WrongKey)),
                "{point:02x?}: {result:?}"
            );
        }
    }

    #[test]
    fn handshake_response_with_low_order_ephemeral_is_rejected() {
        for point in low_order_encodings() {
            let (mut my_tun, mut their_tun) = create_two_tuns();
            let init = create_handshake_init(&mut my_tun);
            let resp = create_handshake_response(&mut their_tun, &init);
            let mut forged = resp.clone();
            // type (4), sender index (4) and receiver index (4), then the
            // unencrypted ephemeral
            forged[12..44].copy_from_slice(&point);

            let packet = Tunn::parse_incoming_packet(&forged).unwrap();
            let mut dst = vec![0u8; 2048];
            let result = my_tun.handle_verified_packet(packet, &mut dst);
            assert!(
                matches!(result, TunnResult::Err(WireGuardError::WrongKey)),
                "{point:02x?}: {result:?}"
            );

            // The forged response leaves the handshake waiting for the real one.
            let keepalive = parse_handshake_resp(&mut my_tun, &resp);
            parse_keepalive(&mut their_tun, &keepalive);
        }
    }

    #[test]
    fn peer_configured_with_low_order_key_is_refused() {
        for point in low_order_encodings() {
            let my_secret = x25519_dalek::StaticSecret::random();
            let peer = x25519_dalek::PublicKey::from(point);
            let mut my_tun = Tunn::new(my_secret, peer, None, None, 1, None);

            let mut dst = vec![0u8; 2048];
            let result = my_tun.format_handshake_initiation(&mut dst, false);
            assert!(
                matches!(result, TunnResult::Err(WireGuardError::WrongKey)),
                "{point:02x?}: {result:?}"
            );
        }
    }
}
