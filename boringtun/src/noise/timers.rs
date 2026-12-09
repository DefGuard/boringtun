// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use std::{
    sync::atomic::{AtomicU8, AtomicU64, Ordering},
    time::Duration,
};

use super::{Tunn, TunnResult, errors::WireGuardError};
#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;

#[cfg(feature = "mock-instant")]
use mock_instant::global::Instant;

// Some constants, represent time in seconds
// https://www.wireguard.com/papers/wireguard.pdf#page=14
pub(crate) const REKEY_AFTER_TIME: Duration = Duration::from_mins(2);
const REJECT_AFTER_TIME: Duration = Duration::from_mins(3);
const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
pub(crate) const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const COOKIE_EXPIRATION_TIME: Duration = Duration::from_mins(2);

#[derive(Debug, Clone, Copy)]
pub enum TimerName {
    /// Current time, updated each call to `update_timers`
    TimeCurrent,
    /// Time when last handshake was completed
    TimeSessionEstablished,
    /// Time the last attempt for a new handshake began
    TimeLastHandshakeStarted,
    /// Time we last received and authenticated a packet
    TimeLastPacketReceived,
    /// Time we last send a packet
    TimeLastPacketSent,
    /// Time we last received and authenticated a DATA packet
    TimeLastDataPacketReceived,
    /// Time we last send a DATA packet
    TimeLastDataPacketSent,
    /// Time we last received a cookie
    TimeCookieReceived,
    /// Time we last sent persistent keepalive
    TimePersistentKeepalive,
    Top,
}

use self::TimerName::{
    TimeCookieReceived, TimeCurrent, TimeLastDataPacketReceived, TimeLastDataPacketSent,
    TimeLastHandshakeStarted, TimeLastPacketReceived, TimeLastPacketSent, TimePersistentKeepalive,
    TimeSessionEstablished,
};

/// A [`Duration`] that can be updated through a shared reference.
#[derive(Debug, Default)]
struct AtomicDuration(AtomicU64);

impl AtomicDuration {
    fn load(&self) -> Duration {
        Duration::from_nanos(self.0.load(Ordering::Relaxed))
    }

    fn store(&self, value: Duration) {
        self.0.store(value.as_nanos() as u64, Ordering::Relaxed);
    }
}

const WANT_NOTHING: u8 = 0;
/// We received data without sending anything back.
const WANT_KEEPALIVE: u8 = 1;
/// We sent data without hearing back.
const WANT_HANDSHAKE: u8 = 2;

#[derive(Debug)]
pub struct Timers {
    /// Is the owner of the timer the initiator or the responder for the last handshake?
    is_initiator: bool,
    /// Start time of the tunnel
    time_started: Instant,
    timers: [AtomicDuration; TimerName::Top as usize],
    pub(super) session_timers: [Duration; super::N_SESSIONS],
    /// One of `WANT_*`; a single atomic so keepalive and handshake are never both wanted.
    want: AtomicU8,
    persistent_keepalive: u16,
    /// Should this timer call reset rr function (if not a shared rr instance)
    pub(super) should_reset_rr: bool,
}

impl Timers {
    pub(super) fn new(persistent_keepalive: Option<u16>, reset_rr: bool) -> Timers {
        Timers {
            is_initiator: false,
            time_started: Instant::now(),
            timers: Default::default(),
            session_timers: Default::default(),
            want: AtomicU8::new(WANT_NOTHING),
            persistent_keepalive: persistent_keepalive.unwrap_or_default(),
            should_reset_rr: reset_rr,
        }
    }

    fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    // We don't really clear the timers, but we set them to the current time to
    // so the reference time frame is the same
    pub(super) fn clear(&mut self) {
        let now = Instant::now().duration_since(self.time_started);
        for t in &self.timers {
            t.store(now);
        }
        self.want.store(WANT_NOTHING, Ordering::Relaxed);
    }

    pub(super) fn get(&self, name: TimerName) -> Duration {
        self.timers[name as usize].load()
    }

    fn set(&self, name: TimerName, value: Duration) {
        self.timers[name as usize].store(value);
    }

    /// Clears `want` and returns true if it was set to `flag`.
    fn take_want(&self, flag: u8) -> bool {
        self.want
            .compare_exchange(flag, WANT_NOTHING, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
}

impl Tunn {
    // Runs on every packet from every thread: storing only on change keeps the cache lines shared.
    pub(super) fn timer_tick(&self, timer_name: TimerName) {
        let want = match timer_name {
            TimeLastPacketReceived => Some(WANT_KEEPALIVE),
            TimeLastPacketSent => Some(WANT_HANDSHAKE),
            _ => None,
        };
        if let Some(want) = want
            && self.timers.want.load(Ordering::Relaxed) != want
        {
            self.timers.want.store(want, Ordering::Relaxed);
        }

        let now = self.timers.get(TimeCurrent);
        if self.timers.get(timer_name) != now {
            self.timers.set(timer_name, now);
        }
    }

    pub(super) fn timer_tick_session_established(
        &mut self,
        is_initiator: bool,
        session_idx: usize,
    ) {
        self.timer_tick(TimeSessionEstablished);
        self.timers.session_timers[session_idx % crate::noise::N_SESSIONS] =
            self.timers.get(TimeCurrent);
        self.timers.is_initiator = is_initiator;
    }

    // We don't really clear the timers, but we set them to the current time to
    // so the reference time frame is the same
    fn clear_all(&mut self) {
        for session in &mut self.sessions {
            *session = None;
        }

        self.packet_queue.clear();

        self.timers.clear();
    }

    fn update_session_timers(&mut self, time_now: Duration) {
        let timers = &mut self.timers;

        for (i, t) in timers.session_timers.iter_mut().enumerate() {
            if time_now.checked_sub(*t).unwrap() > REJECT_AFTER_TIME {
                if let Some(session) = self.sessions[i].take() {
                    tracing::debug!(
                        message = "SESSION_EXPIRED(REJECT_AFTER_TIME)",
                        session = session.receiving_index
                    );
                }
                *t = time_now;
            }
        }
    }

    pub fn update_timers<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        let mut handshake_initiation_required = false;
        let mut keepalive_required = false;

        let time = Instant::now();

        if self.timers.should_reset_rr {
            self.rate_limiter.reset_count();
        }

        // All the times are counted from tunnel initiation, for efficiency our timers are rounded
        // to a second, as there is no real benefit to having highly accurate timers.
        let now = time.duration_since(self.timers.time_started);
        self.timers.set(TimeCurrent, now);

        self.update_session_timers(now);

        // Load timers only once:
        let session_established = self.timers.get(TimeSessionEstablished);
        let handshake_started = self.timers.get(TimeLastHandshakeStarted);
        let aut_packet_received = self.timers.get(TimeLastPacketReceived);
        let aut_packet_sent = self.timers.get(TimeLastPacketSent);
        let data_packet_received = self.timers.get(TimeLastDataPacketReceived);
        let data_packet_sent = self.timers.get(TimeLastDataPacketSent);
        let persistent_keepalive = self.timers.persistent_keepalive;

        if self.handshake.is_expired() {
            return TunnResult::Err(WireGuardError::ConnectionExpired);
        }

        // Clear cookie after COOKIE_EXPIRATION_TIME
        if self.handshake.has_cookie()
            && now
                .checked_sub(self.timers.get(TimeCookieReceived))
                .unwrap()
                >= COOKIE_EXPIRATION_TIME
        {
            self.handshake.clear_cookie();
        }

        // All ephemeral private keys and symmetric session keys are zeroed out after
        // (REJECT_AFTER_TIME * 3) ms if no new keys have been exchanged.
        if now.checked_sub(session_established).unwrap() >= REJECT_AFTER_TIME * 3 {
            tracing::error!("CONNECTION_EXPIRED(REJECT_AFTER_TIME * 3)");
            self.handshake.set_expired();
            self.clear_all();
            return TunnResult::Err(WireGuardError::ConnectionExpired);
        }

        if let Some(time_init_sent) = self.handshake.timer() {
            // Handshake Initiation Retransmission
            if now.checked_sub(handshake_started).unwrap() >= REKEY_ATTEMPT_TIME {
                // After REKEY_ATTEMPT_TIME ms of trying to initiate a new handshake,
                // the retries give up and cease, and clear all existing packets queued
                // up to be sent. If a packet is explicitly queued up to be sent, then
                // this timer is reset.
                tracing::error!("CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)");
                self.handshake.set_expired();
                self.clear_all();
                return TunnResult::Err(WireGuardError::ConnectionExpired);
            }

            if time_init_sent.elapsed() >= REKEY_TIMEOUT {
                // We avoid using `time` here, because it can be earlier than `time_init_sent`.
                // Once `checked_duration_since` is stable we can use that.
                // A handshake initiation is retried after REKEY_TIMEOUT + jitter ms,
                // if a response has not been received, where jitter is some random
                // value between 0 and 333 ms.
                tracing::warn!("HANDSHAKE(REKEY_TIMEOUT)");
                handshake_initiation_required = true;
            }
        } else {
            if self.timers.is_initiator() {
                // After sending a packet, if the sender was the original initiator
                // of the handshake and if the current session key is REKEY_AFTER_TIME
                // ms old, we initiate a new handshake. If the sender was the original
                // responder of the handshake, it does not re-initiate a new handshake
                // after REKEY_AFTER_TIME ms like the original initiator does.
                if session_established < data_packet_sent
                    && now.checked_sub(session_established).unwrap() >= REKEY_AFTER_TIME
                {
                    tracing::debug!("HANDSHAKE(REKEY_AFTER_TIME (on send))");
                    handshake_initiation_required = true;
                }

                // After receiving a packet, if the receiver was the original initiator
                // of the handshake and if the current session key is REJECT_AFTER_TIME
                // - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT ms old, we initiate a new
                // handshake.
                if session_established < data_packet_received
                    && now.checked_sub(session_established).unwrap()
                        >= REJECT_AFTER_TIME
                            .checked_sub(KEEPALIVE_TIMEOUT)
                            .unwrap()
                            .checked_sub(REKEY_TIMEOUT)
                            .unwrap()
                {
                    tracing::warn!(
                        "HANDSHAKE(REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - \
                        REKEY_TIMEOUT \
                        (on receive))"
                    );
                    handshake_initiation_required = true;
                }
            }

            // If we have sent a packet to a given peer but have not received a
            // packet after from that peer for (KEEPALIVE + REKEY_TIMEOUT) ms,
            // we initiate a new handshake.
            if data_packet_sent > aut_packet_received
                && now.checked_sub(aut_packet_received).unwrap()
                    >= KEEPALIVE_TIMEOUT + REKEY_TIMEOUT
                && self.timers.take_want(WANT_HANDSHAKE)
            {
                tracing::warn!("HANDSHAKE(KEEPALIVE + REKEY_TIMEOUT)");
                handshake_initiation_required = true;
            }

            if !handshake_initiation_required {
                // If a packet has been received from a given peer, but we have not sent one back
                // to the given peer in KEEPALIVE ms, we send an empty packet.
                if data_packet_received > aut_packet_sent
                    && now.checked_sub(aut_packet_sent).unwrap() >= KEEPALIVE_TIMEOUT
                    && self.timers.take_want(WANT_KEEPALIVE)
                {
                    tracing::debug!("KEEPALIVE(KEEPALIVE_TIMEOUT)");
                    keepalive_required = true;
                }

                // Persistent KEEPALIVE
                if persistent_keepalive > 0
                    && (now
                        .checked_sub(self.timers.get(TimePersistentKeepalive))
                        .unwrap()
                        >= Duration::from_secs(persistent_keepalive.into()))
                {
                    tracing::debug!("KEEPALIVE(PERSISTENT_KEEPALIVE)");
                    self.timer_tick(TimePersistentKeepalive);
                    keepalive_required = true;
                }
            }
        }

        if handshake_initiation_required {
            return self.format_handshake_initiation(dst, true);
        }

        if keepalive_required {
            return self.encapsulate(&[], dst);
        }

        TunnResult::Done
    }

    pub fn time_since_last_handshake(&self) -> Option<Duration> {
        let current_session = self.current.load(Ordering::Relaxed);
        if self.sessions[current_session % super::N_SESSIONS].is_some() {
            let duration_since_tun_start = Instant::now().duration_since(self.timers.time_started);
            let duration_since_session_established = self.timers.get(TimeSessionEstablished);

            Some(
                duration_since_tun_start
                    .checked_sub(duration_since_session_established)
                    .unwrap(),
            )
        } else {
            None
        }
    }

    pub fn persistent_keepalive(&self) -> Option<u16> {
        let keepalive = self.timers.persistent_keepalive;

        if keepalive > 0 { Some(keepalive) } else { None }
    }
}
