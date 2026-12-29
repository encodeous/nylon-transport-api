// SPDX-License-Identifier: Apache-2.0

//! Interface between nylon and the protocols that encrypt its packets.
//!
//! A protocol implements [`Transport`] (handshakes, timers) and [`Session`] (encryption). nylon provides
//! sockets, addresses, relays, routes, threads and queues.
//!
//! # Requirements for a protocol
//!
//! 1. A session is installed once, removed once and used only in between. It is installed before the
//!    message is sent that allows the peer to use it.
//! 2. [`Output::Install`] names the authenticated peer. A replayed handshake message installs nothing.
//! 3. A key never encrypts two packets with the same number. A packet is delivered at most once, only if
//!    authentic, and only on its stream.
//! 4. After a peer is removed or its key or secret changes, and after the [`Transport`] is dropped, its
//!    sessions seal and open nothing. Calls already in progress may finish.
//! 5. Input from the network causes neither panics nor unbounded memory use. State for a stream is
//!    created only for an authentic packet.
//! 6. Handshake floods do not affect sessions. Unknown senders do not use up the limits of expected peers
//!    or relays, and forged source addresses do not lock out an expected peer.
//! 7. [`Input::Connect`] is followed by [`Output::Use`] or [`Output::Unreachable`], unless the peer is
//!    removed or changed first.
//! 8. A protocol never reads a clock: time and date come from [`Now`]. The dates in handshake messages to a
//!    peer always increase, also if [`Now::date`] stands still or goes back.
//!
//! The feature `conformance` provides tests for these requirements.
//!
//! # Requirements for the caller
//!
//! - Carry out outputs in order.
//! - Call [`Transport::step`] with [`Input::Time`] at each [`Transport::deadline`], and at once after the
//!   machine has slept.
//! - Use a clock that counts sleep, see [`Time`]. Otherwise keys live too long.
//! - Check that a peer may use the source address of a decrypted packet.
//! - Accept trailing zeros after a decrypted packet: peers may add padding.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "conformance")]
pub mod conformance;

/// Identifies a peer. Chosen by the caller.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PeerId(pub u32);

/// Identifies a session. Unique within a [`Transport`] while the session exists.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SessionId(pub u32);

/// A stream within a session, with its own order, keys and counter.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Stream(pub u8);

/// Nanoseconds of a monotonic clock that also counts while the machine sleeps: `CLOCK_BOOTTIME` on Linux,
/// `CLOCK_MONOTONIC_RAW` on macOS. `std::time::Instant` stops during sleep on both. The start is arbitrary.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Time(pub u64);

/// The current time, and the only one that a protocol uses. It must not read a clock itself, so that tests
/// can simulate time.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    /// For timers and limits.
    pub time: Time,
    /// Time since the Unix epoch, for handshake messages. May be corrected at any time, also backwards.
    pub date: Duration,
}

/// Type of a datagram, determined from its first bytes and length. Not authenticated.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// For [`Input::Handshake`].
    Handshake,
    /// For [`Session::open`] of this session.
    Data(SessionId),
    /// Not a datagram of this protocol.
    Other,
}

/// Origin of a handshake message. Each kind has its own limits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    /// An unknown address.
    Stranger(SocketAddr),
    /// An address that a peer has used or that is configured for one.
    Expected(SocketAddr),
    /// Forwarded by a relay. Senders of a group share a limit.
    Relayed { group: u64 },
}

/// Input of [`Transport::step`].
#[derive(Clone, Copy)]
pub enum Input<'a> {
    /// Adds or changes a peer. Has no effect if nothing differs. Results in [`Output::Refused`], without a
    /// change, if the key is our own, belongs to another peer or is invalid, or if the secret is invalid.
    Peer {
        peer: PeerId,
        key: &'a [u8],
        /// Preshared secret.
        secret: Option<&'a [u8]>,
    },
    /// Removes a peer and its sessions.
    Remove { peer: PeerId },
    /// Requests a session. No need to repeat it.
    Connect { peer: PeerId },
    /// A datagram of [`Kind::Handshake`].
    Handshake { from: Source, datagram: &'a [u8] },
    /// [`Transport::deadline`] has passed or [`Opened::wake`] was set.
    Time,
}

/// Action for the caller. Not `Debug`, because it contains keys.
pub enum Output {
    /// Send a handshake message to the peer, or to the source of the current input if `back` is set.
    Send {
        /// `None` if the sender is not identified.
        peer: Option<PeerId>,
        /// Reply to the source of the current input.
        back: bool,
        datagram: Vec<u8>,
    },
    /// Accept packets on this session. Send on it only after [`Output::Use`].
    Install {
        peer: PeerId,
        session: Arc<dyn Session>,
        /// TAI64N timestamp of the peer's handshake, increasing with each handshake. `None` if we are the
        /// initiator.
        date: Option<[u8; 12]>,
    },
    /// Send to this peer on this session only.
    Use { peer: PeerId, session: SessionId },
    /// The session has ended. If it was in use, wait for the next [`Output::Use`].
    Remove { peer: PeerId, session: SessionId },
    /// Send an empty packet on the session in use, on any stream that the peer supports.
    Keepalive { peer: PeerId },
    /// The peer does not respond or does not exist. Drop its queued packets.
    Unreachable { peer: PeerId },
    /// The peer was not accepted, see [`Input::Peer`].
    Refused { peer: PeerId },
    /// Handshake from a key that is not a peer. For logging only: the message may be a replay.
    Unknown {
        /// Public key of the sender.
        key: Vec<u8>,
    },
}

/// A protocol instance with one key pair.
pub trait Transport: Send + Sync {
    /// Classifies a datagram.
    fn kind(&self, datagram: &[u8]) -> Kind;

    /// Processes an input and appends the resulting actions to `out`.
    fn step(&self, now: Now, input: Input<'_>, out: &mut Vec<Output>);

    /// Time of the next [`Input::Time`], if any.
    fn deadline(&self) -> Option<Time>;
}

/// Overhead of a sealed packet, in bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Room {
    pub before: usize,
    pub after: usize,
}

/// Error of [`Session::seal`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SealError {
    /// The session has ended.
    Ended,
    /// The buffer is too small or the session has no streams.
    Misused,
}

/// An authentic packet, received for the first time. The text is at the offset [`Room::before`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[must_use]
pub struct Opened {
    /// Call [`Transport::step`] with [`Input::Time`] now: the peer has confirmed the session.
    pub wake: bool,
}

/// An established session. Reports its traffic to the [`Transport`] by itself.
pub trait Session: Send + Sync {
    /// The identifier in packets that we receive.
    fn id(&self) -> SessionId;

    /// Constant for a protocol.
    fn room(&self) -> Room;

    /// Whether the protocol supports streams. The peer must support them too.
    fn streams(&self) -> bool;

    /// Encrypts in place, on a stream or on the session itself. `packet` contains the text surrounded by
    /// [`Room`]. On error it is zeroed.
    fn seal(&self, stream: Option<Stream>, packet: &mut [u8]) -> Result<(), SealError>;

    /// Authenticates and decrypts in place. Returns `None` for invalid or replayed packets, which then
    /// contain no decrypted text.
    fn open(&self, stream: Option<Stream>, packet: &mut [u8]) -> Option<Opened>;
}
