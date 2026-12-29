// SPDX-License-Identifier: Apache-2.0

//! Conformance tests. [`all`] runs them with two ends and simulated time. [`Pair`] and [`End`] can be
//! reused in a protocol's own tests.

use crate::*;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

/// What a protocol gives to the tests.
pub trait Subject {
    /// A new transport with the key pair of this number, and its public key.
    fn make(&self, n: u8, now: Now) -> (Box<dyn Transport>, Vec<u8>);
    /// A key that nobody can have.
    fn impossible_key(&self) -> Vec<u8>;
}

/// The peer that each end of a [`Pair`] has.
pub const PEER: PeerId = PeerId(1);
/// What two ends may have besides their keys.
pub const SECRET: [u8; 32] = [77; 32];

/// A datagram on its way. nylon tells the stream in a header of its own.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Packet {
    pub stream: Option<Stream>,
    pub bytes: Vec<u8>,
}

/// One machine: a transport, and what nylon keeps of its outputs.
pub struct End {
    /// The date at time zero.
    pub epoch: Duration,
    pub transport: Box<dyn Transport>,
    pub key: Vec<u8>,
    /// Where the other machine takes this one to be.
    pub source: Source,
    pub sessions: BTreeMap<SessionId, (PeerId, Arc<dyn Session>)>,
    pub using: BTreeMap<PeerId, SessionId>,
    pub date: Option<[u8; 12]>,
    pub installed: usize,
    pub unreachable: Vec<PeerId>,
    pub refused: Vec<PeerId>,
    pub unknown: Vec<Vec<u8>>,
    waiting: Vec<(PeerId, Option<Stream>, Vec<u8>)>,
}

/// An address of its own for each number.
pub fn address(n: u32) -> SocketAddr {
    (Ipv4Addr::from_bits(n), 1000).into()
}

/// Seals a text for the wire.
pub fn seal(s: &dyn Session, stream: Option<Stream>, text: &[u8]) -> Result<Packet, SealError> {
    let Room { before, after } = s.room();
    let mut bytes = [&vec![0; before], text, &vec![0; after]].concat();
    let sealed = s.seal(stream, &mut bytes);
    assert!(
        sealed.is_ok() || bytes.iter().all(|b| *b == 0),
        "text left after an error"
    );
    sealed.map(|()| Packet { stream, bytes })
}

/// The text of a packet, and whether to wake the transport.
pub fn open(s: &dyn Session, packet: &Packet) -> Option<(Vec<u8>, bool)> {
    let Room { before, after } = s.room();
    let mut bytes = packet.bytes.clone();
    let opened = s.open(packet.stream, &mut bytes)?;
    Some((bytes[before..bytes.len() - after].to_vec(), opened.wake))
}

fn now(epoch: Duration, time: Time) -> Now {
    let date = epoch + Duration::from_nanos(time.0);
    Now { time, date }
}

impl End {
    /// Without a peer.
    pub fn new(subject: &dyn Subject, n: u8, time: Time) -> End {
        let epoch = Duration::from_secs(1_800_000_000);
        let (transport, key) = subject.make(n, now(epoch, time));
        End {
            epoch,
            transport,
            key,
            source: Source::Expected(address(n.into())),
            sessions: BTreeMap::new(),
            using: BTreeMap::new(),
            date: None,
            installed: 0,
            unreachable: vec![],
            refused: vec![],
            unknown: vec![],
            waiting: vec![],
        }
    }

    /// Corrects the date.
    pub fn set_date(&mut self, time: Time, date: Duration) {
        self.epoch = date - Duration::from_nanos(time.0);
    }

    /// The session to send on.
    pub fn session(&self, peer: PeerId) -> Option<&Arc<dyn Session>> {
        Some(&self.sessions[self.using.get(&peer)?].1)
    }

    /// Gives an input, carries out the outputs, and returns what leaves.
    pub fn step(&mut self, time: Time, input: Input<'_>) -> Vec<Packet> {
        let mut out = Vec::new();
        self.transport.step(now(self.epoch, time), input, &mut out);
        let mut leaves = Vec::new();
        for o in out {
            match o {
                Output::Send {
                    peer,
                    back,
                    datagram,
                } => {
                    assert!(peer.is_some() || back, "a message for nobody");
                    assert!(
                        !back || matches!(input, Input::Handshake { .. }),
                        "an answer to nobody"
                    );
                    assert_eq!(self.transport.kind(&datagram), Kind::Handshake);
                    leaves.push(Packet {
                        stream: None,
                        bytes: datagram,
                    });
                }
                Output::Install {
                    peer,
                    session,
                    date,
                } => {
                    self.installed += 1;
                    self.date = date.or(self.date);
                    let old = self.sessions.insert(session.id(), (peer, session));
                    assert!(old.is_none(), "installed twice");
                }
                Output::Use { peer, session } => {
                    assert_eq!(
                        self.sessions
                            .get(&session)
                            .expect("used before it is there")
                            .0,
                        peer
                    );
                    self.using.insert(peer, session);
                    for (p, stream, text) in std::mem::take(&mut self.waiting) {
                        if p == peer {
                            leaves.push(seal(&**self.session(p).unwrap(), stream, &text).unwrap());
                        } else {
                            self.waiting.push((p, stream, text));
                        }
                    }
                }
                Output::Remove { peer, session } => {
                    let (of, s) = self
                        .sessions
                        .remove(&session)
                        .expect("removed before it is there");
                    assert_eq!(of, peer);
                    assert_eq!(seal(&*s, None, b"x"), Err(SealError::Ended));
                    if self.using.get(&peer) == Some(&session) {
                        self.using.remove(&peer);
                    }
                }
                Output::Keepalive { peer } => {
                    let s = self
                        .session(peer)
                        .expect("an empty packet without a session");
                    leaves.push(seal(&**s, None, &[]).unwrap());
                }
                Output::Unreachable { peer } => {
                    self.unreachable.push(peer);
                    self.waiting.retain(|w| w.0 != peer);
                }
                Output::Refused { peer } => self.refused.push(peer),
                Output::Unknown { key } => self.unknown.push(key),
            }
        }
        leaves
    }

    /// Adds or changes a peer.
    pub fn set(&mut self, time: Time, peer: PeerId, key: &[u8], secret: Option<&[u8]>) {
        assert!(
            self.step(time, Input::Peer { peer, key, secret })
                .is_empty()
        );
    }

    /// Seals a text, or lets it wait and asks for a session.
    pub fn send(
        &mut self,
        time: Time,
        peer: PeerId,
        stream: Option<Stream>,
        text: &[u8],
    ) -> Vec<Packet> {
        if let Some(s) = self.session(peer) {
            return vec![seal(&**s, stream, text).unwrap()];
        }
        self.waiting.push((peer, stream, text.to_vec()));
        self.step(time, Input::Connect { peer })
    }

    /// Takes what came from `from`. Returns the text, if it was a packet, and what leaves.
    pub fn receive(
        &mut self,
        time: Time,
        from: Source,
        packet: &Packet,
    ) -> (Option<Vec<u8>>, Vec<Packet>) {
        match self.transport.kind(&packet.bytes) {
            Kind::Handshake => {
                let input = Input::Handshake {
                    from,
                    datagram: &packet.bytes,
                };
                (None, self.step(time, input))
            }
            Kind::Data(id) => {
                let opened = self.sessions.get(&id).and_then(|(_, s)| open(&**s, packet));
                match opened {
                    Some((text, true)) => (Some(text), self.step(time, Input::Time)),
                    Some((text, false)) => (Some(text), vec![]),
                    None => (None, vec![]),
                }
            }
            Kind::Other => (None, vec![]),
        }
    }
}

/// Two machines that are each other's peer.
pub struct Pair<'s> {
    pub subject: &'s dyn Subject,
    pub time: Time,
    pub ends: [End; 2],
}

impl<'s> Pair<'s> {
    /// Without a session.
    pub fn new(subject: &'s dyn Subject) -> Self {
        let time = Time(1);
        let mut ends = [1, 2].map(|n| End::new(subject, n, time));
        let keys = [ends[1].key.clone(), ends[0].key.clone()];
        for (end, key) in ends.iter_mut().zip(&keys) {
            end.set(time, PEER, key, None);
        }
        Pair {
            subject,
            time,
            ends,
        }
    }

    /// With a session that both may send on.
    pub fn connected(subject: &'s dyn Subject) -> Self {
        let mut p = Pair::new(subject);
        assert_eq!(p.talk(0, None, b"first"), [b"first"]);
        assert_eq!(p.talk(1, None, b"second"), [b"second"]);
        p
    }

    /// Carries a text from this end to the other one, and all messages that it takes. Returns the
    /// texts, but no empty ones, that the other end has got.
    pub fn talk(&mut self, from: usize, stream: Option<Stream>, text: &[u8]) -> Vec<Vec<u8>> {
        let first = self.ends[from].send(self.time, PEER, stream, text);
        let mut got = self.carry(from, first);
        std::mem::take(&mut got[1 - from])
    }

    /// Carries these packets from this end to the other one, and all that follows. Returns the
    /// texts, but no empty ones, that each end has got.
    pub fn carry(&mut self, mut from: usize, mut packets: Vec<Packet>) -> [Vec<Vec<u8>>; 2] {
        let mut got = [vec![], vec![]];
        for _ in 0..20 {
            let (to, source) = (1 - from, self.ends[from].source);
            let mut next = vec![];
            for p in &packets {
                let (text, leaves) = self.ends[to].receive(self.time, source, p);
                got[to].extend(text.filter(|t| !t.is_empty()));
                next.extend(leaves);
            }
            if next.is_empty() {
                return got;
            }
            (packets, from) = (next, to);
        }
        panic!("the two never stop talking");
    }

    /// Lets time pass, and runs the timers when they are due. What they send arrives only if the
    /// `link` is up. Returns the texts that each end has got.
    pub fn pass(&mut self, time: Duration, link: bool) -> [Vec<Vec<u8>>; 2] {
        let mut got = [vec![], vec![]];
        let end = self.time.0 + time.as_nanos() as u64;
        while self.time.0 < end {
            let due = self
                .ends
                .iter()
                .filter_map(|e| e.transport.deadline())
                .min();
            // At least a microsecond, so that this ends.
            let next = due.map_or(end, |d| d.0.max(self.time.0 + 1000)).min(end);
            self.time = Time(next);
            for i in 0..2 {
                if self.ends[i]
                    .transport
                    .deadline()
                    .is_some_and(|d| d <= self.time)
                {
                    let leaves = self.ends[i].step(self.time, Input::Time);
                    if link {
                        let new = self.carry(i, leaves);
                        got.iter_mut().zip(new).for_each(|(g, n)| g.extend(n));
                    }
                }
            }
        }
        got
    }
}

const fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Runs all tests of the contract.
pub fn all(subject: &dyn Subject) {
    packets_go_both_ways(subject);
    a_session_is_there_before_the_answer_leaves(subject);
    a_repeated_message_installs_nothing(subject);
    both_may_begin_at_once(subject);
    lost_messages_are_repeated(subject);
    each_packet_comes_out_once(subject);
    only_the_right_bytes_come_out(subject);
    many_threads_use_one_session(subject);
    nothing_passes_after_a_change(subject);
    the_same_values_change_nothing(subject);
    some_keys_are_refused(subject);
    strangers_get_no_session(subject);
    whoever_asks_hears_an_answer(subject);
    hostile_datagrams_do_nothing(subject);
    a_flood_stops_nobody_we_know(subject);
    forged_addresses_keep_nobody_out(subject);
    a_wrong_date_stops_no_handshake(subject);
    it_goes_on_for_long(subject);
}

/// The session itself, and some streams if there are any.
fn streams(s: &dyn Session) -> Vec<Option<Stream>> {
    let some = [0, 1, 17, 255].map(|n| Some(Stream(n)));
    [&[None][..], if s.streams() { &some } else { &[] }].concat()
}

fn session(p: &Pair, end: usize) -> Arc<dyn Session> {
    p.ends[end].session(PEER).expect("a session").clone()
}

fn packets_go_both_ways(subject: &dyn Subject) {
    let mut p = Pair::connected(subject);
    let [a, b] = [session(&p, 0), session(&p, 1)];
    assert_eq!((a.room(), a.streams()), (b.room(), b.streams()));
    for stream in streams(&*a) {
        for from in [0, 1] {
            for len in [1, 15, 16, 17, 1388] {
                let text = vec![len as u8; len];
                assert_eq!(p.talk(from, stream, &text), [text]);
            }
        }
        let empty = seal(&*a, stream, &[]).unwrap();
        assert_eq!(open(&*b, &empty).unwrap().0, []);
    }
    if !a.streams() {
        assert_eq!(seal(&*a, Some(Stream(0)), b"x"), Err(SealError::Misused));
    }
    let Room { before, after } = a.room();
    assert_eq!(
        a.seal(None, &mut vec![0; before + after - 1]),
        Err(SealError::Misused)
    );
}

fn a_session_is_there_before_the_answer_leaves(subject: &dyn Subject) {
    let mut p = Pair::new(subject);
    let mut packets = p.ends[0].send(p.time, PEER, None, b"x");
    for to in [1, 0, 1, 0, 1] {
        let source = p.ends[1 - to].source;
        let leaves: Vec<_> = packets
            .iter()
            .flat_map(|m| p.ends[to].receive(p.time, source, m).1)
            .collect();
        // Who may send has a session, and the other end has it already.
        if let Some(id) = p.ends[1 - to].using.get(&PEER) {
            let s = p.ends[1 - to].sessions[id].1.clone();
            let probe = seal(&*s, None, b"probe").unwrap();
            assert_eq!(
                p.ends[to].receive(p.time, source, &probe).0.unwrap(),
                b"probe"
            );
            return;
        }
        packets = leaves;
    }
    panic!("no session after five messages");
}

fn a_repeated_message_installs_nothing(subject: &dyn Subject) {
    let mut p = Pair::new(subject);
    let (mut from, mut packets, mut seen) = (0, p.ends[0].send(p.time, PEER, None, b"x"), vec![]);
    while !packets.is_empty() {
        let (to, source) = (1 - from, p.ends[from].source);
        seen.extend(packets.iter().map(|m| (to, m.clone())));
        packets = packets
            .iter()
            .flat_map(|m| p.ends[to].receive(p.time, source, m).1)
            .collect();
        from = to;
    }
    let count = |p: &Pair| (p.ends[0].installed, p.ends[1].installed);
    let before = count(&p);
    for wait in [0, 10, 300] {
        p.pass(seconds(wait), false);
        for (to, m) in &seen {
            assert_eq!(
                p.ends[*to].receive(p.time, p.ends[1 - to].source, m).0,
                None
            );
        }
        assert_eq!(count(&p), before);
    }
}

fn both_may_begin_at_once(subject: &dyn Subject) {
    let mut p = Pair::new(subject);
    let from_a = p.ends[0].send(p.time, PEER, None, b"a");
    let from_b = p.ends[1].send(p.time, PEER, None, b"b");
    let mut got = p.carry(0, from_a);
    for more in [p.carry(1, from_b), p.pass(seconds(20), true)] {
        got.iter_mut().zip(more).for_each(|(g, n)| g.extend(n));
    }
    assert_eq!(got, [[b"b"], [b"a"]]);
    for from in [0, 1] {
        assert_eq!(p.talk(from, None, b"later"), [b"later"]);
    }
}

fn lost_messages_are_repeated(subject: &dyn Subject) {
    for lost in 0..4 {
        let mut p = Pair::new(subject);
        let (mut from, mut packets) = (0, p.ends[0].send(p.time, PEER, None, b"x"));
        for _ in 0..lost {
            let source = p.ends[from].source;
            let to = &mut p.ends[1 - from];
            packets = packets
                .iter()
                .flat_map(|m| to.receive(p.time, source, m).1)
                .collect();
            from = 1 - from;
        }
        // These are lost now, and maybe the text with them.
        p.pass(seconds(30), true);
        for from in [0, 1] {
            assert_eq!(
                p.talk(from, None, b"y").last().unwrap(),
                b"y",
                "{lost} arrived"
            );
        }
    }
}

fn each_packet_comes_out_once(subject: &dyn Subject) {
    let p = Pair::connected(subject);
    let [a, b] = [session(&p, 0), session(&p, 1)];
    for stream in streams(&*a) {
        let mut packets: Vec<_> = (0..50u8)
            .map(|n| (n, seal(&*a, stream, &[n]).unwrap()))
            .collect();
        packets.swap(0, 30);
        packets.reverse();
        for (n, packet) in &packets {
            assert_eq!(open(&*b, packet).unwrap().0, [*n]);
            assert_eq!(open(&*b, packet), None, "a repeat at once");
        }
        assert!(
            packets.iter().all(|(_, m)| open(&*b, m).is_none()),
            "a repeat later"
        );
    }
}

fn only_the_right_bytes_come_out(subject: &dyn Subject) {
    let p = Pair::connected(subject);
    let [a, b] = [session(&p, 0), session(&p, 1)];
    for stream in streams(&*a) {
        let good = seal(&*a, stream, b"text").unwrap();
        assert_eq!(open(&*a, &good), None, "back to its sender");
        for other in streams(&*a).into_iter().filter(|s| *s != stream) {
            let moved = Packet {
                stream: other,
                ..good.clone()
            };
            assert_eq!(open(&*b, &moved), None, "in another stream");
        }
        for i in 0..good.bytes.len() {
            let mut bad = good.clone();
            bad.bytes[i] ^= 1;
            assert_eq!(open(&*b, &bad), None, "byte {i} changed");
            assert_eq!(
                open(
                    &*b,
                    &Packet {
                        stream,
                        bytes: good.bytes[..i].to_vec()
                    }
                ),
                None
            );
        }
        assert_eq!(open(&*b, &good).unwrap().0, b"text", "after all that");
    }
}

fn many_threads_use_one_session(subject: &dyn Subject) {
    /// Runs this in four threads at once.
    fn four<T: Send>(work: impl Fn(u32) -> Vec<T> + Sync) -> Vec<T> {
        std::thread::scope(|s| {
            let threads = [0, 1, 2, 3].map(|t| {
                s.spawn({
                    let work = &work;
                    move || work(t)
                })
            });
            threads
                .into_iter()
                .flat_map(|t| t.join().unwrap())
                .collect()
        })
    }
    let p = Pair::connected(subject);
    let [a, b] = [session(&p, 0), session(&p, 1)];
    for stream in streams(&*a) {
        let mut headers = BTreeSet::new();
        // Few in each round, since a window may be small.
        for round in 0..100 {
            let text = |t: u32, n: u32| (round * 100 + t * 10 + n).to_be_bytes();
            let sealed = four(|t| {
                (0..8)
                    .map(|n| seal(&*a, stream, &text(t, n)).unwrap())
                    .collect()
            });
            // The same header twice would be the same number twice.
            for m in &sealed {
                assert!(
                    headers.insert(m.bytes[..a.room().before].to_vec()),
                    "a number used twice"
                );
            }
            // All try all of them.
            let mut got = four(|_| {
                sealed
                    .iter()
                    .filter_map(|m| open(&*b, m))
                    .map(|o| o.0)
                    .collect()
            });
            assert_eq!(got.len(), sealed.len(), "each once");
            got.sort();
            got.dedup();
            assert_eq!(got.len(), sealed.len(), "each once");
        }
    }
}

fn nothing_passes_after_a_change(subject: &dyn Subject) {
    type Change = fn(&mut Pair);
    let changes: [Change; 4] = [
        |p| {
            assert!(
                p.ends[0]
                    .step(p.time, Input::Remove { peer: PEER })
                    .is_empty()
            );
        },
        |p| {
            let key = p.ends[1].key.clone();
            p.ends[0].set(p.time, PEER, &key, Some(&SECRET));
        },
        |p| {
            let key = End::new(p.subject, 3, p.time).key;
            p.ends[0].set(p.time, PEER, &key, None);
        },
        // The transport itself goes, as when our own key changes.
        |p| p.ends[0] = End::new(p.subject, 1, p.time),
    ];
    for change in changes {
        let mut p = Pair::connected(subject);
        let [a, b] = [session(&p, 0), session(&p, 1)];
        let used = streams(&*a);
        used.iter()
            .for_each(|s| drop(open(&*b, &seal(&*a, *s, b"x").unwrap()).unwrap()));
        let late: Vec<_> = used
            .iter()
            .map(|s| seal(&*b, *s, b"late").unwrap())
            .collect();
        change(&mut p);
        assert!(p.ends[0].refused.is_empty() && p.ends[0].sessions.is_empty());
        for (stream, late) in used.iter().zip(&late) {
            assert_eq!(seal(&*a, *stream, b"x"), Err(SealError::Ended));
            assert_eq!(open(&*a, late), None);
        }
    }

    // With a secret at one end only, nothing gets through. With the same at both, all does.
    let mut p = Pair::connected(subject);
    let keys = [p.ends[1].key.clone(), p.ends[0].key.clone()];
    p.ends[0].set(p.time, PEER, &keys[0], Some(&SECRET));
    assert!(p.talk(0, None, b"x").is_empty());
    assert_eq!(p.pass(seconds(20), true), [vec![], Vec::<Vec<u8>>::new()]);
    p.ends[1].set(p.time, PEER, &keys[1], Some(&SECRET));
    let mut got = p.pass(seconds(20), true);
    got[1].extend(p.talk(0, None, b"y"));
    assert_eq!(got[1].last().unwrap(), b"y");
}

fn the_same_values_change_nothing(subject: &dyn Subject) {
    let mut p = Pair::connected(subject);
    let (a, key) = (session(&p, 0), p.ends[1].key.clone());
    p.ends[0].set(p.time, PEER, &key, None);
    assert_eq!(session(&p, 0).id(), a.id());
    assert_eq!(p.talk(0, None, b"x"), [b"x"]);
}

fn some_keys_are_refused(subject: &dyn Subject) {
    let mut p = Pair::connected(subject);
    let (own, taken) = (p.ends[0].key.clone(), p.ends[1].key.clone());
    let short = own[..own.len() - 1].to_vec();
    let long = [&own[..], &[0]].concat();
    let other = PeerId(2);
    let bad = [own, taken, subject.impossible_key(), short, long, vec![]];
    for key in &bad {
        p.ends[0].set(p.time, other, key, None);
        assert_eq!(std::mem::take(&mut p.ends[0].refused), [other], "{key:?}");
    }
    p.ends[0].set(p.time, PEER, &bad[0], None);
    assert_eq!(p.ends[0].refused, [PEER]);
    assert_eq!(
        p.talk(0, None, b"x"),
        [b"x"],
        "a refused change changes nothing"
    );
}

fn strangers_get_no_session(subject: &dyn Subject) {
    let mut p = Pair::new(subject);
    let mut stranger = End::new(subject, 3, p.time);
    stranger.set(p.time, PEER, &p.ends[1].key, None);
    for m in stranger.send(p.time, PEER, None, b"x") {
        p.ends[1].receive(p.time, Source::Stranger(address(9)), &m);
    }
    assert_eq!(p.ends[1].installed, 0);
    assert!(p.ends[1].unknown.iter().all(|k| *k == stranger.key));
    assert_eq!(p.talk(0, None, b"x"), [b"x"]);
}

fn whoever_asks_hears_an_answer(subject: &dyn Subject) {
    let mut p = Pair::new(subject);
    let nobody = PeerId(99);
    p.ends[0].step(p.time, Input::Connect { peer: nobody });
    assert_eq!(std::mem::take(&mut p.ends[0].unreachable), [nobody]);
    // At once, and after the transport was idle for any time.
    for idle in [0, 100, 500, 530, 1000] {
        p.pass(seconds(idle), false);
        p.ends[0].send(p.time, PEER, None, b"x");
        p.pass(seconds(600), false);
        assert_eq!(
            std::mem::take(&mut p.ends[0].unreachable),
            [PEER],
            "after {idle} s"
        );
    }
    assert_eq!(p.talk(0, None, b"y"), [b"y"]);
    assert!(p.ends[0].unreachable.is_empty());
}

fn hostile_datagrams_do_nothing(subject: &dyn Subject) {
    // Real messages of another run.
    let mut other = Pair::new(subject);
    let first = other.ends[0].send(other.time, PEER, None, b"x");
    let answer = other.ends[1]
        .receive(other.time, other.ends[0].source, &first[0])
        .1;
    let rest = other.ends[0]
        .receive(other.time, other.ends[1].source, &answer[0])
        .1;
    let real: Vec<_> = [first, answer, rest]
        .concat()
        .into_iter()
        .map(|m| m.bytes)
        .collect();

    let mut bad: Vec<Vec<u8>> = vec![vec![]];
    for kind in 0..=255u8 {
        for len in [
            1, 2, 3, 4, 5, 8, 16, 31, 32, 33, 64, 92, 148, 1500, 65_535, 70_000,
        ] {
            let mut d = vec![0; len];
            d[0] = kind;
            bad.push(d);
        }
    }
    for m in &real {
        for i in 0..m.len() {
            let mut changed = m.clone();
            changed[i] ^= 0x10;
            bad.extend([changed, m[..i].to_vec()]);
        }
        bad.push([&m[..], &[0]].concat());
    }
    let mut p = Pair::connected(subject);
    let (id, installed) = (session(&p, 0).id(), p.ends[0].installed);
    for (n, bytes) in bad.into_iter().enumerate() {
        let packet = Packet {
            stream: None,
            bytes,
        };
        let from = Source::Stranger(address(n as u32));
        assert_eq!(p.ends[0].receive(p.time, from, &packet).0, None);
        // Also what `kind` would not have let through.
        p.ends[0].step(
            p.time,
            Input::Handshake {
                from,
                datagram: &packet.bytes,
            },
        );
        for stream in streams(&*session(&p, 0)) {
            assert_eq!(
                open(
                    &*session(&p, 0),
                    &Packet {
                        stream,
                        ..packet.clone()
                    }
                ),
                None
            );
        }
    }
    assert_eq!((session(&p, 0).id(), p.ends[0].installed), (id, installed));
    assert_eq!(p.talk(0, None, b"y"), [b"y"]);
}

fn a_flood_stops_nobody_we_know(subject: &dyn Subject) {
    let mut p = Pair::connected(subject);
    let mut stranger = End::new(subject, 3, p.time);
    stranger.set(p.time, PEER, &p.ends[1].key, None);
    let flood = stranger.send(p.time, PEER, None, b"x").remove(0);
    let mut known = [4, 5].map(|n| End::new(subject, n, p.time));
    for n in 0..20_000 {
        p.ends[1].receive(p.time, Source::Stranger(address(1 << 24 | n)), &flood);
        if n % 1000 == 0 {
            assert_eq!(p.talk(0, None, b"x"), [b"x"]);
            assert_eq!(p.talk(1, None, b"y"), [b"y"]);
        }
    }
    let sources = [Source::Expected(address(4)), Source::Relayed { group: 5 }];
    for (n, (end, from)) in known.iter_mut().zip(sources).enumerate() {
        end.set(p.time, PEER, &p.ends[1].key, None);
        p.ends[1].set(p.time, PeerId(10 + n as u32), &end.key, None);
        let m = end.send(p.time, PEER, None, b"x").remove(0);
        let installed = p.ends[1].installed;
        p.ends[1].receive(p.time, from, &m);
        assert_eq!(p.ends[1].installed, installed + 1, "{from:?}");
    }
}

/// Messages of somebody without a key of a peer, and damaged ones, from one expected address and from
/// many. They come all the time, and first after each pause. The peer is at an address of its own, or
/// at the one that is forged most.
fn forged_addresses_keep_nobody_out(subject: &dyn Subject) {
    for own in [5, 6] {
        let mut p = Pair::new(subject);
        p.ends[0].source = Source::Expected(address(own));
        let mut stranger = End::new(subject, 3, p.time);
        stranger.set(p.time, PEER, &p.ends[1].key, None);
        let whole = stranger.send(p.time, PEER, None, b"x").remove(0);
        let mut damaged = whole.clone();
        let middle = damaged.bytes.len() / 2;
        damaged.bytes[middle] ^= 1;
        let flood = |p: &mut Pair| {
            for n in 0..1500 {
                for (at, m) in [(6, &damaged), (6, &whole), (1 << 24 | n, &whole)] {
                    p.ends[1].receive(p.time, Source::Expected(address(at)), m);
                }
            }
        };
        flood(&mut p);
        let mut got = p.talk(0, None, b"x");
        for _ in 0..40 {
            if !got.is_empty() {
                break;
            }
            // Time passes for both, and the flood comes before what the peer sends then.
            let step = Duration::from_millis(250);
            p.time.0 += step.as_nanos() as u64;
            let answers = p.ends[1].step(p.time, Input::Time);
            let leaves = p.ends[0].step(p.time, Input::Time);
            flood(&mut p);
            got.extend(p.carry(1, answers)[1].clone());
            got.extend(p.carry(0, leaves)[1].clone());
        }
        assert_eq!(got, [b"x"], "within ten seconds, at address {own}");
    }
}

/// The date stands still, goes back a year, jumps ahead a year and comes back.
fn a_wrong_date_stops_no_handshake(subject: &dyn Subject) {
    let (date, year) = (seconds(1_800_000_000), seconds(365 * 86_400));
    for again in [false, true] {
        let mut p = Pair::new(subject);
        let key = p.ends[1].key.clone();
        let mut last = None;
        for date in [date, date, date - year, date + year, date, date] {
            if again {
                p.ends[0].step(p.time, Input::Remove { peer: PEER });
                p.ends[0].set(p.time, PEER, &key, None);
            }
            p.ends[0].set_date(p.time, date);
            assert_eq!(p.talk(0, None, b"x"), [b"x"]);
            assert!(p.ends[1].date > last, "a date that is not later");
            last = p.ends[1].date;
            // The sessions end.
            p.pass(seconds(600), false);
        }
    }
}

fn it_goes_on_for_long(subject: &dyn Subject) {
    let mut p = Pair::connected(subject);
    let first = session(&p, 0).id();
    let mut got = [0, 0];
    for n in 0..1200u32 {
        for from in [0, 1] {
            let packets = p.ends[from].send(p.time, PEER, None, &n.to_be_bytes());
            let new = p.carry(from, packets);
            got.iter_mut().zip(new).for_each(|(g, n)| *g += n.len());
        }
        let new = p.pass(seconds(1), true);
        got.iter_mut().zip(new).for_each(|(g, n)| *g += n.len());
    }
    assert_eq!(got, [1200, 1200], "nothing is lost while the link is up");
    assert_ne!(session(&p, 0).id(), first, "twenty minutes on one session");
    assert!(p.ends[0].sessions.len() < 10);
}
