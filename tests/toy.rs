//! An insecure toy protocol without streams, to test the interface and the conformance tests.

use nylon_transport_api::*;
use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

/// A key is 5 bytes, a number that nobody else has.
type Key = [u8; 5];
const HELLO: u8 = 101;
const ANSWER: u8 = 102;
const DATA: u8 = 103;
/// Type, session, number. After the text comes a sum of 7 bytes.
const ROOM: Room = Room {
    before: 13,
    after: 7,
};
const SECOND: u64 = 1_000_000_000;

fn sum(secret: u64, about: impl Hash) -> [u8; 7] {
    let mut h = DefaultHasher::new();
    (secret, about).hash(&mut h);
    h.finish().to_be_bytes()[1..].try_into().unwrap()
}

struct ToySession {
    id: SessionId,
    theirs: u32,
    secret: u64,
    begins: bool,
    born: u64,
    next: AtomicU64,
    /// The highest number so far, and a bit for each of the 128 up to it.
    seen: Mutex<(u64, u128)>,
    heard: AtomicBool,
    ended: AtomicBool,
}

impl ToySession {
    fn mix(&self, number: u64, text: &mut [u8]) {
        let pad = sum(self.secret, (number, "pad"));
        text.iter_mut()
            .zip(pad.iter().cycle())
            .for_each(|(t, p)| *t ^= p);
    }

    fn is_new(&self, n: u64) -> bool {
        let mut seen = self.seen.lock().unwrap();
        let (top, bits) = *seen;
        *seen = if n > top {
            (
                n,
                bits.checked_shl((n - top).min(200) as u32).unwrap_or(0) | 1,
            )
        } else if top - n < 128 && bits >> (top - n) & 1 == 0 {
            (top, bits | 1 << (top - n))
        } else {
            return false;
        };
        true
    }
}

impl Session for ToySession {
    fn id(&self) -> SessionId {
        self.id
    }
    fn room(&self) -> Room {
        ROOM
    }
    fn streams(&self) -> bool {
        false
    }
    fn seal(&self, stream: Option<Stream>, packet: &mut [u8]) -> Result<(), SealError> {
        let error = if self.ended.load(SeqCst) {
            Some(SealError::Ended)
        } else {
            (stream.is_some() || packet.len() < 20).then_some(SealError::Misused)
        };
        if let Some(e) = error {
            packet.fill(0);
            return Err(e);
        }
        let number = self.next.fetch_add(1, SeqCst);
        let end = packet.len() - ROOM.after;
        packet[0] = DATA;
        packet[1..5].copy_from_slice(&self.theirs.to_be_bytes());
        packet[5..13].copy_from_slice(&number.to_be_bytes());
        self.mix(number, &mut packet[13..end]);
        let s = sum(self.secret, (&packet[..end], self.begins));
        packet[end..].copy_from_slice(&s);
        Ok(())
    }
    fn open(&self, stream: Option<Stream>, packet: &mut [u8]) -> Option<Opened> {
        if self.ended.load(SeqCst) || stream.is_some() || packet.len() < 20 {
            return None;
        }
        let end = packet.len() - ROOM.after;
        let number = u64::from_be_bytes(packet[5..13].try_into().unwrap());
        let right = sum(self.secret, (&packet[..end], !self.begins)) == packet[end..]
            && packet[0] == DATA
            && packet[1..5] == self.id.0.to_be_bytes();
        if !right || !self.is_new(number) {
            return None;
        }
        self.mix(number, &mut packet[13..end]);
        Some(Opened {
            wake: !self.heard.swap(true, SeqCst) && !self.begins,
        })
    }
}

struct Peer {
    key: Key,
    secret: Option<Vec<u8>>,
    /// Our number in the hello that waits, and when it was first and last sent.
    asked: Option<(u32, u64, u64)>,
    /// The date in the last hello of this peer.
    last: u64,
    sessions: Vec<std::sync::Arc<ToySession>>,
    using: Option<SessionId>,
}

struct State {
    peers: BTreeMap<PeerId, Peer>,
    next: u32,
    /// The date in the last hello to anybody.
    said: u64,
    due: Option<u64>,
}

struct Toy {
    key: Key,
    state: Mutex<State>,
}

impl Drop for Toy {
    fn drop(&mut self) {
        for p in self.state.lock().unwrap().peers.values() {
            p.sessions.iter().for_each(|s| s.ended.store(true, SeqCst));
        }
    }
}

impl Peer {
    fn end_all(&mut self, id: PeerId, which: impl Fn(&ToySession) -> bool, out: &mut Vec<Output>) {
        self.sessions.retain(|s| {
            if which(s) {
                s.ended.store(true, SeqCst);
                out.push(Output::Remove {
                    peer: id,
                    session: s.id,
                });
            }
            !which(s)
        });
        self.using = self
            .using
            .filter(|u| self.sessions.iter().any(|s| s.id == *u));
    }
}

impl Toy {
    fn both(&self, p: &Peer) -> u64 {
        let mut h = DefaultHasher::new();
        (self.key.min(p.key), self.key.max(p.key), &p.secret).hash(&mut h);
        h.finish()
    }

    fn hello(
        &self,
        id: PeerId,
        p: &mut Peer,
        now: Now,
        (next, said): (&mut u32, &mut u64),
        out: &mut Vec<Output>,
    ) {
        *next += 1;
        *said = (*said + 1).max(now.date.as_nanos() as u64);
        let first = p.asked.map_or(now.time.0, |a| a.1);
        p.asked = Some((*next, first, now.time.0));
        let mut m = [&[HELLO][..], &self.key, &next.to_be_bytes()].concat();
        m.extend(said.to_be_bytes());
        m.extend(sum(self.both(p), &m));
        out.push(Output::Send {
            peer: Some(id),
            back: false,
            datagram: m,
        });
    }

    fn install(
        &self,
        id: PeerId,
        p: &mut Peer,
        (ours, theirs, begins): (u32, u32, bool),
        now: Now,
        out: &mut Vec<Output>,
    ) {
        let mut h = DefaultHasher::new();
        (
            self.both(p),
            ours.min(theirs),
            ours.max(theirs),
            if begins { ours } else { theirs },
        )
            .hash(&mut h);
        let s = std::sync::Arc::new(ToySession {
            id: SessionId(ours),
            theirs,
            secret: h.finish(),
            begins,
            born: now.time.0,
            next: AtomicU64::new(1),
            seen: Mutex::new((0, 0)),
            heard: AtomicBool::new(false),
            ended: AtomicBool::new(false),
        });
        p.sessions.push(s.clone());
        let date = [&0u32.to_be_bytes()[..], &p.last.to_be_bytes()].concat();
        let date = (!begins).then(|| date.try_into().unwrap());
        out.push(Output::Install {
            peer: id,
            session: s,
            date,
        });
    }

    fn use_it(p: &mut Peer, id: PeerId, session: SessionId, out: &mut Vec<Output>) {
        p.using = Some(session);
        p.asked = None;
        out.push(Output::Use { peer: id, session });
    }
}

impl Transport for Toy {
    fn kind(&self, d: &[u8]) -> Kind {
        match (d.first(), d.len()) {
            (Some(&HELLO), 25) | (Some(&ANSWER), 16) => Kind::Handshake,
            (Some(&DATA), 20..) => {
                Kind::Data(SessionId(u32::from_be_bytes(d[1..5].try_into().unwrap())))
            }
            _ => Kind::Other,
        }
    }

    fn step(&self, now: Now, input: Input<'_>, out: &mut Vec<Output>) {
        let mut state = self.state.lock().unwrap();
        let State {
            peers,
            next,
            said,
            due,
        } = &mut *state;
        match input {
            Input::Peer { peer, key, secret } => {
                let taken = peers.iter().any(|(id, p)| *id != peer && p.key == key);
                let key: Key = match key.try_into() {
                    Ok(k) if !taken && k != self.key && k != [0; 5] => k,
                    _ => return out.push(Output::Refused { peer }),
                };
                let secret = secret.map(<[u8]>::to_vec);
                if let Some(p) = peers.get_mut(&peer) {
                    if (p.key, &p.secret) == (key, &secret) {
                        return;
                    }
                    p.end_all(peer, |_| true, out);
                }
                let (sessions, using) = (vec![], None);
                peers.insert(
                    peer,
                    Peer {
                        key,
                        secret,
                        asked: None,
                        last: 0,
                        sessions,
                        using,
                    },
                );
            }
            Input::Remove { peer } => {
                if let Some(mut p) = peers.remove(&peer) {
                    p.end_all(peer, |_| true, out);
                }
            }
            Input::Connect { peer } => match peers.get_mut(&peer) {
                Some(p) if p.asked.is_none() => self.hello(peer, p, now, (next, said), out),
                Some(_) => {}
                None => out.push(Output::Unreachable { peer }),
            },
            Input::Handshake { datagram: d, .. } if self.kind(d) == Kind::Handshake => {
                let (m, tag) = d.split_at(d.len() - 7);
                if m[0] == HELLO {
                    let Some((&id, p)) = peers.iter_mut().find(|(_, p)| p.key == m[1..6]) else {
                        return out.push(Output::Unknown {
                            key: m[1..6].to_vec(),
                        });
                    };
                    let date = u64::from_be_bytes(m[10..18].try_into().unwrap());
                    if sum(self.both(p), m) != *tag || date <= p.last {
                        return;
                    }
                    p.last = date;
                    *next += 1;
                    let (ours, theirs) = (*next, u32::from_be_bytes(m[6..10].try_into().unwrap()));
                    self.install(id, p, (ours, theirs, false), now, out);
                    let mut m = [&[ANSWER][..], &m[6..10], &ours.to_be_bytes()].concat();
                    m.extend(sum(self.both(p), &m));
                    out.push(Output::Send {
                        peer: Some(id),
                        back: true,
                        datagram: m,
                    });
                } else {
                    let word = |at: usize| u32::from_be_bytes(m[at..at + 4].try_into().unwrap());
                    let waits = |p: &Peer| p.asked.is_some_and(|a| a.0 == word(1));
                    let Some((&id, p)) = peers.iter_mut().find(|(_, p)| waits(p)) else {
                        return;
                    };
                    if sum(self.both(p), m) != *tag {
                        return;
                    }
                    self.install(id, p, (word(1), word(5), true), now, out);
                    Self::use_it(p, id, SessionId(word(1)), out);
                    out.push(Output::Keepalive { peer: id });
                }
            }
            Input::Handshake { .. } => {}
            Input::Time => {
                for (&id, p) in peers.iter_mut() {
                    p.end_all(id, |s| now.time.0 - s.born > 100 * SECOND, out);
                    let last = p
                        .sessions
                        .last()
                        .filter(|s| s.begins || s.heard.load(SeqCst));
                    if let Some(s) = last.map(|s| s.id).filter(|s| Some(*s) != p.using) {
                        Self::use_it(p, id, s, out);
                    }
                    match p.asked {
                        Some((_, first, _)) if now.time.0 - first > 30 * SECOND => {
                            p.asked = None;
                            out.push(Output::Unreachable { peer: id });
                        }
                        Some((_, _, last)) if now.time.0 - last >= 2 * SECOND => {
                            self.hello(id, p, now, (next, said), out);
                        }
                        _ => {}
                    }
                }
                *due = None;
            }
        }
        let busy = peers
            .values()
            .any(|p| p.asked.is_some() || !p.sessions.is_empty());
        *due = due.or(busy.then_some(now.time.0 + SECOND));
    }

    fn deadline(&self) -> Option<Time> {
        self.state.lock().unwrap().due.map(Time)
    }
}

struct Toys;
impl conformance::Subject for Toys {
    fn make(&self, n: u8, _now: Now) -> (Box<dyn Transport>, Vec<u8>) {
        let key = [n, 1, 2, 3, 4];
        // Two transports with one key pair have other numbers.
        static STARTS: AtomicU64 = AtomicU64::new(1);
        let next = STARTS.fetch_add(1 << 16, SeqCst) as u32;
        let state = State {
            peers: BTreeMap::new(),
            next,
            said: 0,
            due: None,
        };
        (
            Box::new(Toy {
                key,
                state: Mutex::new(state),
            }),
            key.to_vec(),
        )
    }
    fn impossible_key(&self) -> Vec<u8> {
        vec![0; 5]
    }
}

#[test]
fn the_toy_keeps_the_contract() {
    conformance::all(&Toys);
}
