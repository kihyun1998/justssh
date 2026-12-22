//! What each fuzz target checks, shared with `crates/justssh/tests/fuzz_regressions.rs`, which
//! replays every input kept in `fuzz/regressions/<target>/` through the same function.

#[path = "../../crates/justssh/tests/common/mod.rs"]
#[allow(dead_code, unused_imports, clippy::all)]
mod common;

use justssh::requests::{Env, Exec, ExitSignal, ExitStatus, PtyReq, Shell, Subsystem};
use justssh::{
    Action, AuthMethods, Client, Closed, DisconnectReason, Event, InfoRequest, Phase, Prompt,
    Server,
};
use justssh_wire::{Message, Reader};

/// Decodes `data` as a transport message and as each typed request. Whatever decodes must
/// decode again, to the same value, from its own encoding.
pub fn wire(data: &[u8]) {
    if let Ok(m) = Message::decode(data) {
        assert_eq!(Message::decode(&m.encode()).as_ref(), Ok(&m), "{data:x?}");
    }
    macro_rules! again {
        ($($t:ty),*) => {$(
            if let Ok(r) = <$t>::decode(data) {
                assert_eq!(<$t>::decode(&r.encode()).as_ref(), Ok(&r), "{data:x?}");
            }
        )*};
    }
    again!(PtyReq, Shell, Exec, Subsystem, Env, ExitStatus, ExitSignal);
}

/// Which side receives the messages, and where it stands when they start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Server,
    Client,
}

/// Where the receiving side stands, as far as this check follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Before the peer's `KEXINIT`.
    KexInit,
    /// After it, waiting for the peer's half of the exchange.
    KexReply,
    Auth,
    Round,
    Connected,
}

/// The numbers `side` takes in `state`, written from RFC 4253, 4252 and 4254 and ADR-0002 apart
/// from the table in `crates/justssh/src/transport/allowed.rs`. In `Connected`, a number not
/// listed and not known is answered with `UNIMPLEMENTED` instead.
fn takes(side: Side, state: State, n: u8) -> bool {
    let both = matches!(n, 1..=4);
    both || match (side, state) {
        (_, State::KexInit) => n == 20,
        (Side::Server, State::KexReply) => n == 30,
        (Side::Client, State::KexReply) => n == 31,
        (Side::Server, State::Auth) => matches!(n, 20 | 50),
        (Side::Server, State::Round) => matches!(n, 20 | 50 | 61),
        (Side::Client, State::Round) => false,
        (Side::Client, State::Auth) => matches!(n, 7 | 20 | 51..=53 | 60),
        (Side::Server, State::Connected) => matches!(n, 20 | 50 | 80..=82 | 90..=100 | 192 | 193),
        (Side::Client, State::Connected) => matches!(n, 20 | 80..=82 | 90..=100 | 192 | 193),
    }
}

/// The numbers counted as known: those the wire crate decodes, and 60, which the transport reads
/// by the authentication method in progress.
fn known(n: u8) -> bool {
    matches!(n, 1..=7 | 20 | 21 | 30 | 31 | 50..=53 | 60 | 80..=82 | 90..=100 | 192 | 193)
}

/// One side of a connection, receiving.
enum Endpoint {
    Server(Server),
    Client(Client),
}

impl Endpoint {
    fn process(&mut self, bytes: &[u8]) -> Vec<Action> {
        match self {
            Endpoint::Server(s) => s.process(Event::Received(bytes)),
            Endpoint::Client(c) => c.process(Event::Received(bytes)),
        }
    }

    fn phase(&self) -> Phase {
        match self {
            Endpoint::Server(s) => s.phase(),
            Endpoint::Client(c) => c.phase(),
        }
    }
}

/// The other side, which turns each payload into bytes for the receiver and, raw, reads what
/// the receiver answers.
enum Sender {
    /// Bytes before any key exchange: a version line and plaintext packets.
    Plain,
    Server(Server),
    Client(Client),
}

impl Sender {
    fn packet(&mut self, payload: &[u8]) -> Vec<u8> {
        let actions = match self {
            Sender::Plain => return common::plain_packet(payload),
            Sender::Server(s) => s.send_raw(payload),
            Sender::Client(c) => c.send_raw(payload),
        };
        writes(actions)
    }

    /// The payloads the receiver's `actions` carry, where this side reads them raw.
    fn answers(&mut self, actions: &[Action]) -> Option<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for a in actions {
            if let Action::Write(b) = a {
                let got = match self {
                    Sender::Plain => return None,
                    Sender::Server(s) => s.process(Event::Received(b)),
                    Sender::Client(c) => c.process(Event::Received(b)),
                };
                out.extend(got.into_iter().filter_map(|r| match r {
                    Action::RawReceived(p) => Some(p),
                    _ => None,
                }));
            }
        }
        Some(out)
    }
}

fn writes(actions: Vec<Action>) -> Vec<u8> {
    actions
        .into_iter()
        .filter_map(|a| match a {
            Action::Write(b) => Some(b),
            _ => None,
        })
        .flatten()
        .collect()
}

struct Input<'a> {
    rest: &'a [u8],
    payloads: usize,
}

impl<'a> Input<'a> {
    fn payload(&mut self) -> Option<&'a [u8]> {
        let [len, rest @ ..] = self.rest else {
            return None;
        };
        let len = (usize::from(*len) + 1).min(rest.len());
        if len == 0 || self.payloads == 256 {
            return None;
        }
        self.payloads += 1;
        self.rest = &rest[len..];
        Some(&rest[..len])
    }

    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(b)
    }
}

fn asked(actions: &[Action]) -> Option<bool> {
    actions.iter().rev().find_map(|a| match a {
        Action::NoneRequest(_) | Action::PasswordRequest(_) => Some(false),
        Action::KeyboardInteractiveRequest(_) | Action::InfoResponse(_) => Some(true),
        _ => None,
    })
}

struct Expected {
    user: Option<Vec<u8>>,
    password: bool,
    keyboard_interactive: bool,
    partial_success: bool,
}

impl Expected {
    fn fix_user(&mut self, user: &[u8]) -> bool {
        self.user.get_or_insert_with(|| user.to_vec()) == user
    }

    fn check(&self, actions: &[Action]) {
        for a in actions {
            let listed = match a {
                Action::NoneRequest(_) => !self.partial_success,
                Action::PasswordRequest(_) => self.password,
                Action::KeyboardInteractiveRequest(_) => self.keyboard_interactive,
                _ => true,
            };
            assert!(
                listed,
                "a method left out of the list in force, or a none after a partial success: {a:?}"
            );
        }
    }
}

fn consume(
    server: &mut Server,
    c: u8,
    round: bool,
    expected: &mut Expected,
) -> (Option<State>, Vec<Action>) {
    match c % 4 {
        0 if round => {
            let prompts = (0..c / 4 % 4)
                .map(|i| Prompt::new(vec![b'q', i], i % 2 == 0))
                .collect();
            let request = InfoRequest::new(b"n".to_vec(), b"i".to_vec(), prompts);
            (
                Some(State::Round),
                server.process(Event::AuthInfoRequest(&request)),
            )
        }
        1 => {
            let actions = server.process(Event::AuthAccepted);
            assert_eq!(server.phase(), Phase::Connected, "an accepted attempt");
            (Some(State::Connected), actions)
        }
        3 => {
            let actions = server.process(Event::AuthRefused {
                reason: DisconnectReason::BY_APPLICATION,
                description: "",
            });
            assert_eq!(server.phase(), Phase::Closed, "a refused attempt");
            (None, actions)
        }
        2 if c / 4 % 2 == 1 => {
            expected.password = c / 8 % 2 == 1;
            expected.keyboard_interactive = c / 16 % 2 == 1;
            let list = AuthMethods::new()
                .password(expected.password)
                .keyboard_interactive(expected.keyboard_interactive);
            let verdict = if c / 32 % 2 == 1 {
                expected.partial_success = true;
                Event::AuthPartialSuccess(list)
            } else {
                Event::AuthRejectedWith(list)
            };
            (Some(State::Auth), server.process(verdict))
        }
        _ => (Some(State::Auth), server.process(Event::AuthRejected)),
    }
}

fn arrive_unjudged(server: &mut Server, sender: &mut Sender, input: &mut Input<'_>) -> Vec<Action> {
    let mut keys_change = false;
    while let Some(payload) = input.payload() {
        keys_change |= payload[0] == 21;
        let left = !keys_change && matches!(Message::decode(payload), Ok(Message::Disconnect(_)));
        let actions = server.process(Event::Received(&sender.packet(payload)));
        if left {
            assert!(
                matches!(actions[..], [Action::Closed(Closed::Peer { .. })]),
                "a disconnect during a verdict: {actions:?}"
            );
            return actions;
        }
        assert!(
            actions.is_empty(),
            "a message was handled before the verdict: {payload:x?} {actions:?}"
        );
    }
    let mut actions = server.process(Event::AuthRejected);
    actions.retain(|a| !matches!(a, Action::Write(_)));
    actions
}

/// Puts one side of a connection where the first byte of `data` says, sends it the messages the
/// rest of `data` holds, and checks that a message the side does not take there ends the
/// connection, that an unknown one after authentication is answered with `UNIMPLEMENTED`, and
/// that a server ignores a `USERAUTH_REQUEST` after authentication. A server in authentication
/// offers password and keyboard-interactive, hands `none` requests over where the first byte
/// says so, and what it asks the consumer is answered from the input; a request with another
/// user name than the first must end the connection, and a method left out of the last list, or a
/// `none` after a partial success, must not reach the consumer. Returns what the receiving side
/// asked or reported along the way, its writes left out.
pub fn transport(data: &[u8]) -> Vec<Action> {
    let mut seen = Vec::new();
    let Some((&scenario, rest)) = data.split_first() else {
        return seen;
    };
    let (side, state, mut receiver, mut sender) = match scenario % 6 {
        0 => {
            let mut server = common::server();
            server.process(Event::Connected);
            server.process(Event::Received(common::CLIENT_VERSION));
            (
                Side::Server,
                State::KexInit,
                Endpoint::Server(server),
                Sender::Plain,
            )
        }
        1 => {
            let mut client = common::client();
            client.process(Event::Connected);
            client.process(Event::Received(b"SSH-2.0-test\r\n"));
            (
                Side::Client,
                State::KexInit,
                Endpoint::Client(client),
                Sender::Plain,
            )
        }
        2 => {
            let mut server = common::server_with(|b| {
                b.keyboard_interactive(true)
                    .none_requests(scenario / 6 % 2 == 1)
            });
            let mut client = common::client();
            common::pump(&mut server, &mut client, usize::MAX);
            client.set_raw_receive(true);
            (
                Side::Server,
                State::Auth,
                Endpoint::Server(server),
                Sender::Client(client),
            )
        }
        3 => {
            let (mut server, mut client) = (common::server(), common::client());
            common::pump(&mut server, &mut client, usize::MAX);
            (
                Side::Client,
                State::Auth,
                Endpoint::Client(client),
                Sender::Server(server),
            )
        }
        4 => {
            let (server, client) = common::connected();
            (
                Side::Server,
                State::Connected,
                Endpoint::Server(server),
                Sender::Client(client),
            )
        }
        _ => {
            let (mut server, client) = common::authenticated_pair();
            server.set_raw_receive(true);
            (
                Side::Client,
                State::Connected,
                Endpoint::Client(client),
                Sender::Server(server),
            )
        }
    };
    let mut state = state;
    let mut expected = Expected {
        user: None,
        password: true,
        keyboard_interactive: true,
        partial_success: false,
    };
    let mut input = Input { rest, payloads: 0 };
    while let Some(payload) = input.payload() {
        let n = payload[0];
        let mut actions = receiver.process(&sender.packet(payload));
        let closed = receiver.phase() == Phase::Closed;
        let unknown = state == State::Connected && !known(n);
        let ignored = (side, state, n) == (Side::Server, State::Connected, 50);
        assert!(
            closed || takes(side, state, n) || unknown,
            "{side:?} in {state:?} took message {n}: {data:x?}"
        );
        assert!(
            !(closed && (unknown || ignored)),
            "{side:?} in {state:?} ended the connection on message {n}: {data:x?}"
        );
        if side == Side::Server
            && matches!(state, State::Auth | State::Round)
            && n == 50
            && let Ok(user) = Reader::new(&payload[1..]).string()
        {
            assert!(
                expected.fix_user(user) || closed,
                "a request changed the user name: {data:x?}"
            );
        }
        state = match (state, n) {
            (State::Round, 50 | 61) => State::Auth,
            (s, _) => s,
        };
        let mut written = Vec::new();
        loop {
            expected.check(&actions);
            let ask = asked(&actions);
            for a in actions {
                match a {
                    Action::Write(b) => written.push(Action::Write(b)),
                    a => seen.push(a),
                }
            }
            let Some(round) = ask else {
                break;
            };
            let (Endpoint::Server(server), Some(c)) = (&mut receiver, input.byte()) else {
                return seen;
            };
            if c / 64 % 2 == 1 {
                let actions = arrive_unjudged(server, &mut sender, &mut input);
                expected.check(&actions);
                seen.extend(actions);
                return seen;
            }
            let next;
            (next, actions) = consume(server, c, round, &mut expected);
            state = next.unwrap_or(state);
        }
        if receiver.phase() == Phase::Closed {
            return seen;
        }
        let answers = sender.answers(&written);
        if unknown && let Some(answers) = &answers {
            assert!(
                answers.iter().any(|p| p.first() == Some(&3)),
                "{side:?} in {state:?} did not answer message {n} with UNIMPLEMENTED: {data:x?}"
            );
        }
        if ignored {
            assert_eq!(
                answers,
                Some(Vec::new()),
                "a server answered a USERAUTH_REQUEST after authentication: {data:x?}"
            );
        }
        state = match (state, n) {
            (State::KexReply, 30 | 31) | (State::KexReply, 21) => return seen,
            (_, 20) => State::KexReply,
            (s, _) => s,
        };
    }
    seen
}
