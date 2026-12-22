//! `accept` under a deadline, against peers that stop reading, and its verdicts against
//! `connect`.

use std::future::Future;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use justssh::{
    Action, AuthMethods, Client, ClientConfig, Closed, DisconnectReason, Error, Event, HostKey,
    InfoRequest, Phase, Prompt, Server, ServerConfig, ServerConfigBuilder, Zeroizing,
};
use justssh_tokio::{
    Accepted, Attempt, AuthMethod, AuthRequest, ClientHandler, Connected, Deadlines, Login,
    LoginHandler, Opened, Verdict,
};
use justssh_wire::{Message, UserauthRequest, Writer, number};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

fn config() -> ServerConfig {
    builder().build()
}

fn kbd_config() -> ServerConfig {
    builder().password(false).keyboard_interactive(true).build()
}

fn builder() -> ServerConfigBuilder {
    ServerConfig::builder(HostKey::ed25519_from_seed(Zeroizing::new([7; 32])))
}

/// How `accept` on `io` ended under a 200 ms deadline on authentication, failing the test if it
/// has not ended after ten seconds.
async fn closed_within_the_deadline(io: DuplexStream) -> Closed {
    let mut server = Server::new(config());
    let accepted = tokio::time::timeout(
        Duration::from_secs(10),
        justssh_tokio::accept(
            io,
            &mut server,
            &Deadlines::new().phase(Phase::Auth, Duration::from_millis(200)),
            |_| async { Verdict::Accept(()) },
        ),
    )
    .await
    .expect("accept is still waiting")
    .unwrap();
    match accepted {
        Accepted::Closed(closed) => closed,
        other => panic!("{other:?}"),
    }
}

const ENDED_BY_THE_DEADLINE: Closed = Closed::Local {
    reason: DisconnectReason::BY_APPLICATION,
    error: Error::DeadlineExceeded,
    phase: Phase::Handshake,
};

#[tokio::test]
async fn a_deadline_ends_accept_even_when_the_peer_reads_nothing() {
    // A pipe too small for the server's first flight, whose other end never reads.
    let (_peer, io) = tokio::io::duplex(8);
    assert_eq!(closed_within_the_deadline(io).await, ENDED_BY_THE_DEADLINE);
}

#[tokio::test]
async fn a_deadline_passing_while_reading_ends_accept_when_the_disconnect_cannot_be_written() {
    // The peer takes the server's first flight, then neither sends nor reads; the pipe has no
    // room for the DISCONNECT that follows.
    let flight: usize = Server::new(config())
        .process(Event::Connected)
        .iter()
        .map(|a| match a {
            Action::Write(b) => b.len(),
            _ => 0,
        })
        .sum();
    let (mut peer, io) = tokio::io::duplex(16);
    let reader = tokio::spawn(async move {
        let mut first = vec![0; flight];
        peer.read_exact(&mut first).await.unwrap();
        std::future::pending::<()>().await;
        drop(peer);
    });
    assert_eq!(closed_within_the_deadline(io).await, ENDED_BY_THE_DEADLINE);
    reader.abort();
}

struct Handler;

impl ClientHandler for Handler {
    async fn check_host_key(&mut self, _key: &[u8]) -> bool {
        true
    }

    async fn answer(&mut self, _request: &InfoRequest) -> Vec<Zeroizing<Vec<u8>>> {
        Vec::new()
    }
}

struct Run {
    accepted: Accepted<DuplexStream, ()>,
    connected: Connected<DuplexStream>,
    asked: usize,
}

async fn run<Fut>(max_auth_tries: u32, deadlines: Deadlines, verdict: fn() -> Fut) -> Run
where
    Fut: Future<Output = Verdict<()>> + Send + 'static,
{
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        let config = ServerConfig::builder(HostKey::ed25519_from_seed(Zeroizing::new([7; 32])))
            .max_auth_tries(NonZeroU32::new(max_auth_tries).unwrap())
            .build();
        let mut server = Server::new(config);
        let mut asked = 0;
        let accepted = justssh_tokio::accept(server_io, &mut server, &deadlines, |_| {
            asked += 1;
            verdict()
        })
        .await
        .unwrap();
        (accepted, asked)
    });
    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    let connected = tokio::time::timeout(
        Duration::from_secs(10),
        justssh_tokio::connect(
            client_io,
            &mut client,
            &Deadlines::new(),
            &[AuthMethod::Password(Zeroizing::new(b"pw".to_vec()))],
            &mut Handler,
        ),
    )
    .await
    .expect("connect is still waiting")
    .unwrap();
    let (accepted, asked) = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("accept is still waiting")
        .unwrap();
    Run {
        accepted,
        connected,
        asked,
    }
}

const REFUSAL: &str = "대상 서버가 저장된 자격 증명을 거절했습니다";

async fn refuse() -> Verdict<()> {
    Verdict::Refuse {
        reason: DisconnectReason::BY_APPLICATION,
        description: REFUSAL.to_owned(),
    }
}

fn assert_refused(run: Run) {
    match run.connected {
        Connected::Closed(Closed::Peer {
            reason,
            description,
            phase,
        }) => {
            assert_eq!(reason, DisconnectReason::BY_APPLICATION);
            assert_eq!(description, REFUSAL);
            assert_eq!(phase, Phase::Auth);
        }
        other => panic!("the client did not read the refusal: {other:?}"),
    }
    match run.accepted {
        Accepted::Closed(closed) => assert_eq!(
            closed,
            Closed::Requested {
                reason: DisconnectReason::BY_APPLICATION,
                phase: Phase::Auth,
            }
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(run.asked, 1);
}

#[tokio::test]
async fn a_refusal_reaches_the_client_with_its_reason_and_description_as_given() {
    assert_refused(run(6, Deadlines::new(), refuse).await);
}

#[tokio::test]
async fn a_refusal_at_a_limit_of_one_still_carries_its_own_description() {
    assert_refused(run(1, Deadlines::new(), refuse).await);
}

#[tokio::test]
async fn a_rejection_at_a_limit_of_one_still_ends_in_too_many_authentication_failures() {
    let run = run(1, Deadlines::new(), || async { Verdict::Reject }).await;
    match run.connected {
        Connected::Closed(Closed::Peer {
            reason,
            description,
            ..
        }) => {
            assert_eq!(reason, DisconnectReason::PROTOCOL_ERROR);
            assert_eq!(description, "too many authentication failures");
        }
        other => panic!("{other:?}"),
    }
    assert!(
        matches!(
            run.accepted,
            Accepted::Closed(Closed::Local {
                error: Error::TooManyAuthFailures,
                ..
            })
        ),
        "{:?}",
        run.accepted
    );
    assert_eq!(run.asked, 1);
}

#[tokio::test]
async fn an_accepted_password_authenticates_both_sides() {
    let run = run(1, Deadlines::new(), || async { Verdict::Accept(()) }).await;
    assert!(
        matches!(run.connected, Connected::Authenticated { .. }),
        "{:?}",
        run.connected
    );
    assert!(
        matches!(run.accepted, Accepted::Authenticated { .. }),
        "{:?}",
        run.accepted
    );
    assert_eq!(run.asked, 1);
}

#[tokio::test]
async fn a_refusal_just_inside_the_auth_deadline_still_carries_its_own_description() {
    let deadlines = Deadlines::new().phase(Phase::Auth, Duration::from_secs(2));
    assert_refused(
        run(1, deadlines, || async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            refuse().await
        })
        .await,
    );
}

#[tokio::test]
async fn a_refusal_that_comes_after_the_auth_deadline_ends_in_the_deadline() {
    let deadlines = Deadlines::new().phase(Phase::Auth, Duration::from_millis(500));
    let run = run(1, deadlines, || async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        refuse().await
    })
    .await;
    match run.connected {
        Connected::Closed(Closed::Peer {
            reason,
            description,
            ..
        }) => {
            assert_eq!(reason, DisconnectReason::BY_APPLICATION);
            assert_eq!(description, "deadline exceeded");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        match run.accepted {
            Accepted::Closed(closed) => closed,
            other => panic!("{other:?}"),
        },
        Closed::Local {
            reason: DisconnectReason::BY_APPLICATION,
            error: Error::DeadlineExceeded,
            phase: Phase::Auth,
        }
    );
}

#[derive(Default)]
struct Answering {
    rounds: Vec<InfoRequest>,
    short: bool,
    stall: Option<Duration>,
}

impl ClientHandler for Answering {
    async fn check_host_key(&mut self, _key: &[u8]) -> bool {
        true
    }

    async fn answer(&mut self, request: &InfoRequest) -> Vec<Zeroizing<Vec<u8>>> {
        if let Some(stall) = self.stall {
            tokio::time::sleep(stall).await;
        }
        self.rounds.push(request.clone());
        let mut answers: Vec<_> = request
            .prompts()
            .iter()
            .map(|p| Zeroizing::new([ANSWER, p.text()].concat()))
            .collect();
        if self.short {
            answers.pop();
        }
        answers
    }
}

const ANSWER: &[u8] = b"answer:";

fn rounds() -> Vec<InfoRequest> {
    vec![
        InfoRequest::new(
            b"upstream".to_vec(),
            b"enter both".to_vec(),
            vec![
                Prompt::new(b"Password: ".to_vec(), false),
                Prompt::new(b"OTP: ".to_vec(), true),
            ],
        ),
        InfoRequest::new(
            Vec::new(),
            Vec::new(),
            vec![Prompt::new(b"again: ".to_vec(), false)],
        ),
    ]
}

struct KeyboardInteractiveRun {
    accepted: std::io::Result<Accepted<DuplexStream, ()>>,
    heard: Vec<Vec<Vec<u8>>>,
    connected: std::io::Result<Connected<DuplexStream>>,
    handler: Answering,
    took: Duration,
}

async fn keyboard_interactive_run(
    deadlines: Deadlines,
    handler: Answering,
    round_limit: Option<Duration>,
) -> KeyboardInteractiveRun {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        let config = kbd_config();
        let mut server = Server::new(config);
        let heard = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = heard.clone();
        let start = tokio::time::Instant::now();
        let accepted = justssh_tokio::accept(server_io, &mut server, &deadlines, move |request| {
            let heard = record.clone();
            async move {
                let AuthRequest::KeyboardInteractive(request, mut challenge) = request else {
                    return Verdict::Reject;
                };
                assert_eq!(request.user(), b"alice");
                for round in rounds() {
                    let asked = match round_limit {
                        Some(limit) => {
                            match tokio::time::timeout(limit, challenge.ask(round)).await {
                                Ok(asked) => asked,
                                Err(_) => return refuse().await,
                            }
                        }
                        None => challenge.ask(round).await,
                    };
                    let Some(response) = asked else {
                        return Verdict::Reject;
                    };
                    heard.lock().unwrap().push(
                        response
                            .answers()
                            .iter()
                            .map(|a| a.to_vec())
                            .collect::<Vec<_>>(),
                    );
                }
                Verdict::Accept(())
            }
        })
        .await;
        let took = start.elapsed();
        let heard = heard.lock().unwrap().clone();
        (accepted, heard, took)
    });
    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    let mut handler = handler;
    let connected = tokio::time::timeout(
        Duration::from_secs(10),
        justssh_tokio::connect(
            client_io,
            &mut client,
            &Deadlines::new(),
            &[AuthMethod::KeyboardInteractive],
            &mut handler,
        ),
    )
    .await
    .expect("connect is still waiting");
    let (accepted, heard, took) = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("accept is still waiting")
        .unwrap();
    KeyboardInteractiveRun {
        accepted,
        heard,
        connected,
        handler,
        took,
    }
}

#[tokio::test]
async fn keyboard_interactive_rounds_reach_the_client_and_their_answers_the_callback() {
    let KeyboardInteractiveRun {
        accepted,
        heard,
        connected,
        handler,
        ..
    } = keyboard_interactive_run(Deadlines::new(), Answering::default(), None).await;
    assert!(
        matches!(accepted, Ok(Accepted::Authenticated { .. })),
        "{accepted:?}"
    );
    assert!(
        matches!(connected, Ok(Connected::Authenticated { .. })),
        "{connected:?}"
    );
    assert_eq!(handler.rounds, rounds());
    let answered: Vec<Vec<_>> = rounds()
        .iter()
        .map(|r| {
            r.prompts()
                .iter()
                .map(|p| [ANSWER, p.text()].concat())
                .collect()
        })
        .collect();
    assert_eq!(heard, answered);
}

#[tokio::test]
async fn a_connection_ending_while_answers_are_awaited_ends_accept_without_the_verdict() {
    let handler = Answering {
        short: true,
        ..Answering::default()
    };
    let KeyboardInteractiveRun {
        accepted, heard, ..
    } = keyboard_interactive_run(Deadlines::new(), handler, None).await;
    assert!(
        matches!(
            accepted,
            Ok(Accepted::Closed(Closed::Peer {
                phase: Phase::Auth,
                ..
            }))
        ),
        "{accepted:?}"
    );
    assert!(heard.is_empty(), "{heard:?}");
}

#[tokio::test]
async fn a_deadline_passing_while_answers_are_awaited_ends_accept() {
    let handler = Answering {
        stall: Some(Duration::from_secs(2)),
        ..Answering::default()
    };
    let deadlines = Deadlines::new().phase(Phase::Auth, Duration::from_millis(500));
    let KeyboardInteractiveRun {
        accepted, heard, ..
    } = keyboard_interactive_run(deadlines, handler, None).await;
    match accepted {
        Ok(Accepted::Closed(closed)) => assert_eq!(
            closed,
            Closed::Local {
                reason: DisconnectReason::BY_APPLICATION,
                error: Error::DeadlineExceeded,
                phase: Phase::Auth,
            }
        ),
        other => panic!("{other:?}"),
    }
    assert!(heard.is_empty(), "{heard:?}");
}

#[tokio::test]
async fn a_verdict_given_while_the_client_owes_answers_ends_the_attempt_at_once() {
    let handler = Answering {
        stall: Some(Duration::from_secs(3)),
        ..Answering::default()
    };
    let run =
        keyboard_interactive_run(Deadlines::new(), handler, Some(Duration::from_millis(300))).await;
    match run.accepted {
        Ok(Accepted::Closed(closed)) => assert_eq!(
            closed,
            Closed::Requested {
                reason: DisconnectReason::BY_APPLICATION,
                phase: Phase::Auth,
            }
        ),
        other => panic!("{other:?}"),
    }
    assert!(run.took < Duration::from_secs(2), "{:?}", run.took);
    assert!(run.heard.is_empty(), "{:?}", run.heard);
}

async fn drive(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    client: &mut Client,
    mut actions: Vec<Action>,
    done: impl Fn(&Client, &[Action]) -> bool,
) -> Vec<Action> {
    let mut buf = vec![0; 1 << 16];
    let mut seen = Vec::new();
    loop {
        let mut next = Vec::new();
        for action in actions {
            match action {
                Action::Write(bytes) => io.write_all(&bytes).await.unwrap(),
                Action::VerifyHostKey { .. } => next.extend(client.process(Event::HostKeyAccepted)),
                other => seen.push(other),
            }
        }
        if !next.is_empty() {
            actions = next;
            continue;
        }
        if done(client, &seen) {
            return seen;
        }
        let n = io.read(&mut buf).await.unwrap();
        assert!(n > 0, "the server closed the stream; saw {seen:?}");
        actions = client.process(Event::Received(&buf[..n]));
    }
}

async fn client_at_auth(io: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> Client {
    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    let first = client.process(Event::Connected);
    drive(io, &mut client, first, |c, _| c.phase() == Phase::Auth).await;
    client
}

async fn get_a_round(io: &mut (impl AsyncRead + AsyncWrite + Unpin), client: &mut Client) {
    let start = client.auth_keyboard_interactive();
    drive(io, client, start, |_, seen| {
        seen.iter()
            .any(|a| matches!(a, Action::KeyboardInteractive(_)))
    })
    .await;
}

async fn in_place_of_answers(
    in_place: impl FnOnce(&mut Client) -> Vec<Action>,
) -> (Vec<Action>, Accepted<DuplexStream, ()>, u32) {
    let (server_io, mut io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        let config = kbd_config();
        let mut server = Server::new(config);
        let mut attempts = 0;
        let accepted =
            justssh_tokio::accept(server_io, &mut server, &Deadlines::new(), |request| {
                attempts += 1;
                let first = attempts == 1;
                async move {
                    let AuthRequest::KeyboardInteractive(_, mut challenge) = request else {
                        return Verdict::Reject;
                    };
                    if !first {
                        return Verdict::Accept(());
                    }
                    match challenge.ask(rounds().remove(0)).await {
                        Some(_) => Verdict::Accept(()),
                        None => Verdict::Reject,
                    }
                }
            })
            .await
            .unwrap();
        (accepted, attempts)
    });
    let client_side = async {
        let mut client = client_at_auth(&mut io).await;
        get_a_round(&mut io, &mut client).await;
        let sent = in_place(&mut client);
        let seen = drive(&mut io, &mut client, sent, |c, seen| {
            c.phase() == Phase::Connected
                || seen.iter().any(|a| matches!(a, Action::AuthFailure { .. }))
        })
        .await;
        if client.phase() != Phase::Connected {
            let again = client.auth_keyboard_interactive();
            drive(&mut io, &mut client, again, |c, _| {
                c.phase() == Phase::Connected
            })
            .await;
        }
        seen
    };
    let seen = tokio::time::timeout(Duration::from_secs(10), client_side)
        .await
        .expect("the client is still waiting");
    let (accepted, attempts) = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("accept is still waiting")
        .unwrap();
    (seen, accepted, attempts)
}

#[tokio::test]
async fn garbled_answers_fail_the_attempt_and_the_next_attempt_is_judged() {
    let (seen, accepted, attempts) = in_place_of_answers(|client| {
        let short = rounds()[0].prompts().len() - 1;
        let mut garbled = Writer::new();
        garbled.u8(number::USERAUTH_INFO_RESPONSE).u32(short as u32);
        for _ in 0..short {
            garbled.string(b"x");
        }
        client.send_raw(&garbled.into_bytes())
    })
    .await;
    assert!(
        seen.iter().any(|a| matches!(
            a,
            Action::AuthFailure { methods, partial_success: false } if methods == &["keyboard-interactive"]
        )),
        "{seen:?}"
    );
    assert!(
        matches!(accepted, Accepted::Authenticated { .. }),
        "{accepted:?}"
    );
    assert_eq!(attempts, 2);
}

#[tokio::test]
async fn a_new_request_in_place_of_the_answers_abandons_the_attempt_and_is_judged() {
    let (seen, accepted, attempts) = in_place_of_answers(|client| {
        let request = Message::UserauthRequest(UserauthRequest::new(
            b"alice".to_vec(),
            "ssh-connection",
            "keyboard-interactive",
            vec![0; 8],
        ));
        client.send_raw(&request.encode())
    })
    .await;
    assert!(
        !seen.iter().any(|a| matches!(a, Action::AuthFailure { .. })),
        "{seen:?}"
    );
    assert!(
        matches!(accepted, Accepted::Authenticated { .. }),
        "{accepted:?}"
    );
    assert_eq!(attempts, 2);
}

#[derive(Debug)]
struct Gate {
    io: DuplexStream,
    broken: Arc<AtomicBool>,
    shut: Arc<AtomicBool>,
    held: Arc<Mutex<Vec<usize>>>,
}

impl Gate {
    fn new(io: DuplexStream) -> Self {
        Gate {
            io,
            broken: Arc::default(),
            shut: Arc::default(),
            held: Arc::default(),
        }
    }
}

impl AsyncRead for Gate {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.broken.load(Ordering::SeqCst) {
            return Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()));
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Gate {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.shut.load(Ordering::SeqCst) {
            self.held.lock().unwrap().push(buf.len());
            return Poll::Pending;
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn a_deadline_cutting_a_rounds_write_ends_accept_without_writing_again() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let gate = Gate::new(server_io);
    let (shut, held) = (gate.shut.clone(), gate.held.clone());
    let server = tokio::spawn(async move {
        let config = kbd_config();
        let mut server = Server::new(config);
        let deadlines = Deadlines::new().phase(Phase::Auth, Duration::from_millis(500));
        justssh_tokio::accept(gate, &mut server, &deadlines, move |request| {
            let shut = shut.clone();
            async move {
                let AuthRequest::KeyboardInteractive(_, mut challenge) = request else {
                    return Verdict::Reject;
                };
                shut.store(true, Ordering::SeqCst);
                challenge.ask(rounds().remove(0)).await;
                Verdict::Accept(())
            }
        })
        .await
    });
    let client = tokio::spawn(async move {
        let mut client = Client::new(ClientConfig::builder(b"alice").build());
        justssh_tokio::connect(
            client_io,
            &mut client,
            &Deadlines::new(),
            &[AuthMethod::KeyboardInteractive],
            &mut Answering::default(),
        )
        .await
    });
    let accepted = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("accept is still waiting")
        .unwrap();
    match accepted {
        Ok(Accepted::Closed(closed)) => assert_eq!(
            closed,
            Closed::Local {
                reason: DisconnectReason::BY_APPLICATION,
                error: Error::DeadlineExceeded,
                phase: Phase::Auth,
            }
        ),
        other => panic!("{other:?}"),
    }
    let held = held.lock().unwrap().clone();
    assert!(!held.is_empty(), "the round was never written");
    assert!(held.iter().all(|&n| n == held[0]), "{held:?}");
    client.abort();
}

fn accept_recording<R: Send + 'static>(
    io: DuplexStream,
    config: ServerConfig,
    mut judge: impl FnMut(&AuthRequest) -> (R, Verdict<()>) + Send + 'static,
) -> tokio::task::JoinHandle<(Accepted<DuplexStream, ()>, Vec<R>)> {
    tokio::spawn(async move {
        let mut server = Server::new(config);
        let mut asked = Vec::new();
        let accepted = justssh_tokio::accept(io, &mut server, &Deadlines::new(), |request| {
            let (record, verdict) = judge(&request);
            asked.push(record);
            async { verdict }
        })
        .await
        .unwrap();
        (accepted, asked)
    })
}

async fn authenticated<R>(
    server: tokio::task::JoinHandle<(Accepted<DuplexStream, ()>, Vec<R>)>,
) -> Vec<R> {
    let (accepted, asked) = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("accept is still waiting")
        .unwrap();
    assert!(
        matches!(accepted, Accepted::Authenticated { .. }),
        "{accepted:?}"
    );
    asked
}

#[tokio::test]
async fn a_none_answered_with_a_list_leads_the_client_to_a_method_in_it() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let config = builder()
        .keyboard_interactive(true)
        .none_requests(true)
        .build();
    let server = accept_recording(server_io, config, |request| match request {
        AuthRequest::None(r) => (
            ("none", r.user().to_vec()),
            Verdict::RejectWith(AuthMethods::new().password(true)),
        ),
        AuthRequest::Password(r) => (("password", r.user().to_vec()), Verdict::Accept(())),
        AuthRequest::KeyboardInteractive(r, _) => {
            (("keyboard-interactive", r.user().to_vec()), Verdict::Reject)
        }
        other => panic!("{other:?}"),
    });
    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    let connected = tokio::time::timeout(
        Duration::from_secs(10),
        justssh_tokio::connect(
            client_io,
            &mut client,
            &Deadlines::new(),
            &[
                AuthMethod::KeyboardInteractive,
                AuthMethod::Password(Zeroizing::new(b"pw".to_vec())),
            ],
            &mut Handler,
        ),
    )
    .await
    .expect("connect is still waiting")
    .unwrap();
    assert!(
        matches!(connected, Connected::Authenticated { .. }),
        "{connected:?}"
    );
    assert_eq!(
        authenticated(server).await,
        [("none", b"alice".to_vec()), ("password", b"alice".to_vec())]
    );
}

#[tokio::test]
async fn a_password_answered_with_partial_success_goes_on_to_a_keyboard_interactive_login() {
    let (server_io, mut io) = tokio::io::duplex(1 << 16);
    let config = builder().keyboard_interactive(true).build();
    let server = accept_recording(server_io, config, |request| match request {
        AuthRequest::Password(_) => (
            "password",
            Verdict::PartialSuccess(AuthMethods::new().keyboard_interactive(true)),
        ),
        AuthRequest::KeyboardInteractive(..) => ("keyboard-interactive", Verdict::Accept(())),
        other => panic!("{other:?}"),
    });
    let client_side = async {
        let mut client = client_at_auth(&mut io).await;
        let password = client.auth_password(Zeroizing::new(b"pw".to_vec()));
        let seen = drive(&mut io, &mut client, password, |_, seen| {
            seen.iter().any(|a| matches!(a, Action::AuthFailure { .. }))
        })
        .await;
        let next = client.auth_keyboard_interactive();
        drive(&mut io, &mut client, next, |c, _| {
            c.phase() == Phase::Connected
        })
        .await;
        seen
    };
    let seen = tokio::time::timeout(Duration::from_secs(10), client_side)
        .await
        .expect("the client is still waiting");
    assert!(
        seen.iter().any(|a| matches!(
            a,
            Action::AuthFailure { methods, partial_success: true } if methods == &["keyboard-interactive"]
        )),
        "{seen:?}"
    );
    assert_eq!(
        authenticated(server).await,
        ["password", "keyboard-interactive"]
    );
}

const SAID: &str = "로그인 시간 3분이 지났습니다. 다시 접속하세요";
const SAID_FOR_ALL: &str = "접속 제한 시간이 지났습니다";

impl LoginHandler for Handler {
    async fn check_host_key(&mut self, _key: &[u8]) -> bool {
        true
    }
}

async fn silent_client(deadlines: Deadlines) -> (Closed, Closed) {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(async move {
        let mut server = Server::new(config());
        justssh_tokio::accept(server_io, &mut server, &deadlines, |_| async {
            Verdict::Accept(())
        })
        .await
        .unwrap()
    });
    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    let opened = tokio::time::timeout(
        Duration::from_secs(10),
        Login::open(client_io, &mut client, &Deadlines::new(), Handler),
    )
    .await
    .expect("the login is still opening")
    .unwrap();
    let mut login = match opened {
        Opened::Ready(login) => login,
        Opened::Closed(closed) => panic!("{closed:?}"),
        _ => panic!("not opened"),
    };
    let local = match tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("accept is still waiting")
        .unwrap()
    {
        Accepted::Closed(closed) => closed,
        other => panic!("{other:?}"),
    };
    let peer = match login.none().await.unwrap() {
        Attempt::Closed(closed) => closed,
        other => panic!("{other:?}"),
    };
    (local, peer)
}

fn assert_said(peer: Closed, description: &str) {
    assert_eq!(
        peer,
        Closed::Peer {
            reason: DisconnectReason::BY_APPLICATION,
            description: description.to_owned(),
            phase: Phase::Auth,
        }
    );
}

const ENDED_IN_AUTH_BY_THE_DEADLINE: Closed = Closed::Local {
    reason: DisconnectReason::BY_APPLICATION,
    error: Error::DeadlineExceeded,
    phase: Phase::Auth,
};

#[tokio::test]
async fn a_deadline_passing_while_the_client_sends_nothing_tells_it_the_text_for_every_phase() {
    let (local, peer) = silent_client(
        Deadlines::new()
            .phase(Phase::Auth, Duration::from_millis(300))
            .saying(SAID_FOR_ALL),
    )
    .await;
    assert_eq!(local, ENDED_IN_AUTH_BY_THE_DEADLINE);
    assert_said(peer, SAID_FOR_ALL);
}

#[tokio::test]
async fn the_text_of_the_deadline_that_passed_beats_a_later_one_and_the_text_for_every_phase() {
    let (local, peer) = silent_client(
        Deadlines::new()
            .saying(SAID_FOR_ALL)
            .phase_saying(Phase::Connected, Duration::from_secs(60), "later")
            .phase_saying(Phase::Auth, Duration::from_millis(300), SAID),
    )
    .await;
    assert_eq!(local, ENDED_IN_AUTH_BY_THE_DEADLINE);
    assert_said(peer, SAID);
}

#[tokio::test]
async fn a_deadline_with_no_text_tells_a_silent_client_deadline_exceeded() {
    let (local, peer) =
        silent_client(Deadlines::new().phase(Phase::Auth, Duration::from_millis(300))).await;
    assert_eq!(local, ENDED_IN_AUTH_BY_THE_DEADLINE);
    assert_said(peer, "deadline exceeded");
}

#[tokio::test]
async fn a_deadline_passing_while_authenticate_judges_tells_the_client_its_text() {
    let deadlines = Deadlines::new().phase_saying(Phase::Auth, Duration::from_millis(500), SAID);
    let run = run(1, deadlines, || async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        Verdict::Accept(())
    })
    .await;
    match run.connected {
        Connected::Closed(peer) => assert_said(peer, SAID),
        other => panic!("{other:?}"),
    }
    match run.accepted {
        Accepted::Closed(local) => assert_eq!(local, ENDED_IN_AUTH_BY_THE_DEADLINE),
        other => panic!("{other:?}"),
    }
}

struct Left {
    accepted: std::io::Result<Accepted<(), ()>>,
    took: Duration,
    verdict_dropped: bool,
}

struct SetOnDrop(Arc<AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

async fn left_unjudged<S, C, K>(
    server_io: S,
    mut io: C,
    answers: bool,
    leave: impl AsyncFnOnce(C, Client) -> K,
) -> Left
where
    S: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug,
    C: AsyncRead + AsyncWrite + Unpin,
{
    let mut server = Server::new(builder().keyboard_interactive(true).build());
    let deadlines = Deadlines::new().phase(Phase::Auth, Duration::from_secs(30));
    let asked = tokio::sync::Notify::new();
    let dropped = Arc::new(AtomicBool::new(false));
    let left_at = Mutex::new(None);
    let server_side = async {
        let accepted = justssh_tokio::accept(server_io, &mut server, &deadlines, |request| {
            let guard = SetOnDrop(dropped.clone());
            let asked = &asked;
            async move {
                let _guard = guard;
                if let AuthRequest::KeyboardInteractive(_, mut challenge) = request {
                    challenge.ask(rounds().remove(0)).await.unwrap();
                }
                asked.notify_one();
                std::future::pending::<Verdict<()>>().await
            }
        })
        .await;
        let accepted = accepted.map(|a| match a {
            Accepted::Closed(closed) => Accepted::Closed(closed),
            other => panic!("{other:?}"),
        });
        (accepted, tokio::time::Instant::now())
    };
    let client_side = async {
        let mut client = client_at_auth(&mut io).await;
        if answers {
            get_a_round(&mut io, &mut client).await;
            let given = [b"x", b"y"].map(|a| Zeroizing::new(a.to_vec()));
            let sent = client.answer_prompts(given.to_vec());
            drive(&mut io, &mut client, sent, |_, _| true).await;
        } else {
            let sent = client.auth_password(Zeroizing::new(b"pw".to_vec()));
            drive(&mut io, &mut client, sent, |_, _| true).await;
        }
        asked.notified().await;
        *left_at.lock().unwrap() = Some(tokio::time::Instant::now());
        leave(io, client).await
    };
    let ((accepted, ended), _kept) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server_side, client_side)
    })
    .await
    .expect("accept is still waiting");
    let left_at = left_at.lock().unwrap().unwrap();
    Left {
        accepted,
        took: ended - left_at,
        verdict_dropped: dropped.load(Ordering::SeqCst),
    }
}

async fn tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
    let (accepted, client) = tokio::join!(listener.accept(), client);
    (accepted.unwrap().0, client.unwrap())
}

#[tokio::test]
async fn a_read_error_while_the_password_is_judged_ends_accept_with_that_error() {
    let (io, client_io) = tokio::io::duplex(1 << 16);
    let server_io = Gate::new(io);
    let broken = server_io.broken.clone();
    let left = left_unjudged(server_io, client_io, false, async |io, _| {
        broken.store(true, Ordering::SeqCst);
        drop(io);
    })
    .await;
    assert_left_with(left, std::io::ErrorKind::ConnectionReset);
}

fn assert_left_with(left: Left, error: std::io::ErrorKind) {
    match left.accepted {
        Err(e) => assert_eq!(e.kind(), error),
        Ok(other) => panic!("{other:?}"),
    }
    assert!(left.took < Duration::from_secs(2), "{:?}", left.took);
    assert!(left.verdict_dropped);
}

#[tokio::test]
async fn a_client_closing_while_its_password_is_judged_ends_accept_at_once() {
    let (server_io, client_io) = tcp_pair().await;
    let left = left_unjudged(server_io, client_io, false, async |io, _| drop(io)).await;
    assert_left_with(left, std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn a_client_closing_while_its_answers_are_judged_ends_accept_at_once() {
    let (server_io, client_io) = tcp_pair().await;
    let left = left_unjudged(server_io, client_io, true, async |io, _| drop(io)).await;
    assert_left_with(left, std::io::ErrorKind::UnexpectedEof);
}

async fn say_bye(io: &mut DuplexStream, client: &mut Client) {
    let bye = client.disconnect(DisconnectReason::AUTH_CANCELLED_BY_USER, "changed my mind");
    drive(io, client, bye, |_, _| true).await;
}

fn assert_left_saying_bye(left: Left) {
    match left.accepted {
        Ok(Accepted::Closed(closed)) => assert_eq!(
            closed,
            Closed::Peer {
                reason: DisconnectReason::AUTH_CANCELLED_BY_USER,
                description: "changed my mind".to_owned(),
                phase: Phase::Auth,
            }
        ),
        other => panic!("{other:?}"),
    }
    assert!(left.took < Duration::from_secs(2), "{:?}", left.took);
    assert!(left.verdict_dropped);
}

#[tokio::test]
async fn a_client_disconnecting_while_it_is_judged_ends_accept_with_its_reason() {
    for answers in [false, true] {
        let (server_io, client_io) = tokio::io::duplex(1 << 16);
        let left = left_unjudged(server_io, client_io, answers, async |mut io, mut client| {
            say_bye(&mut io, &mut client).await;
            io
        })
        .await;
        assert_left_saying_bye(left);
    }
}

#[tokio::test]
async fn the_reason_of_a_client_that_disconnects_and_closes_wins_over_the_close() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let left = left_unjudged(server_io, client_io, false, async |mut io, mut client| {
        say_bye(&mut io, &mut client).await;
        drop(io);
    })
    .await;
    assert_left_saying_bye(left);
}

#[tokio::test]
async fn a_client_sending_more_than_is_held_while_it_is_judged_is_answered_in_order() {
    let (server_io, mut io) = tokio::io::duplex(1 << 16);
    let mut server = Server::new(builder().build());
    let judged = Mutex::new(Vec::new());
    let deadlines = Deadlines::new();
    let server_side = justssh_tokio::accept(server_io, &mut server, &deadlines, |request| {
        let AuthRequest::Password(request) = request else {
            panic!("{request:?}");
        };
        let mut judged = judged.lock().unwrap();
        judged.push(request.password().to_vec());
        let first = judged.len() == 1;
        async move {
            if first {
                tokio::time::sleep(Duration::from_millis(500)).await;
                return Verdict::Reject;
            }
            Verdict::Accept(())
        }
    });
    let client_side = async {
        let mut client = client_at_auth(&mut io).await;
        let mut sent = client.auth_password(Zeroizing::new(b"first".to_vec()));
        let ignored = [[2, 0, 0, 0x7f, 0xfb].as_slice(), &[0; 0x7ffb]].concat();
        for _ in 0..32 {
            sent.extend(client.send_raw(&ignored));
        }
        let mut second = vec![0, 0, 0, 0, 6];
        second.extend(b"second");
        let second = UserauthRequest::new(b"alice".to_vec(), "ssh-connection", "password", second);
        sent.extend(client.send_raw(&Message::UserauthRequest(second).encode()));
        drive(&mut io, &mut client, sent, |_, seen| {
            seen.iter().any(|a| matches!(a, Action::AuthFailure { .. }))
        })
        .await;
        io
    };
    let (accepted, _io) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server_side, client_side)
    })
    .await
    .expect("still waiting");
    assert!(
        matches!(accepted, Ok(Accepted::Authenticated { .. })),
        "{accepted:?}"
    );
    assert_eq!(
        *judged.lock().unwrap(),
        [b"first".to_vec(), b"second".to_vec()]
    );
}
