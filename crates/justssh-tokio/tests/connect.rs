//! `connect` against the justssh server, or one answering authentication raw
//! (`justssh/test-support`), over a duplex pipe.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use justssh::{
    Action, Client, ClientConfig, Closed, DisconnectReason, Error, Event, HostKey, InfoRequest,
    Phase, Server, ServerConfig, Zeroizing,
};
use justssh_tokio::{
    Accepted, AuthMethod, AuthRequest, ClientHandler, Connected, Deadlines, Verdict,
};
use justssh_wire::{Message, UserauthFailure, UserauthSuccess, Writer, number};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

/// Accepts or refuses every host key, answers every question, and records what it was asked.
struct Handler {
    accept_host_key: bool,
    host_keys: Vec<Vec<u8>>,
    questions: usize,
}

impl Handler {
    fn accepting() -> Self {
        Handler {
            accept_host_key: true,
            host_keys: Vec::new(),
            questions: 0,
        }
    }
}

impl ClientHandler for Handler {
    async fn check_host_key(&mut self, key: &[u8]) -> bool {
        self.host_keys.push(key.to_vec());
        self.accept_host_key
    }

    async fn answer(&mut self, request: &InfoRequest) -> Vec<Zeroizing<Vec<u8>>> {
        self.questions += request.prompts().len();
        request
            .prompts()
            .iter()
            .map(|_| Zeroizing::new(b"answer".to_vec()))
            .collect()
    }
}

/// Runs the justssh server, accepting the password `pw`, against `connect` with `methods`.
/// Returns how `connect` ended, the client, the handler and the passwords the server was shown.
async fn run(
    methods: &[AuthMethod],
    handler: Handler,
) -> (
    Connected<tokio::io::DuplexStream>,
    Client,
    Handler,
    Vec<Vec<u8>>,
) {
    run_with_tries(methods, handler, 6).await
}

/// [`run`] with a server that disconnects after `max_auth_tries` failures.
async fn run_with_tries(
    methods: &[AuthMethod],
    mut handler: Handler,
    max_auth_tries: u32,
) -> (
    Connected<tokio::io::DuplexStream>,
    Client,
    Handler,
    Vec<Vec<u8>>,
) {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server_task = tokio::spawn(async move {
        let config = ServerConfig::builder(HostKey::ed25519_from_seed(Zeroizing::new([7; 32])))
            .max_auth_tries(std::num::NonZeroU32::new(max_auth_tries).unwrap())
            .build();
        let mut server = Server::new(config);
        let mut shown = Vec::new();
        let _ = justssh_tokio::accept(server_io, &mut server, &Deadlines::new(), |request| {
            let justssh_tokio::AuthRequest::Password(request) = request else {
                panic!("{request:?}");
            };
            shown.push(request.password().to_vec());
            let ok = request.user() == b"alice" && request.password() == b"pw";
            async move {
                if ok {
                    justssh_tokio::Verdict::Accept(())
                } else {
                    justssh_tokio::Verdict::Reject
                }
            }
        })
        .await;
        shown
    });
    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    let connected = justssh_tokio::connect(
        client_io,
        &mut client,
        &Deadlines::new(),
        methods,
        &mut handler,
    )
    .await
    .unwrap();
    let shown = server_task.await.unwrap();
    (connected, client, handler, shown)
}

fn password(pw: &[u8]) -> AuthMethod {
    AuthMethod::Password(Zeroizing::new(pw.to_vec()))
}

#[tokio::test]
async fn a_password_logs_in() {
    let (connected, client, handler, shown) = run(&[password(b"pw")], Handler::accepting()).await;
    assert!(
        matches!(connected, Connected::Authenticated { .. }),
        "{connected:?}"
    );
    assert_eq!(client.phase(), Phase::Connected);
    assert_eq!(shown, [b"pw".to_vec()]);
    assert_eq!(handler.host_keys.len(), 1);
    assert_eq!(
        handler.host_keys[0].as_slice(),
        client.peer_host_key().unwrap()
    );
}

#[tokio::test]
async fn a_method_the_server_does_not_allow_is_passed_over() {
    let (connected, _client, handler, shown) = run_with_tries(
        &[AuthMethod::KeyboardInteractive, password(b"pw")],
        Handler::accepting(),
        1,
    )
    .await;
    assert!(
        matches!(connected, Connected::Authenticated { .. }),
        "{connected:?}"
    );
    assert_eq!(handler.questions, 0);
    assert_eq!(shown, [b"pw".to_vec()]);
}

#[tokio::test]
async fn a_failed_method_is_not_tried_again() {
    let (connected, _client, _handler, shown) =
        run(&[password(b"wrong"), password(b"pw")], Handler::accepting()).await;
    assert_eq!(shown, [b"wrong".to_vec()]);
    assert_eq!(
        no_method_left(connected),
        (vec!["none", "password"], vec!["password".to_owned()])
    );
}

#[tokio::test]
async fn with_no_allowed_method_left_the_client_disconnects() {
    let (connected, _client, _handler, shown) =
        run(&[AuthMethod::KeyboardInteractive], Handler::accepting()).await;
    assert!(shown.is_empty());
    assert_eq!(
        no_method_left(connected),
        (vec!["none"], vec!["password".to_owned()])
    );
}

#[tokio::test]
async fn a_refused_host_key_ends_the_connection_before_authentication() {
    let handler = Handler {
        accept_host_key: false,
        ..Handler::accepting()
    };
    let (connected, _client, _handler, shown) = run(&[password(b"pw")], handler).await;
    assert!(shown.is_empty());
    assert_eq!(
        connected_closed(connected),
        Closed::Local {
            reason: DisconnectReason::HOST_KEY_NOT_VERIFIABLE,
            error: Error::HostKeyRejected,
            phase: Phase::Handshake,
        }
    );
}

/// The methods tried and the last ones allowed, when `connect` ran out of methods.
fn no_method_left(connected: Connected<DuplexStream>) -> (Vec<&'static str>, Vec<String>) {
    match connected {
        Connected::NoMethodLeft { tried, allowed } => (tried, allowed),
        other => panic!("not out of methods: {other:?}"),
    }
}

fn connected_closed<IO: std::fmt::Debug>(connected: Connected<IO>) -> Closed {
    match connected {
        Connected::Closed(c) => c,
        other => panic!("not closed: {other:?}"),
    }
}

/// A request's method, and for `publickey` whether it is a query or signed and its algorithm.
fn describe(method: &str, data: &[u8]) -> String {
    if method != "publickey" {
        return method.to_owned();
    }
    let mut r = justssh_wire::Reader::new(data);
    let signed = r.bool().unwrap();
    let algorithm = r.utf8().unwrap();
    format!(
        "publickey {} {algorithm}",
        if signed { "signed" } else { "query" }
    )
}

/// A server that answers the `n`th authentication request with the payloads of `replies[n]`,
/// raw and in one write, and returns the authentication methods it was asked for.
async fn raw_server(mut io: DuplexStream, replies: Vec<Vec<Vec<u8>>>) -> Vec<String> {
    let config = ServerConfig::builder(HostKey::ed25519_from_seed(Zeroizing::new([7; 32]))).build();
    let mut server = Server::new(config);
    let mut replies = replies.into_iter();
    let mut methods = Vec::new();
    let mut actions = server.process(Event::Connected);
    let mut buf = vec![0u8; 1 << 16];
    loop {
        for a in actions {
            match a {
                Action::Write(b) => io.write_all(&b).await.unwrap(),
                Action::RawReceived(p) => {
                    let Ok(Message::UserauthRequest(r)) = Message::decode(&p) else {
                        continue;
                    };
                    methods.push(describe(&r.method, &r.method_data));
                    if let Some(reply) = replies.next() {
                        let mut out = Vec::new();
                        for payload in reply {
                            for w in server.send_raw(&payload) {
                                if let Action::Write(b) = w {
                                    out.extend(b);
                                }
                            }
                        }
                        io.write_all(&out).await.unwrap();
                    }
                }
                _ => {}
            }
        }
        if server.phase() == Phase::Auth {
            server.set_raw_receive(true);
        }
        let n = io.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            return methods;
        }
        actions = server.process(Event::Received(&buf[..n]));
    }
}

fn auth_failure(methods: &[&str]) -> Vec<u8> {
    failure_with(methods, false)
}

fn failure_with(methods: &[&str], partial_success: bool) -> Vec<u8> {
    Message::UserauthFailure(UserauthFailure::new(
        methods.iter().map(|m| (*m).to_owned()).collect(),
        partial_success,
    ))
    .encode()
}

fn auth_success() -> Vec<u8> {
    Message::UserauthSuccess(UserauthSuccess::default()).encode()
}

/// `connect` as `alice` with `methods` against [`raw_server`] answering with `replies`; how it
/// ended and the methods the server was asked for.
async fn against_raw(
    methods: &[AuthMethod],
    replies: Vec<Vec<Vec<u8>>>,
    deadlines: Deadlines,
) -> (Connected<DuplexStream>, Vec<String>) {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(raw_server(server_io, replies));
    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    let connected = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        justssh_tokio::connect(
            client_io,
            &mut client,
            &deadlines,
            methods,
            &mut Handler::accepting(),
        ),
    )
    .await
    .expect("connect is still waiting")
    .unwrap();
    let asked = match &connected {
        Connected::Authenticated { .. } => {
            server.abort();
            Vec::new()
        }
        _ => server.await.unwrap(),
    };
    (connected, asked)
}

#[tokio::test]
async fn a_failure_naming_no_methods_leaves_none_to_try() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(raw_server(
        server_io,
        vec![
            vec![auth_failure(&["password", "keyboard-interactive"])],
            vec![auth_failure(&[])],
        ],
    ));
    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    let connected = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        justssh_tokio::connect(
            client_io,
            &mut client,
            &Deadlines::new(),
            &[password(b"pw"), AuthMethod::KeyboardInteractive],
            &mut Handler::accepting(),
        ),
    )
    .await
    .expect("connect is still waiting for an answer")
    .unwrap();
    assert_eq!(
        no_method_left(connected),
        (vec!["none", "password"], Vec::<String>::new())
    );
    drop(client);
    assert_eq!(server.await.unwrap(), ["none", "password"]);
}

#[tokio::test]
async fn a_failure_read_with_the_questions_moves_on_to_the_next_method() {
    let mut questions = Writer::new();
    questions
        .u8(number::USERAUTH_INFO_REQUEST)
        .string(b"")
        .string(b"")
        .string(b"")
        .u32(1)
        .string(b"Password: ")
        .bool(false);
    let (connected, _) = against_raw(
        &[AuthMethod::KeyboardInteractive, password(b"pw")],
        vec![
            vec![auth_failure(&["keyboard-interactive", "password"])],
            vec![questions.into_bytes(), auth_failure(&["password"])],
            vec![auth_success()],
        ],
        Deadlines::new(),
    )
    .await;
    assert!(
        matches!(connected, Connected::Authenticated { .. }),
        "{connected:?}"
    );
}

#[tokio::test]
async fn a_partial_success_lets_the_same_method_go_again() {
    let (connected, _) = against_raw(
        &[password(b"pw")],
        vec![
            vec![auth_failure(&["password"])],
            vec![failure_with(&["password"], true)],
            vec![auth_success()],
        ],
        Deadlines::new(),
    )
    .await;
    assert!(
        matches!(connected, Connected::Authenticated { .. }),
        "{connected:?}"
    );
}

#[tokio::test]
async fn the_client_gives_up_after_64_attempts() {
    let mut replies = vec![vec![auth_failure(&["password"])]];
    replies.extend((0..100).map(|_| vec![failure_with(&["password"], true)]));
    let (connected, asked) = against_raw(&[password(b"pw")], replies, Deadlines::new()).await;
    assert_eq!(
        no_method_left(connected),
        (vec!["none"], vec!["password".to_owned()])
    );
    // none, then 64 passwords: x/crypto/ssh stops once tried + partial exceeds 64.
    assert_eq!(asked.len(), 65);
    assert_eq!(asked[0], "none");
}

#[tokio::test]
async fn a_deadline_ends_connect_even_when_the_peer_reads_nothing() {
    // A pipe too small for the client's first flight, whose other end never reads.
    let (_peer, client_io) = tokio::io::duplex(8);
    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    let connected = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        justssh_tokio::connect(
            client_io,
            &mut client,
            &Deadlines::new().phase(Phase::Auth, std::time::Duration::from_millis(200)),
            &[password(b"pw")],
            &mut Handler::accepting(),
        ),
    )
    .await
    .expect("connect is still waiting")
    .unwrap();
    assert_eq!(
        connected_closed(connected),
        Closed::Local {
            reason: DisconnectReason::BY_APPLICATION,
            error: Error::DeadlineExceeded,
            phase: Phase::Handshake,
        }
    );
}

#[tokio::test]
async fn a_deadline_passing_while_reading_ends_connect_when_the_disconnect_cannot_be_written() {
    // Room for the identification line but not for the DISCONNECT after it.
    let (_peer, client_io) = tokio::io::duplex(24);
    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    let connected = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        justssh_tokio::connect(
            client_io,
            &mut client,
            &Deadlines::new().phase(Phase::Auth, std::time::Duration::from_millis(200)),
            &[password(b"pw")],
            &mut Handler::accepting(),
        ),
    )
    .await
    .expect("connect is still waiting")
    .unwrap();
    assert_eq!(
        connected_closed(connected),
        Closed::Local {
            reason: DisconnectReason::BY_APPLICATION,
            error: Error::DeadlineExceeded,
            phase: Phase::Handshake,
        }
    );
}

#[tokio::test]
async fn a_client_session_and_a_server_session_carry_an_exec_both_ways() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server_task = tokio::spawn(async move {
        let config =
            ServerConfig::builder(HostKey::ed25519_from_seed(Zeroizing::new([7; 32]))).build();
        let mut server = Server::new(config);
        let Ok(justssh_tokio::Accepted::Authenticated { io, events, .. }) =
            justssh_tokio::accept(server_io, &mut server, &Deadlines::new(), |_| async {
                justssh_tokio::Verdict::Accept(())
            })
            .await
        else {
            panic!("not authenticated");
        };
        let mut session = justssh_tokio::Session::new(io, server, events);
        let channel = match session.next().await.unwrap() {
            Some(Action::ChannelOpenRequest(open)) => open.channel(),
            other => panic!("{other:?}"),
        };
        session.accept_channel(channel, Vec::new()).await.unwrap();
        let (kind, data, token) = match session.next().await.unwrap() {
            Some(Action::ChannelRequest(r)) => (
                r.kind().to_str().unwrap().to_owned(),
                r.data().to_vec(),
                r.reply(),
            ),
            other => panic!("{other:?}"),
        };
        session.reply(token.unwrap(), true).await.unwrap();
        session.data(channel, b"hello\n").await.unwrap();
        session
            .request(channel, "exit-status", false, vec![0, 0, 0, 0])
            .await
            .unwrap();
        session.eof(channel).await.unwrap();
        session.close(channel).await.unwrap();
        while let Some(action) = session.next().await.unwrap() {
            if matches!(action, Action::ChannelClosed { .. }) {
                break;
            }
        }
        (kind, data)
    });

    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    let Connected::Authenticated { io, events } = justssh_tokio::connect(
        client_io,
        &mut client,
        &Deadlines::new(),
        &[password(b"pw")],
        &mut Handler::accepting(),
    )
    .await
    .unwrap() else {
        panic!("not authenticated");
    };
    let mut session = justssh_tokio::Session::new(io, client, events);
    let channel = session
        .open_channel("session", Vec::new())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        session.next().await.unwrap(),
        Some(Action::ChannelOpened { channel: c, .. }) if c == channel
    ));
    let token = session
        .request(channel, "exec", true, b"\0\0\0\x02id".to_vec())
        .await
        .unwrap();
    let mut seen = Vec::new();
    while let Some(action) = session.next().await.unwrap() {
        match action {
            Action::ChannelRequestReply { token: t, ok, .. } if Some(t) == token => {
                seen.push(format!("reply {ok}"))
            }
            Action::ChannelData { data, .. } => {
                seen.push(format!("data {}", String::from_utf8_lossy(&data)))
            }
            Action::ChannelRequest(r) => seen.push(r.kind().to_str().unwrap().to_owned()),
            Action::ChannelEof { .. } => seen.push("eof".into()),
            Action::ChannelClosed { .. } => {
                seen.push("closed".into());
                break;
            }
            _ => {}
        }
    }
    assert_eq!(
        seen,
        ["reply true", "data hello\n", "exit-status", "eof", "closed"]
    );
    let (kind, data) = server_task.await.unwrap();
    assert_eq!(
        (kind.as_str(), data.as_slice()),
        ("exec", &b"\0\0\0\x02id"[..])
    );
}

#[path = "../../justssh/tests/common/test_keys.rs"]
mod test_keys;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn rsa_key() -> justssh::PrivateKey {
    justssh::PrivateKey::rsa(
        &hex(test_keys::RSA_N),
        &hex(test_keys::RSA_E),
        Zeroizing::new(hex(test_keys::RSA_D)),
        Zeroizing::new(hex(test_keys::RSA_P)),
        Zeroizing::new(hex(test_keys::RSA_Q)),
    )
    .unwrap()
}

fn ed25519_key(seed: u8) -> justssh::PrivateKey {
    justssh::PrivateKey::ed25519(Zeroizing::new([seed; 32]))
}

/// An OpenSSH certificate of `cert_type` for the key in `plain_blob`; its signature is not
/// checked here.
fn certificate(cert_type: &str, plain_blob: &[u8]) -> Vec<u8> {
    let mut plain = justssh_wire::Reader::new(plain_blob);
    plain.utf8().unwrap();
    let mut w = Writer::new();
    w.string(cert_type.as_bytes()).string(b"nonce");
    w.bytes(plain.remaining());
    w.bytes(&[0; 8])
        .u32(1)
        .string(b"id")
        .string(b"")
        .bytes(&[0; 8])
        .bytes(&[0xff; 8]);
    let mut ca = Writer::new();
    ca.string(b"ssh-ed25519").string(&[8; 32]);
    let mut signature = Writer::new();
    signature.string(b"ssh-ed25519").string(&[1; 64]);
    w.string(b"")
        .string(b"")
        .string(b"")
        .string(&ca.into_bytes())
        .string(&signature.into_bytes());
    w.into_bytes()
}

fn pk_ok(algorithm: &str, blob: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(number::USERAUTH_PK_OK)
        .string(algorithm.as_bytes())
        .string(blob);
    w.into_bytes()
}

#[tokio::test]
async fn keys_are_offered_in_turn_until_one_is_accepted() {
    let (first, second) = (ed25519_key(1), ed25519_key(2));
    let (connected, asked) = against_raw_asked(
        &[AuthMethod::PublicKeys(vec![first, second.clone()])],
        vec![
            vec![auth_failure(&["publickey"])],
            vec![auth_failure(&["publickey"])],
            vec![pk_ok("ssh-ed25519", &second.public_blob())],
            vec![auth_success()],
        ],
    )
    .await;
    assert!(
        matches!(connected, Connected::Authenticated { .. }),
        "{connected:?}"
    );
    assert_eq!(
        asked,
        [
            "none",
            "publickey query ssh-ed25519",
            "publickey query ssh-ed25519",
            "publickey signed ssh-ed25519",
        ]
    );
}

#[tokio::test]
async fn an_rsa_certificate_refused_under_rsa_sha2_is_offered_again_as_ssh_rsa_cert() {
    let key = rsa_key();
    let cert = certificate("ssh-rsa-cert-v01@openssh.com", &key.public_blob());
    let key = key.with_certificate(cert.clone()).unwrap();
    let (connected, asked) = against_raw_asked(
        &[AuthMethod::PublicKeys(vec![key])],
        vec![
            vec![auth_failure(&["publickey"])],
            vec![auth_failure(&["publickey"])],
            vec![pk_ok("ssh-rsa-cert-v01@openssh.com", &cert)],
            vec![auth_success()],
        ],
    )
    .await;
    assert!(
        matches!(connected, Connected::Authenticated { .. }),
        "{connected:?}"
    );
    assert_eq!(
        asked,
        [
            "none",
            "publickey query rsa-sha2-256-cert-v01@openssh.com",
            "publickey query ssh-rsa-cert-v01@openssh.com",
            "publickey signed ssh-rsa-cert-v01@openssh.com",
        ]
    );
}

#[tokio::test]
async fn a_signed_key_refused_without_publickey_left_moves_to_the_next_method() {
    let (first, second) = (ed25519_key(1), ed25519_key(2));
    let (connected, asked) = against_raw_asked(
        &[
            AuthMethod::PublicKeys(vec![first.clone(), second]),
            password(b"pw"),
        ],
        vec![
            vec![auth_failure(&["publickey", "password"])],
            vec![pk_ok("ssh-ed25519", &first.public_blob())],
            vec![auth_failure(&["password"])],
            vec![auth_success()],
        ],
    )
    .await;
    assert!(
        matches!(connected, Connected::Authenticated { .. }),
        "{connected:?}"
    );
    assert_eq!(
        asked,
        [
            "none",
            "publickey query ssh-ed25519",
            "publickey signed ssh-ed25519",
            "password",
        ]
    );
}

#[tokio::test]
async fn when_every_key_is_refused_the_next_method_is_tried() {
    let (first, second) = (ed25519_key(1), ed25519_key(2));
    let (connected, asked) = against_raw_asked(
        &[AuthMethod::PublicKeys(vec![first, second]), password(b"pw")],
        vec![
            vec![auth_failure(&["publickey", "password"])],
            vec![auth_failure(&["publickey", "password"])],
            vec![auth_failure(&["publickey", "password"])],
            vec![auth_success()],
        ],
    )
    .await;
    assert!(
        matches!(connected, Connected::Authenticated { .. }),
        "{connected:?}"
    );
    assert_eq!(
        asked,
        [
            "none",
            "publickey query ssh-ed25519",
            "publickey query ssh-ed25519",
            "password",
        ]
    );
}

#[tokio::test]
async fn an_empty_key_list_is_passed_over() {
    let (connected, asked) = against_raw_asked(
        &[AuthMethod::PublicKeys(Vec::new()), password(b"pw")],
        vec![
            vec![auth_failure(&["publickey", "password"])],
            vec![auth_success()],
        ],
    )
    .await;
    assert!(
        matches!(connected, Connected::Authenticated { .. }),
        "{connected:?}"
    );
    assert_eq!(asked, ["none", "password"]);
}

/// [`against_raw`] for a connection that authenticates: the server is asked to stop once the
/// client is in, and what it was asked comes back.
async fn against_raw_asked(
    methods: &[AuthMethod],
    replies: Vec<Vec<Vec<u8>>>,
) -> (Connected<DuplexStream>, Vec<String>) {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(raw_server(server_io, replies));
    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    let connected = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        justssh_tokio::connect(
            client_io,
            &mut client,
            &Deadlines::new(),
            methods,
            &mut Handler::accepting(),
        ),
    )
    .await
    .expect("connect is still waiting")
    .unwrap();
    let connected = match connected {
        Connected::Authenticated { io, events } => {
            drop(io);
            Connected::Authenticated {
                io: tokio::io::duplex(1).0,
                events,
            }
        }
        other => other,
    };
    let asked = server.await.unwrap();
    (connected, asked)
}

#[tokio::test]
async fn a_signed_key_refused_with_publickey_left_moves_to_the_next_key() {
    let (first, second) = (ed25519_key(1), ed25519_key(2));
    let (connected, asked) = against_raw_asked(
        &[AuthMethod::PublicKeys(vec![first.clone(), second.clone()])],
        vec![
            vec![auth_failure(&["publickey"])],
            vec![pk_ok("ssh-ed25519", &first.public_blob())],
            vec![auth_failure(&["publickey"])],
            vec![pk_ok("ssh-ed25519", &second.public_blob())],
            vec![auth_success()],
        ],
    )
    .await;
    assert!(
        matches!(connected, Connected::Authenticated { .. }),
        "{connected:?}"
    );
    assert_eq!(
        asked,
        [
            "none",
            "publickey query ssh-ed25519",
            "publickey signed ssh-ed25519",
            "publickey query ssh-ed25519",
            "publickey signed ssh-ed25519",
        ]
    );
}

#[tokio::test]
async fn the_methods_named_with_a_refused_query_do_not_decide_what_comes_next() {
    let (connected, asked) = against_raw(
        &[
            AuthMethod::PublicKeys(vec![ed25519_key(1)]),
            password(b"pw"),
        ],
        vec![
            vec![auth_failure(&["publickey", "password"])],
            vec![auth_failure(&["hostbased"])],
            vec![auth_failure(&["password"])],
        ],
        Deadlines::new(),
    )
    .await;
    assert_eq!(
        no_method_left(connected),
        (
            vec!["none", "publickey", "password"],
            vec!["password".to_owned()]
        )
    );
    assert_eq!(asked, ["none", "publickey query ssh-ed25519", "password"]);
}

#[tokio::test]
async fn a_key_answered_with_partial_success_leads_to_the_next_method() {
    let key = ed25519_key(1);
    let (connected, asked) = against_raw_asked(
        &[
            AuthMethod::PublicKeys(vec![key.clone(), ed25519_key(2)]),
            password(b"pw"),
        ],
        vec![
            vec![auth_failure(&["publickey"])],
            vec![pk_ok("ssh-ed25519", &key.public_blob())],
            vec![failure_with(&["password"], true)],
            vec![auth_success()],
        ],
    )
    .await;
    assert!(
        matches!(connected, Connected::Authenticated { .. }),
        "{connected:?}"
    );
    assert_eq!(
        asked,
        [
            "none",
            "publickey query ssh-ed25519",
            "publickey signed ssh-ed25519",
            "password",
        ]
    );
}

struct Waiting {
    delay: Duration,
    banner_seen: Arc<AtomicBool>,
}

impl ClientHandler for Waiting {
    async fn check_host_key(&mut self, _key: &[u8]) -> bool {
        true
    }

    async fn answer(&mut self, request: &InfoRequest) -> Vec<Zeroizing<Vec<u8>>> {
        tokio::time::sleep(self.delay).await;
        request
            .prompts()
            .iter()
            .map(|_| Zeroizing::new(b"answer".to_vec()))
            .collect()
    }

    fn banner(&mut self, _message: &[u8]) {
        self.banner_seen.store(true, Ordering::SeqCst);
    }
}

async fn connect_waiting<IO: AsyncRead + AsyncWrite + Unpin, H: ClientHandler>(
    io: IO,
    deadlines: Deadlines,
    mut handler: H,
) -> std::io::Result<Connected<IO>> {
    let mut client = Client::new(ClientConfig::builder(b"alice").build());
    tokio::time::timeout(
        Duration::from_secs(10),
        justssh_tokio::connect(
            io,
            &mut client,
            &deadlines,
            &[AuthMethod::KeyboardInteractive],
            &mut handler,
        ),
    )
    .await
    .expect("connect is still waiting")
}

#[derive(Debug)]
struct Gate {
    io: DuplexStream,
    shut: Arc<AtomicBool>,
    when_shut: Shut,
}

#[derive(Debug)]
enum Shut {
    Hold(Arc<Mutex<Vec<usize>>>),
    Fail,
}

impl AsyncRead for Gate {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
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
            return match &self.when_shut {
                Shut::Hold(held) => {
                    held.lock().unwrap().push(buf.len());
                    Poll::Pending
                }
                Shut::Fail => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            };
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
async fn giving_up_ends_as_closed_when_the_disconnect_cannot_be_written_in_time() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let mut banner = Writer::new();
    banner
        .u8(number::USERAUTH_BANNER)
        .string(b"hello")
        .string(b"");
    let replies = vec![vec![banner.into_bytes(), auth_failure(&["password"])]];
    let server = tokio::spawn(raw_server(server_io, replies));
    let shut = Arc::new(AtomicBool::new(false));
    let connected = connect_waiting(
        Gate {
            io: client_io,
            shut: shut.clone(),
            when_shut: Shut::Hold(Arc::default()),
        },
        Deadlines::new().phase(Phase::Auth, Duration::from_secs(1)),
        Waiting {
            delay: Duration::ZERO,
            banner_seen: shut,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        connected_closed(connected),
        Closed::Requested {
            reason: DisconnectReason::NO_MORE_AUTH_METHODS_AVAILABLE,
            phase: Phase::Auth,
        }
    );
    assert_eq!(server.await.unwrap(), ["none"]);
}

#[tokio::test]
async fn a_deadline_cutting_a_write_ends_connect_without_writing_again() {
    let (_server_io, client_io) = tokio::io::duplex(1 << 16);
    let held = Arc::new(Mutex::new(Vec::new()));
    let connected = connect_waiting(
        Gate {
            io: client_io,
            shut: Arc::new(AtomicBool::new(true)),
            when_shut: Shut::Hold(held.clone()),
        },
        Deadlines::new().phase(Phase::Auth, Duration::from_millis(200)),
        Waiting {
            delay: Duration::ZERO,
            banner_seen: Arc::default(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        connected_closed(connected),
        Closed::Local {
            reason: DisconnectReason::BY_APPLICATION,
            error: Error::DeadlineExceeded,
            phase: Phase::Handshake,
        }
    );
    let held = held.lock().unwrap().clone();
    assert!(!held.is_empty(), "nothing was written");
    assert!(held.iter().all(|&n| n == held[0]), "{held:?}");
}

const SLOW_REASON: DisconnectReason = DisconnectReason::BY_APPLICATION;
const SLOW_TEXT: &str = "too slow";

type Asking = tokio::task::JoinHandle<std::io::Result<Accepted<DuplexStream, ()>>>;

fn serve_asking(io: DuplexStream, patience: Duration) -> Asking {
    tokio::spawn(async move {
        let config = ServerConfig::builder(HostKey::ed25519_from_seed(Zeroizing::new([7; 32])))
            .password(false)
            .keyboard_interactive(true)
            .build();
        let mut server = Server::new(config);
        justssh_tokio::accept(io, &mut server, &Deadlines::new(), |request| async move {
            let AuthRequest::KeyboardInteractive(_, mut challenge) = request else {
                panic!("{request:?}");
            };
            let round = InfoRequest::new(Vec::new(), Vec::new(), Vec::new());
            let answered = tokio::time::timeout(patience, challenge.ask(round)).await;
            assert!(answered.is_err(), "{answered:?}");
            Verdict::<()>::Refuse {
                reason: SLOW_REASON,
                description: SLOW_TEXT.to_owned(),
            }
        })
        .await
    })
}

#[tokio::test]
async fn a_deadline_passing_while_the_handler_answers_ends_connect() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = serve_asking(server_io, Duration::from_secs(60));
    let connected = connect_waiting(
        client_io,
        Deadlines::new().phase(Phase::Auth, Duration::from_secs(1)),
        Waiting {
            delay: Duration::from_secs(60),
            banner_seen: Arc::default(),
        },
    )
    .await
    .unwrap();
    server.abort();
    assert_eq!(
        connected_closed(connected),
        Closed::Local {
            reason: DisconnectReason::BY_APPLICATION,
            error: Error::DeadlineExceeded,
            phase: Phase::Auth,
        }
    );
}

#[tokio::test]
async fn a_disconnect_sent_while_the_handler_answers_is_returned() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = serve_asking(server_io, Duration::from_millis(50));
    let connected = connect_waiting(
        client_io,
        Deadlines::new(),
        Waiting {
            delay: Duration::from_millis(500),
            banner_seen: Arc::default(),
        },
    )
    .await
    .unwrap();
    let accepted = server.await.unwrap();
    assert!(
        matches!(accepted, Ok(Accepted::Closed(Closed::Requested { .. }))),
        "{accepted:?}"
    );
    assert_eq!(
        connected_closed(connected),
        Closed::Peer {
            reason: SLOW_REASON,
            description: SLOW_TEXT.to_owned(),
            phase: Phase::Auth,
        }
    );
}

struct Deafening {
    deaf: Arc<AtomicBool>,
    waiting: Waiting,
}

impl ClientHandler for Deafening {
    async fn check_host_key(&mut self, _key: &[u8]) -> bool {
        true
    }

    async fn answer(&mut self, request: &InfoRequest) -> Vec<Zeroizing<Vec<u8>>> {
        self.deaf.store(true, Ordering::SeqCst);
        self.waiting.answer(request).await
    }
}

async fn answering_a_server_that_stopped_reading(
    deadlines: Deadlines,
    delay: Duration,
) -> (std::io::Result<Connected<Gate>>, Duration) {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = serve_asking(server_io, Duration::from_secs(60));
    let deaf = Arc::new(AtomicBool::new(false));
    let started = std::time::Instant::now();
    let connected = connect_waiting(
        Gate {
            io: client_io,
            shut: deaf.clone(),
            when_shut: Shut::Fail,
        },
        deadlines,
        Deafening {
            deaf,
            waiting: Waiting {
                delay,
                banner_seen: Arc::default(),
            },
        },
    )
    .await;
    let took = started.elapsed();
    server.abort();
    (connected, took)
}

#[tokio::test]
async fn a_failed_write_ends_connect_though_the_server_stays_silent() {
    let (connected, took) =
        answering_a_server_that_stopped_reading(Deadlines::new(), Duration::ZERO).await;
    assert_eq!(
        connected.unwrap_err().kind(),
        std::io::ErrorKind::BrokenPipe
    );
    assert!(took < Duration::from_secs(2), "{took:?}");
}

#[tokio::test]
async fn a_failed_write_ends_connect_no_later_than_the_deadline() {
    let (connected, took) = answering_a_server_that_stopped_reading(
        Deadlines::new().phase(Phase::Auth, Duration::from_secs(1)),
        Duration::from_millis(500),
    )
    .await;
    assert_eq!(
        connected.unwrap_err().kind(),
        std::io::ErrorKind::BrokenPipe
    );
    assert!(took < Duration::from_millis(1250), "{took:?}");
}

#[tokio::test]
async fn a_deadline_passing_while_the_handler_answers_tells_the_server_its_text() {
    const SAID: &str = "로그인 시간 3분이 지났습니다. 다시 접속하세요";
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = serve_asking(server_io, Duration::from_secs(60));
    let connected = connect_waiting(
        client_io,
        Deadlines::new().phase_saying(Phase::Auth, Duration::from_secs(1), SAID),
        Waiting {
            delay: Duration::from_secs(60),
            banner_seen: Arc::default(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        connected_closed(connected),
        Closed::Local {
            reason: DisconnectReason::BY_APPLICATION,
            error: Error::DeadlineExceeded,
            phase: Phase::Auth,
        }
    );
    let accepted = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("accept is still waiting")
        .unwrap()
        .unwrap();
    match accepted {
        Accepted::Closed(closed) => assert_eq!(
            closed,
            Closed::Peer {
                reason: DisconnectReason::BY_APPLICATION,
                description: SAID.to_owned(),
                phase: Phase::Auth,
            }
        ),
        other => panic!("{other:?}"),
    }
}
