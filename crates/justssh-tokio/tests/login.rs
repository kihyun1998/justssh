use std::future::Future;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use justssh::{
    Action, AuthMethods, Client, ClientConfig, Closed, DisconnectReason, Error, Event, HostKey,
    InfoRequest, Phase, PrivateKey, Prompt, Server, ServerConfig, ServerConfigBuilder, Zeroizing,
};
use justssh_tokio::{
    Accepted, Attempt, AuthRequest, Deadlines, Login, LoginHandler, Opened, Session, Verdict,
};
use justssh_wire::{Message, UserauthFailure, UserauthSuccess, Writer, number};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, Join};
use tokio::task::JoinHandle;

struct Seen {
    accept: bool,
    host_keys: Vec<Vec<u8>>,
    banners: Vec<Vec<u8>>,
}

impl Seen {
    fn accepting() -> Self {
        Seen {
            accept: true,
            host_keys: Vec::new(),
            banners: Vec::new(),
        }
    }
}

impl LoginHandler for Seen {
    async fn check_host_key(&mut self, key: &[u8]) -> bool {
        self.host_keys.push(key.to_vec());
        self.accept
    }

    fn banner(&mut self, message: &[u8]) {
        self.banners.push(message.to_vec());
    }
}

fn server_config() -> ServerConfigBuilder {
    ServerConfig::builder(HostKey::ed25519_from_seed(Zeroizing::new([7; 32])))
}

fn client() -> Client {
    Client::new(ClientConfig::builder(b"alice").build())
}

fn secret(s: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(s.as_bytes().to_vec())
}

fn names(methods: &[&str]) -> Vec<String> {
    methods.iter().map(|m| (*m).to_owned()).collect()
}

fn failed(methods: &[&str], partial_success: bool) -> Attempt {
    Attempt::Failed {
        methods: names(methods),
        partial_success,
    }
}

async fn soon<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("still waiting")
}

async fn open<IO>(io: IO, client: &mut Client) -> Login<'_, IO, Seen>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    open_with(io, client, &Deadlines::new(), Seen::accepting()).await
}

async fn open_with<'a, IO, H>(
    io: IO,
    client: &'a mut Client,
    deadlines: &Deadlines,
    handler: H,
) -> Login<'a, IO, H>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    H: LoginHandler,
{
    match soon(Login::open(io, client, deadlines, handler))
        .await
        .unwrap()
    {
        Opened::Ready(login) => login,
        Opened::Closed(closed) => panic!("{closed:?}"),
        _ => panic!("not opened"),
    }
}

type Served = JoinHandle<(Accepted<DuplexStream, ()>, Server)>;

fn serve<Fut>(
    io: DuplexStream,
    config: ServerConfig,
    judge: impl FnMut(AuthRequest) -> Fut + Send + 'static,
) -> Served
where
    Fut: Future<Output = Verdict<()>> + Send + 'static,
{
    tokio::spawn(async move {
        let mut server = Server::new(config);
        let accepted = justssh_tokio::accept(io, &mut server, &Deadlines::new(), judge)
            .await
            .unwrap();
        (accepted, server)
    })
}

fn serve_passwords(io: DuplexStream, config: ServerConfig) -> (Served, Arc<Mutex<Vec<String>>>) {
    let shown = Arc::new(Mutex::new(Vec::new()));
    let log = shown.clone();
    let server = serve(io, config, move |request| {
        let AuthRequest::Password(request) = request else {
            panic!("{request:?}");
        };
        let ok = request.password() == b"pw";
        log.lock()
            .unwrap()
            .push(String::from_utf8(request.password().to_vec()).unwrap());
        async move {
            if ok {
                Verdict::Accept(())
            } else {
                Verdict::Reject
            }
        }
    });
    (server, shown)
}

#[tokio::test]
async fn a_wrong_password_and_then_the_right_one_authenticate_on_one_connection() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (server, shown) = serve_passwords(server_io, server_config().build());
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    assert_eq!(
        soon(login.password(secret("wrong"))).await.unwrap(),
        failed(&["password"], false)
    );
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        Attempt::Authenticated
    );
    let (accepted, _) = soon(server).await.unwrap();
    assert!(
        matches!(accepted, Accepted::Authenticated { .. }),
        "{accepted:?}"
    );
    assert_eq!(*shown.lock().unwrap(), ["wrong", "pw"]);
}

fn round(question: &str) -> InfoRequest {
    let prompt = Prompt::new(question.as_bytes().to_vec(), false);
    InfoRequest::new(b"name".to_vec(), b"instruction".to_vec(), vec![prompt])
}

#[tokio::test]
async fn after_a_partial_success_two_rounds_of_questions_authenticate() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let answered = Arc::new(Mutex::new(Vec::new()));
    let log = answered.clone();
    let config = server_config().keyboard_interactive(true).build();
    let server = serve(server_io, config, move |request| {
        let log = log.clone();
        async move {
            let mut challenge = match request {
                AuthRequest::Password(_) => {
                    let next = AuthMethods::new().keyboard_interactive(true);
                    return Verdict::PartialSuccess(next);
                }
                AuthRequest::KeyboardInteractive(_, challenge) => challenge,
                other => panic!("{other:?}"),
            };
            for question in ["Password: ", "Code: "] {
                let answers = challenge.ask(round(question)).await.unwrap();
                let answers: Vec<_> = answers.answers().iter().map(|a| a.to_vec()).collect();
                log.lock().unwrap().push(answers);
            }
            Verdict::Accept(())
        }
    });
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        failed(&["keyboard-interactive"], true)
    );
    assert_eq!(
        soon(login.keyboard_interactive()).await.unwrap(),
        Attempt::Questions(round("Password: "))
    );
    assert_eq!(
        soon(login.answer(vec![secret("first")])).await.unwrap(),
        Attempt::Questions(round("Code: "))
    );
    assert_eq!(
        soon(login.answer(vec![secret("second")])).await.unwrap(),
        Attempt::Authenticated
    );
    soon(server).await.unwrap();
    assert_eq!(
        *answered.lock().unwrap(),
        [[b"first".to_vec()], [b"second".to_vec()]]
    );
}

#[tokio::test]
async fn the_attempt_that_reaches_the_servers_limit_returns_its_disconnect() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let config = server_config()
        .max_auth_tries(NonZeroU32::new(2).unwrap())
        .build();
    let (server, shown) = serve_passwords(server_io, config);
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    assert_eq!(
        soon(login.password(secret("one"))).await.unwrap(),
        failed(&["password"], false)
    );
    let ended = Attempt::Closed(Closed::Peer {
        reason: DisconnectReason::PROTOCOL_ERROR,
        description: "too many authentication failures".to_owned(),
        phase: Phase::Auth,
    });
    assert_eq!(soon(login.password(secret("two"))).await.unwrap(), ended);
    assert_eq!(soon(login.password(secret("pw"))).await.unwrap(), ended);
    soon(server).await.unwrap();
    assert_eq!(*shown.lock().unwrap(), ["one", "two"]);
}

fn asking_only() -> ServerConfig {
    server_config()
        .password(false)
        .keyboard_interactive(true)
        .build()
}

const TOO_SLOW: &str = "too slow";

async fn decide_before_the_answers(request: AuthRequest, verdict: Verdict<()>) -> Verdict<()> {
    let AuthRequest::KeyboardInteractive(_, mut challenge) = request else {
        panic!("{request:?}");
    };
    let patience = Duration::from_millis(50);
    let answers = tokio::time::timeout(patience, challenge.ask(round("Code: "))).await;
    assert!(answers.is_err(), "{answers:?}");
    verdict
}

async fn refuse_the_slow(request: AuthRequest) -> Verdict<()> {
    let refused = Verdict::Refuse {
        reason: DisconnectReason::BY_APPLICATION,
        description: TOO_SLOW.to_owned(),
    };
    decide_before_the_answers(request, refused).await
}

fn refused_as_slow() -> Attempt {
    Attempt::Closed(Closed::Peer {
        reason: DisconnectReason::BY_APPLICATION,
        description: TOO_SLOW.to_owned(),
        phase: Phase::Auth,
    })
}

#[tokio::test]
async fn an_acceptance_that_arrived_before_the_answers_is_returned_by_the_answer_call() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = serve(server_io, asking_only(), |request| {
        decide_before_the_answers(request, Verdict::Accept(()))
    });
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    assert_eq!(
        soon(login.keyboard_interactive()).await.unwrap(),
        Attempt::Questions(round("Code: "))
    );
    let (accepted, _) = soon(server).await.unwrap();
    assert!(
        matches!(accepted, Accepted::Authenticated { .. }),
        "{accepted:?}"
    );
    assert_eq!(
        soon(login.answer(vec![secret("123456")])).await.unwrap(),
        Attempt::Authenticated
    );
}

#[tokio::test]
async fn a_failure_that_arrived_before_the_answers_is_returned_without_sending_them() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = serve(server_io, asking_only(), |request| {
        decide_before_the_answers(request, Verdict::Reject)
    });
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    assert_eq!(
        soon(login.keyboard_interactive()).await.unwrap(),
        Attempt::Questions(round("Code: "))
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        soon(login.answer(vec![secret("123456")])).await.unwrap(),
        failed(&["keyboard-interactive"], false)
    );
    assert_eq!(
        soon(login.keyboard_interactive()).await.unwrap(),
        Attempt::Questions(round("Code: "))
    );
    drop(server);
}

#[tokio::test]
async fn a_failure_that_arrived_before_a_password_is_returned_without_sending_it() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let shown = Arc::new(Mutex::new(Vec::new()));
    let log = shown.clone();
    let config = server_config().keyboard_interactive(true).build();
    let server = serve(server_io, config, move |request| {
        let judged: std::pin::Pin<Box<dyn Future<Output = Verdict<()>> + Send>> = match request {
            AuthRequest::Password(request) => {
                log.lock()
                    .unwrap()
                    .push(String::from_utf8(request.password().to_vec()).unwrap());
                Box::pin(async { Verdict::Accept(()) })
            }
            request => Box::pin(decide_before_the_answers(request, Verdict::Reject)),
        };
        judged
    });
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    assert_eq!(
        soon(login.keyboard_interactive()).await.unwrap(),
        Attempt::Questions(round("Code: "))
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        failed(&["password", "keyboard-interactive"], false)
    );
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        Attempt::Authenticated
    );
    assert_eq!(*shown.lock().unwrap(), ["pw"]);
    drop(server);
}

#[tokio::test]
async fn a_disconnect_sent_between_two_calls_is_returned_by_the_next() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = serve(server_io, asking_only(), refuse_the_slow);
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    assert_eq!(
        soon(login.keyboard_interactive()).await.unwrap(),
        Attempt::Questions(round("Code: "))
    );
    drop(soon(server).await.unwrap());
    assert_eq!(
        soon(login.answer(vec![secret("123456")])).await.unwrap(),
        refused_as_slow()
    );
}

async fn a_disconnect_between_two_calls_ends_the_next_unsent(
    deadlines: &Deadlines,
    pause: Duration,
) {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(raw_server(
        server_io,
        vec![vec![auth_failure(&["password"])]],
    ));
    let mut client = client();
    let mut login = open_with(client_io, &mut client, deadlines, Seen::accepting()).await;
    assert_eq!(
        soon(login.none()).await.unwrap(),
        failed(&["password"], false)
    );
    let (mut io, _, mut server) = soon(server).await.unwrap();
    for action in server.disconnect(DisconnectReason::BY_APPLICATION, TOO_SLOW) {
        if let Action::Write(bytes) = action {
            io.write_all(&bytes).await.unwrap();
        }
    }
    tokio::time::sleep(pause).await;
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        refused_as_slow()
    );
    let mut buf = [0u8; 1024];
    let read = tokio::time::timeout(Duration::from_millis(200), io.read(&mut buf)).await;
    assert!(read.is_err(), "the server read {read:?}");
}

#[tokio::test]
async fn a_disconnect_that_arrived_between_two_calls_ends_the_next_before_its_attempt() {
    a_disconnect_between_two_calls_ends_the_next_unsent(&Deadlines::new(), Duration::ZERO).await;
}

#[tokio::test]
async fn a_disconnect_that_arrived_wins_over_a_deadline_that_passed_since() {
    let limit = Duration::from_secs(1);
    let deadlines = Deadlines::new().phase(Phase::Auth, limit);
    a_disconnect_between_two_calls_ends_the_next_unsent(&deadlines, limit).await;
}

#[tokio::test]
async fn an_end_without_a_disconnect_between_two_calls_is_the_next_calls_error() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(raw_server(
        server_io,
        vec![vec![auth_failure(&["password"])]],
    ));
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    assert_eq!(
        soon(login.none()).await.unwrap(),
        failed(&["password"], false)
    );
    drop(soon(server).await.unwrap());
    let error = soon(login.password(secret("pw"))).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn a_disconnect_before_an_ordinary_close_is_returned_by_the_next_call() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (io, _) = listener.accept().await.unwrap();
        let mut server = Server::new(asking_only());
        justssh_tokio::accept(io, &mut server, &Deadlines::new(), refuse_the_slow)
            .await
            .unwrap();
    });
    let io = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut client = client();
    let mut login = open(io, &mut client).await;
    assert_eq!(
        soon(login.keyboard_interactive()).await.unwrap(),
        Attempt::Questions(round("Code: "))
    );
    soon(server).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        soon(login.answer(vec![secret("123456")])).await.unwrap(),
        refused_as_slow()
    );
}

#[cfg(not(windows))]
async fn answer_after_a_reset_met_a_blocked_thread() -> Attempt {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let listener = listener.into_std().unwrap();
    let server = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let (io, _) = listener.accept().await.unwrap();
            io.set_zero_linger().unwrap();
            let mut server = Server::new(asking_only());
            justssh_tokio::accept(io, &mut server, &Deadlines::new(), refuse_the_slow)
                .await
                .unwrap();
        });
    });
    let io = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut client = client();
    let mut login = open(io, &mut client).await;
    assert_eq!(
        soon(login.keyboard_interactive()).await.unwrap(),
        Attempt::Questions(round("Code: "))
    );
    server.join().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    soon(login.answer(vec![secret("123456")])).await.unwrap()
}

#[cfg(not(windows))]
#[tokio::test]
async fn a_disconnect_before_a_reset_survives_a_caller_that_blocked_its_thread() {
    assert_eq!(
        answer_after_a_reset_met_a_blocked_thread().await,
        refused_as_slow()
    );
}

#[cfg(not(windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disconnect_before_a_reset_survives_a_blocked_worker_thread() {
    let caller = tokio::spawn(answer_after_a_reset_met_a_blocked_thread());
    assert_eq!(caller.await.unwrap(), refused_as_slow());
}

const ENDED_BY_THE_DEADLINE: Closed = Closed::Local {
    reason: DisconnectReason::BY_APPLICATION,
    error: Error::DeadlineExceeded,
    phase: Phase::Auth,
};

#[tokio::test]
async fn a_deadline_that_passed_between_two_calls_ends_the_next_without_its_attempt() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (server, shown) = serve_passwords(server_io, server_config().build());
    let mut client = client();
    let limit = Duration::from_secs(1);
    let mut login = open_with(
        client_io,
        &mut client,
        &Deadlines::new().phase(Phase::Auth, limit),
        Seen::accepting(),
    )
    .await;
    assert_eq!(
        soon(login.password(secret("wrong"))).await.unwrap(),
        failed(&["password"], false)
    );
    tokio::time::sleep(limit).await;
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        Attempt::Closed(ENDED_BY_THE_DEADLINE)
    );
    let (accepted, _) = soon(server).await.unwrap();
    assert!(
        matches!(
            &accepted,
            Accepted::Closed(Closed::Peer { description, .. }) if description == "deadline exceeded"
        ),
        "{accepted:?}"
    );
    assert_eq!(*shown.lock().unwrap(), ["wrong"]);
}

#[tokio::test]
async fn a_refused_host_key_is_returned_by_open() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (_server, shown) = serve_passwords(server_io, server_config().build());
    let mut client = client();
    let mut seen = Seen {
        accept: false,
        ..Seen::accepting()
    };
    let opened = soon(Login::open(
        client_io,
        &mut client,
        &Deadlines::new(),
        &mut seen,
    ))
    .await
    .unwrap();
    let Opened::Closed(closed) = opened else {
        panic!("opened");
    };
    assert_eq!(
        closed,
        Closed::Local {
            reason: DisconnectReason::HOST_KEY_NOT_VERIFIABLE,
            error: Error::HostKeyRejected,
            phase: Phase::Handshake,
        }
    );
    assert_eq!(seen.host_keys.len(), 1);
    assert!(shown.lock().unwrap().is_empty());
}

struct Undecided;

impl LoginHandler for Undecided {
    fn check_host_key(&mut self, _key: &[u8]) -> impl Future<Output = bool> {
        std::future::pending()
    }
}

#[tokio::test]
async fn a_deadline_passing_while_the_host_key_is_judged_ends_open() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let _server = serve_passwords(server_io, server_config().build());
    let mut client = client();
    let deadlines = Deadlines::new().phase(Phase::Auth, Duration::from_secs(1));
    let opened = soon(Login::open(client_io, &mut client, &deadlines, Undecided))
        .await
        .unwrap();
    let Opened::Closed(closed) = opened else {
        panic!("opened");
    };
    assert_eq!(
        closed,
        Closed::Local {
            reason: DisconnectReason::BY_APPLICATION,
            error: Error::DeadlineExceeded,
            phase: Phase::Handshake,
        }
    );
}

#[tokio::test]
async fn giving_up_tells_the_server_why_and_later_calls_return_the_end() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (server, shown) = serve_passwords(server_io, server_config().build());
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    let reason = DisconnectReason::AUTH_CANCELLED_BY_USER;
    soon(login.disconnect(reason, "never mind")).await.unwrap();
    let (accepted, _) = soon(server).await.unwrap();
    match accepted {
        Accepted::Closed(closed) => assert_eq!(
            closed,
            Closed::Peer {
                reason,
                description: "never mind".to_owned(),
                phase: Phase::Auth,
            }
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        Attempt::Closed(Closed::Requested {
            reason,
            phase: Phase::Auth,
        })
    );
    soon(login.disconnect(reason, "again")).await.unwrap();
    assert!(shown.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_key_re_exchange_during_an_attempt_has_the_host_key_judged_again() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (server, shown) = serve_passwords(server_io, server_config().build());
    let mut client = Client::new(ClientConfig::builder(b"alice").rekey_threshold(1).build());
    let mut seen = Seen::accepting();
    let mut login = open_with(client_io, &mut client, &Deadlines::new(), &mut seen).await;
    assert_eq!(
        soon(login.password(secret("wrong"))).await.unwrap(),
        failed(&["password"], false)
    );
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        Attempt::Authenticated
    );
    soon(server).await.unwrap();
    assert!(seen.host_keys.len() > 1, "{}", seen.host_keys.len());
    assert!(seen.host_keys.iter().all(|k| *k == seen.host_keys[0]));
    assert_eq!(*shown.lock().unwrap(), ["wrong", "pw"]);
}

#[tokio::test]
async fn a_session_over_the_finished_login_runs_an_exec() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (server, _) = serve_passwords(server_io, server_config().build());
    let client = tokio::spawn(async move {
        let mut client = client();
        let mut login = open(client_io, &mut client).await;
        assert_eq!(
            login.password(secret("pw")).await.unwrap(),
            Attempt::Authenticated
        );
        let (io, events) = login.finish();
        let mut session = Session::new(io, client, events);
        let channel = session.open_channel("session", Vec::new()).await.unwrap();
        assert!(matches!(
            session.next().await.unwrap(),
            Some(Action::ChannelOpened { .. })
        ));
        session
            .request(channel.unwrap(), "exec", false, b"\0\0\0\x02id".to_vec())
            .await
            .unwrap();
        loop {
            match session.next().await.unwrap() {
                Some(Action::ChannelData { data, .. }) => break data,
                Some(_) => {}
                None => panic!("ended without output"),
            }
        }
    });
    let (accepted, server) = soon(server).await.unwrap();
    let Accepted::Authenticated { io, events, .. } = accepted else {
        panic!("{accepted:?}");
    };
    let mut session = Session::new(io, server, events);
    let exec = async {
        loop {
            match session.next().await.unwrap() {
                Some(Action::ChannelOpenRequest(open)) => {
                    let channel = open.channel();
                    session.accept_channel(channel, Vec::new()).await.unwrap();
                }
                Some(Action::ChannelRequest(request)) => {
                    let channel = request.channel();
                    session.data(channel, b"hello\n").await.unwrap();
                    break (
                        request.kind().to_str().unwrap().to_owned(),
                        request.data().to_vec(),
                    );
                }
                other => panic!("{other:?}"),
            }
        }
    };
    assert_eq!(
        soon(exec).await,
        ("exec".to_owned(), b"\0\0\0\x02id".to_vec())
    );
    assert_eq!(soon(client).await.unwrap(), b"hello\n");
}

fn describe(method: &str, data: &[u8]) -> String {
    if method != "publickey" {
        return method.to_owned();
    }
    let mut r = justssh_wire::Reader::new(data);
    let kind = if r.bool().unwrap() { "signed" } else { "query" };
    format!("publickey {kind} {}", r.utf8().unwrap())
}

async fn raw_server<IO>(mut io: IO, replies: Vec<Vec<Vec<u8>>>) -> (IO, Vec<String>, Server)
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut server = Server::new(server_config().build());
    let mut replies = replies.into_iter();
    let mut asked = Vec::new();
    let mut welcomed = false;
    let mut buf = vec![0u8; 1 << 16];
    let mut actions = server.process(Event::Connected);
    loop {
        let mut out = Vec::new();
        let mut payloads = Vec::new();
        for action in actions {
            match action {
                Action::Write(bytes) => out.extend(bytes),
                Action::RawReceived(payload) => {
                    if let Ok(Message::UserauthRequest(r)) = Message::decode(&payload) {
                        asked.push(describe(&r.method, &r.method_data));
                        payloads.extend(replies.next().unwrap());
                    }
                }
                _ => {}
            }
        }
        if server.phase() == Phase::Auth && !welcomed {
            welcomed = true;
            server.set_raw_receive(true);
            payloads.push(banner("welcome"));
        }
        for payload in payloads {
            for action in server.send_raw(&payload) {
                if let Action::Write(bytes) = action {
                    out.extend(bytes);
                }
            }
        }
        io.write_all(&out).await.unwrap();
        if replies.len() == 0 {
            return (io, asked, server);
        }
        let n = io.read(&mut buf).await.unwrap();
        assert!(n > 0, "the client hung up after {asked:?}");
        actions = server.process(Event::Received(&buf[..n]));
    }
}

fn banner(message: &str) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(number::USERAUTH_BANNER)
        .string(message.as_bytes())
        .string(b"");
    w.into_bytes()
}

fn auth_failure(methods: &[&str]) -> Vec<u8> {
    Message::UserauthFailure(UserauthFailure::new(names(methods), false)).encode()
}

fn auth_success() -> Vec<u8> {
    Message::UserauthSuccess(UserauthSuccess::default()).encode()
}

fn pk_ok(algorithm: &str, blob: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(number::USERAUTH_PK_OK)
        .string(algorithm.as_bytes())
        .string(blob);
    w.into_bytes()
}

#[tokio::test]
async fn opening_sends_no_attempt_and_none_returns_the_methods() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(raw_server(
        server_io,
        vec![
            vec![banner("later"), auth_failure(&["password"])],
            vec![auth_failure(&["password", "keyboard-interactive"])],
        ],
    ));
    let mut client = client();
    let mut seen = Seen::accepting();
    let mut login = open_with(client_io, &mut client, &Deadlines::new(), &mut seen).await;
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        failed(&["password"], false)
    );
    assert_eq!(
        soon(login.none()).await.unwrap(),
        failed(&["password", "keyboard-interactive"], false)
    );
    assert_eq!(soon(server).await.unwrap().1, ["password", "none"]);
    assert_eq!(seen.banners, [b"welcome".to_vec(), b"later".to_vec()]);
}

#[tokio::test]
async fn a_failure_read_with_the_questions_is_the_answer() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let mut questions = Writer::new();
    questions
        .u8(number::USERAUTH_INFO_REQUEST)
        .string(b"")
        .string(b"")
        .string(b"")
        .u32(0);
    let server = tokio::spawn(raw_server(
        server_io,
        vec![
            vec![questions.into_bytes(), auth_failure(&["password"])],
            vec![auth_success()],
        ],
    ));
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    assert_eq!(
        soon(login.keyboard_interactive()).await.unwrap(),
        failed(&["password"], false)
    );
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        Attempt::Authenticated
    );
    soon(server).await.unwrap();
}

#[tokio::test]
async fn what_the_server_sends_right_behind_its_acceptance_is_in_the_events() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let mut request = Writer::new();
    request
        .u8(number::GLOBAL_REQUEST)
        .string(b"hostkeys-00@openssh.com")
        .bool(false);
    let server = tokio::spawn(raw_server(
        server_io,
        vec![vec![auth_success(), request.into_bytes()]],
    ));
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        Attempt::Authenticated
    );
    soon(server).await.unwrap();
    let (_io, events) = login.finish();
    assert!(
        matches!(&events[..], [Action::GlobalRequest(r)] if r.kind() == "hostkeys-00@openssh.com"),
        "{events:?}"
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

fn rsa_key() -> PrivateKey {
    PrivateKey::rsa(
        &hex(test_keys::RSA_N),
        &hex(test_keys::RSA_E),
        Zeroizing::new(hex(test_keys::RSA_D)),
        Zeroizing::new(hex(test_keys::RSA_P)),
        Zeroizing::new(hex(test_keys::RSA_Q)),
    )
    .unwrap()
}

#[tokio::test]
async fn a_key_refused_at_the_query_differs_from_a_signature_refused() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let key = rsa_key();
    let server = tokio::spawn(raw_server(
        server_io,
        vec![
            vec![auth_failure(&["publickey"])],
            vec![pk_ok("rsa-sha2-512", &key.public_blob())],
            vec![auth_failure(&["publickey"])],
        ],
    ));
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    assert_eq!(
        soon(login.publickey(&key)).await.unwrap(),
        Attempt::KeyRefused {
            methods: names(&["publickey"])
        }
    );
    assert_eq!(
        soon(login.publickey_as(&key, "rsa-sha2-512"))
            .await
            .unwrap(),
        failed(&["publickey"], false)
    );
    assert_eq!(
        soon(server).await.unwrap().1,
        [
            "publickey query rsa-sha2-256",
            "publickey query rsa-sha2-512",
            "publickey signed rsa-sha2-512",
        ]
    );
}

#[tokio::test]
async fn the_servers_signature_algorithms_are_read_between_calls_to_choose_one() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(raw_server(
        server_io,
        vec![vec![auth_failure(&["publickey"])]],
    ));
    let mut client = client();
    let mut login = open(client_io, &mut client).await;
    let algorithm = login
        .client()
        .server_sig_algs()
        .expect("no server-sig-algs")
        .into_iter()
        .rfind(|a| a.starts_with("rsa-sha2-"))
        .expect("no rsa-sha2 algorithm")
        .to_owned();
    assert_eq!(
        soon(login.publickey_as(&rsa_key(), &algorithm))
            .await
            .unwrap(),
        Attempt::KeyRefused {
            methods: names(&["publickey"])
        }
    );
    assert_eq!(
        soon(server).await.unwrap().1,
        ["publickey query rsa-sha2-512"]
    );
}

async fn against_a_server_that_stopped(password: Zeroizing<Vec<u8>>) -> Attempt {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(raw_server(
        server_io,
        vec![vec![auth_failure(&["password"])]],
    ));
    let mut client = client();
    let mut login = open_with(
        client_io,
        &mut client,
        &Deadlines::new().phase(Phase::Auth, Duration::from_secs(1)),
        Seen::accepting(),
    )
    .await;
    assert_eq!(
        soon(login.none()).await.unwrap(),
        failed(&["password"], false)
    );
    let _kept_open = soon(server).await.unwrap();
    soon(login.password(password)).await.unwrap()
}

#[tokio::test]
async fn a_deadline_ends_an_attempt_the_server_does_not_answer() {
    assert_eq!(
        against_a_server_that_stopped(secret("pw")).await,
        Attempt::Closed(ENDED_BY_THE_DEADLINE)
    );
}

#[tokio::test]
async fn a_deadline_ends_an_attempt_that_cannot_be_written() {
    let longer_than_the_pipe = "p".repeat(1 << 17);
    assert_eq!(
        against_a_server_that_stopped(secret(&longer_than_the_pipe)).await,
        Attempt::Closed(ENDED_BY_THE_DEADLINE)
    );
}

async fn open_to_a_server_that_stops_reading<'a>(
    client: &'a mut Client,
    deadlines: &Deadlines,
) -> (
    Login<'a, Join<DuplexStream, DuplexStream>, Seen>,
    DuplexStream,
    Server,
) {
    let (server_reads, client_writes) = tokio::io::duplex(1 << 16);
    let (server_writes, client_reads) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(raw_server(
        tokio::io::join(server_reads, server_writes),
        vec![vec![auth_failure(&["password"])]],
    ));
    let io = tokio::io::join(client_reads, client_writes);
    let mut login = open_with(io, client, deadlines, Seen::accepting()).await;
    assert_eq!(
        soon(login.none()).await.unwrap(),
        failed(&["password"], false)
    );
    let (io, _, server) = soon(server).await.unwrap();
    let (server_reads, server_writes) = io.into_inner();
    drop(server_reads);
    (login, server_writes, server)
}

#[tokio::test]
async fn a_failed_write_is_returned_though_the_server_stays_silent() {
    let mut client = client();
    let (mut login, _silent, _) =
        open_to_a_server_that_stops_reading(&mut client, &Deadlines::new()).await;
    let error = soon(login.password(secret("pw"))).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn a_failed_write_is_returned_no_later_than_the_deadline() {
    let mut client = client();
    let deadlines = Deadlines::new().phase(Phase::Auth, Duration::from_secs(1));
    let (mut login, _silent, _) =
        open_to_a_server_that_stops_reading(&mut client, &deadlines).await;
    tokio::time::sleep(Duration::from_millis(900)).await;
    let called = std::time::Instant::now();
    let _ = soon(login.password(secret("pw"))).await;
    assert!(called.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn a_disconnect_still_on_its_way_when_the_write_fails_is_returned() {
    let mut client = client();
    let (mut login, mut to_client, mut server) =
        open_to_a_server_that_stops_reading(&mut client, &Deadlines::new()).await;
    let bytes: Vec<u8> = server
        .disconnect(DisconnectReason::BY_APPLICATION, "too slow")
        .into_iter()
        .filter_map(|action| match action {
            Action::Write(bytes) => Some(bytes),
            _ => None,
        })
        .flatten()
        .collect();
    tokio::spawn(async move {
        for part in bytes.chunks(bytes.len().div_ceil(2)) {
            tokio::time::sleep(Duration::from_millis(50)).await;
            to_client.write_all(part).await.unwrap();
        }
    });
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        refused_as_slow()
    );
}

const SAID: &str = "로그인 시간 3분이 지났습니다. 다시 접속하세요";

fn saying_after(limit: Duration) -> Deadlines {
    Deadlines::new().phase_saying(Phase::Auth, limit, SAID)
}

fn told_the_deadline(phase: Phase) -> Closed {
    Closed::Peer {
        reason: DisconnectReason::BY_APPLICATION,
        description: SAID.to_owned(),
        phase,
    }
}

async fn served_closed(server: Served) -> Closed {
    match soon(server).await.unwrap().0 {
        Accepted::Closed(closed) => closed,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_attempt_after_the_deadline_tells_the_server_the_deadlines_text() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (server, _) = serve_passwords(server_io, server_config().build());
    let mut client = client();
    let mut login = open_with(
        client_io,
        &mut client,
        &saying_after(Duration::from_millis(200)),
        Seen::accepting(),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        soon(login.none()).await.unwrap(),
        Attempt::Closed(ENDED_BY_THE_DEADLINE)
    );
    assert_eq!(served_closed(server).await, told_the_deadline(Phase::Auth));
}

#[tokio::test]
async fn a_deadline_passing_while_the_answer_is_awaited_tells_the_server_its_text() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = serve(server_io, server_config().build(), |_| async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        Verdict::Reject
    });
    let mut client = client();
    let mut login = open_with(
        client_io,
        &mut client,
        &saying_after(Duration::from_millis(300)),
        Seen::accepting(),
    )
    .await;
    assert_eq!(
        soon(login.password(secret("pw"))).await.unwrap(),
        Attempt::Closed(ENDED_BY_THE_DEADLINE)
    );
    assert_eq!(served_closed(server).await, told_the_deadline(Phase::Auth));
    drop(login);
}

#[tokio::test]
async fn a_deadline_passing_while_the_host_key_is_judged_tells_the_server_its_text() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let server = serve(server_io, server_config().build(), |_| async {
        Verdict::Accept(())
    });
    let mut client = client();
    let opened = soon(Login::open(
        client_io,
        &mut client,
        &saying_after(Duration::from_millis(300)),
        Undecided,
    ))
    .await
    .unwrap();
    match opened {
        Opened::Closed(closed) => assert_eq!(
            closed,
            Closed::Local {
                reason: DisconnectReason::BY_APPLICATION,
                error: Error::DeadlineExceeded,
                phase: Phase::Handshake,
            }
        ),
        _ => panic!("opened"),
    }
    assert_eq!(
        served_closed(server).await,
        told_the_deadline(Phase::Handshake)
    );
}

type Log = Arc<Mutex<Vec<String>>>;

const PASSWORD: &str = "pw";
const WRONG: &str = "wrong";
const CODE: &str = "Code: ";

fn tried(password: &str) -> String {
    format!("password {password}")
}

fn answered(answers: &[String]) -> String {
    format!("answers {answers:?}")
}

fn answered_empty() -> String {
    answered(&vec![String::new(); round(CODE).prompts().len()])
}

fn settling_server(
    io: DuplexStream,
    config: ServerConfig,
    rounds: usize,
    accept_empty: bool,
) -> (Served, Log) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let server = serve(io, config, move |request| {
        let log = log.clone();
        async move {
            let note = |line: String| log.lock().unwrap().push(line);
            match request {
                AuthRequest::Password(request) => {
                    let password = String::from_utf8(request.password().to_vec()).unwrap();
                    note(tried(&password));
                    if password == PASSWORD {
                        Verdict::Accept(())
                    } else {
                        Verdict::Reject
                    }
                }
                AuthRequest::None(_) => {
                    note("none".to_owned());
                    Verdict::Reject
                }
                AuthRequest::KeyboardInteractive(_, mut challenge) => {
                    note("keyboard-interactive".to_owned());
                    for _ in 0..rounds {
                        let Some(answers) = challenge.ask(round(CODE)).await else {
                            return Verdict::Reject;
                        };
                        let answers: Vec<String> = answers
                            .answers()
                            .iter()
                            .map(|a| String::from_utf8(a.to_vec()).unwrap())
                            .collect();
                        note(answered(&answers));
                    }
                    if accept_empty {
                        Verdict::Accept(())
                    } else {
                        Verdict::Reject
                    }
                }
                other => panic!("{other:?}"),
            }
        }
    });
    (server, seen)
}

fn asking_and_passwords() -> ServerConfigBuilder {
    server_config().keyboard_interactive(true)
}

async fn left_unanswered(client: &mut Client, io: DuplexStream) -> Login<'_, DuplexStream, Seen> {
    let mut login = open(io, client).await;
    assert_eq!(
        soon(login.keyboard_interactive()).await.unwrap(),
        Attempt::Questions(round(CODE))
    );
    login
}

fn after_settling(then: &[&str]) -> Vec<String> {
    let empty = answered_empty();
    names(&[&["keyboard-interactive", empty.as_str()], then].concat())
}

async fn served_authenticated(server: Served) {
    let (accepted, _) = soon(server).await.unwrap();
    assert!(
        matches!(accepted, Accepted::Authenticated { .. }),
        "{accepted:?}"
    );
}

fn too_many_failures() -> Attempt {
    Attempt::Closed(Closed::Peer {
        reason: DisconnectReason::PROTOCOL_ERROR,
        description: "too many authentication failures".to_owned(),
        phase: Phase::Auth,
    })
}

#[tokio::test]
async fn a_password_in_place_of_the_answers_settles_them_empty_and_then_authenticates() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (server, seen) = settling_server(server_io, asking_and_passwords().build(), 1, false);
    let mut client = client();
    let mut login = left_unanswered(&mut client, client_io).await;
    assert_eq!(
        soon(login.password(secret(PASSWORD))).await.unwrap(),
        Attempt::Authenticated
    );
    served_authenticated(server).await;
    assert_eq!(*seen.lock().unwrap(), after_settling(&[&tried(PASSWORD)]));
}

#[tokio::test]
async fn a_wrong_password_in_place_of_the_answers_returns_its_own_failure() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (server, seen) = settling_server(server_io, asking_and_passwords().build(), 1, false);
    let mut client = client();
    let mut login = left_unanswered(&mut client, client_io).await;
    assert_eq!(
        soon(login.password(secret(WRONG))).await.unwrap(),
        failed(&["password", "keyboard-interactive"], false)
    );
    assert_eq!(*seen.lock().unwrap(), after_settling(&[&tried(WRONG)]));
    assert_eq!(
        soon(login.password(secret(PASSWORD))).await.unwrap(),
        Attempt::Authenticated
    );
    served_authenticated(server).await;
    assert_eq!(
        *seen.lock().unwrap(),
        after_settling(&[&tried(WRONG), &tried(PASSWORD)])
    );
}

#[tokio::test]
async fn every_round_the_server_asks_while_settling_is_answered_empty() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (server, seen) = settling_server(server_io, asking_and_passwords().build(), 3, false);
    let mut client = client();
    let mut login = left_unanswered(&mut client, client_io).await;
    assert_eq!(
        soon(login.password(secret(PASSWORD))).await.unwrap(),
        Attempt::Authenticated
    );
    served_authenticated(server).await;
    let empty = answered_empty();
    assert_eq!(
        *seen.lock().unwrap(),
        after_settling(&[&empty, &empty, &tried(PASSWORD)])
    );
}

#[tokio::test]
async fn empty_answers_the_server_accepts_authenticate_without_the_new_request() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (server, seen) = settling_server(server_io, asking_and_passwords().build(), 1, true);
    let mut client = client();
    let mut login = left_unanswered(&mut client, client_io).await;
    assert_eq!(
        soon(login.password(secret(PASSWORD))).await.unwrap(),
        Attempt::Authenticated
    );
    served_authenticated(server).await;
    assert_eq!(*seen.lock().unwrap(), after_settling(&[]));
}

#[tokio::test]
async fn none_in_place_of_the_answers_is_sent_after_settling() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let config = asking_and_passwords().none_requests(true).build();
    let (_server, seen) = settling_server(server_io, config, 1, false);
    let mut client = client();
    let mut login = left_unanswered(&mut client, client_io).await;
    assert_eq!(
        soon(login.none()).await.unwrap(),
        failed(&["password", "keyboard-interactive"], false)
    );
    assert_eq!(*seen.lock().unwrap(), after_settling(&["none"]));
}

#[tokio::test]
async fn a_public_key_in_place_of_the_answers_is_offered_after_settling() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (_server, seen) = settling_server(server_io, asking_and_passwords().build(), 1, false);
    let mut client = client();
    let mut login = left_unanswered(&mut client, client_io).await;
    assert_eq!(
        soon(login.publickey(&rsa_key())).await.unwrap(),
        Attempt::KeyRefused {
            methods: names(&["password", "keyboard-interactive"])
        }
    );
    assert_eq!(*seen.lock().unwrap(), after_settling(&[]));
}

#[tokio::test]
async fn keyboard_interactive_in_place_of_the_answers_asks_anew_after_settling() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (_server, seen) = settling_server(server_io, asking_and_passwords().build(), 1, false);
    let mut client = client();
    let mut login = left_unanswered(&mut client, client_io).await;
    assert_eq!(
        soon(login.keyboard_interactive()).await.unwrap(),
        Attempt::Questions(round(CODE))
    );
    assert_eq!(
        *seen.lock().unwrap(),
        after_settling(&["keyboard-interactive"])
    );
}

#[tokio::test]
async fn the_settled_round_counts_as_a_failure_against_the_servers_limit() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let config = asking_and_passwords()
        .max_auth_tries(NonZeroU32::new(2).unwrap())
        .build();
    let (server, seen) = settling_server(server_io, config, 1, false);
    let mut client = client();
    let mut login = left_unanswered(&mut client, client_io).await;
    assert_eq!(
        soon(login.password(secret(WRONG))).await.unwrap(),
        too_many_failures()
    );
    soon(server).await.unwrap();
    assert_eq!(*seen.lock().unwrap(), after_settling(&[&tried(WRONG)]));
}

#[tokio::test]
async fn answers_of_the_wrong_number_still_end_the_connection_unsettled() {
    let (server_io, client_io) = tokio::io::duplex(1 << 16);
    let (server, seen) = settling_server(server_io, asking_and_passwords().build(), 1, false);
    let mut client = client();
    let mut login = left_unanswered(&mut client, client_io).await;
    assert_eq!(
        soon(login.answer(Vec::new())).await.unwrap(),
        Attempt::Closed(Closed::Local {
            reason: DisconnectReason::PROTOCOL_ERROR,
            error: Error::UnexpectedEvent,
            phase: Phase::Auth,
        })
    );
    soon(server).await.unwrap();
    assert_eq!(*seen.lock().unwrap(), ["keyboard-interactive"]);
}
