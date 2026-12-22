//! Tokio adapter that drives the justssh sans-IO core over TCP.

mod connect;
mod login;

pub use connect::{AuthMethod, ClientHandler, Connected, connect};
pub use login::{Attempt, Login, LoginHandler, Opened};

use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::task::Poll;
use std::time::Duration;

use justssh::{
    Action, AuthMethods, ChannelId, Closed, DisconnectReason, Endpoint, Event, GlobalReplyToken,
    InfoRequest, InfoResponse, KeyboardInteractiveRequest, NoneRequest, OpenFailureReason,
    PasswordRequest, Phase, ReplyToken, RequestToken, Server,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, sleep_until, timeout_at};

/// How long a connection may take to get past each phase, counted from the start of
/// [`accept`], [`connect`] or [`Login::open`]. A deadline for a phase also bounds every phase
/// before it.
///
/// A deadline that passes ends the connection with `SSH_MSG_DISCONNECT`, reason
/// [`BY_APPLICATION`](DisconnectReason::BY_APPLICATION), and the side that set it returns
/// [`Closed::Local`] with [`Error::DeadlineExceeded`](justssh::Error::DeadlineExceeded). The
/// description sent is the text given with the deadline that passed, else the one given to
/// [`saying`](Deadlines::saying), else `deadline exceeded`. The text goes out as UTF-8 bytes; an
/// OpenSSH client may show the bytes outside ASCII as octal escapes.
#[non_exhaustive]
#[derive(Debug, Clone, Default)]
pub struct Deadlines {
    phases: Vec<Limit>,
    saying: Option<String>,
}

#[derive(Debug, Clone)]
struct Limit {
    phase: Phase,
    limit: Duration,
    saying: Option<String>,
}

impl Deadlines {
    /// No deadlines.
    pub fn new() -> Self {
        Deadlines::default()
    }

    /// The connection must have left `phase` within `limit` of starting. x/crypto/ssh's
    /// handshake timeout is `phase(Phase::Auth, …)`.
    pub fn phase(mut self, phase: Phase, limit: Duration) -> Self {
        self.phases.push(Limit {
            phase,
            limit,
            saying: None,
        });
        self
    }

    /// [`phase`](Deadlines::phase), telling the peer `text` when this deadline ends the
    /// connection.
    pub fn phase_saying(mut self, phase: Phase, limit: Duration, text: impl Into<String>) -> Self {
        self.phases.push(Limit {
            phase,
            limit,
            saying: Some(text.into()),
        });
        self
    }

    /// Tells the peer `text` when a deadline given without one ends the connection.
    pub fn saying(mut self, text: impl Into<String>) -> Self {
        self.saying = Some(text.into());
        self
    }

    /// The earliest deadline still binding a connection in `current`.
    fn binding(&self, current: Phase) -> Option<&Limit> {
        self.phases
            .iter()
            .filter(|l| rank(current) <= rank(l.phase))
            .min_by_key(|l| l.limit)
    }

    fn until(&self, start: Instant, current: Phase) -> Option<Instant> {
        self.binding(current).map(|l| start + l.limit)
    }

    fn passed(&self, current: Phase) -> Event<'_> {
        let text = self.binding(current).and_then(|l| l.saying.as_deref());
        match text.or(self.saying.as_deref()) {
            Some(text) => Event::DeadlineExceededSaying(text),
            None => Event::DeadlineExceeded,
        }
    }
}

fn rank(phase: Phase) -> u8 {
    match phase {
        Phase::Handshake => 0,
        Phase::Auth => 1,
        Phase::Connected => 2,
        _ => u8::MAX,
    }
}

/// How [`accept`] ended.
#[non_exhaustive]
#[derive(Debug)]
pub enum Accepted<IO, T> {
    /// The client authenticated. `io` and the [`Server`] are positioned at the start of the
    /// connection protocol; `value` is what `authenticate`'s [`Verdict::Accept`] carried.
    Authenticated {
        io: IO,
        value: T,
        /// What the peer did that was handled along with the last authentication step, such as
        /// a channel open sent right behind the request; hand it to [`Session::new`].
        events: Vec<Action>,
    },
    /// The connection ended before authentication.
    Closed(Closed),
}

/// One authentication attempt, which [`accept`] hands to its `authenticate`.
#[non_exhaustive]
#[derive(Debug)]
pub enum AuthRequest {
    /// A `none` request, which only a server built with
    /// [`none_requests(true)`](justssh::ServerConfigBuilder::none_requests) hands over, and only
    /// before a [`Verdict::PartialSuccess`].
    None(NoneRequest),
    Password(PasswordRequest),
    /// A keyboard-interactive attempt (RFC 4256): `authenticate` may ask the client rounds of
    /// questions through the [`Challenge`] before it gives its verdict, as x/crypto/ssh's
    /// `KeyboardInteractiveCallback` does through its `KeyboardInteractiveChallenge`.
    KeyboardInteractive(KeyboardInteractiveRequest, Challenge),
}

type Round = (InfoRequest, oneshot::Sender<InfoResponse>);

/// Asks the client of one keyboard-interactive attempt rounds of questions, one at a time;
/// [`accept`] sends each and reads the answers while `authenticate` waits.
#[derive(Debug)]
pub struct Challenge {
    rounds: mpsc::Sender<Round>,
}

impl Challenge {
    /// Sends `round` and returns the client's answers, one for each question in order. There
    /// is no bound on the number of rounds. `None` once the attempt is over, when the
    /// challenge was kept past the verdict. `authenticate` keeps being polled while the
    /// answers are awaited, so a verdict it gives meanwhile ends the attempt at once. If the
    /// client's answers do not match the round, the attempt counts as a failure and [`accept`]
    /// drops `authenticate`; if the client sends a new request in their place, [`accept`] drops
    /// it without counting the attempt and judges the new request; if the connection ends, as it
    /// does when that request names another user, the client leaves or a deadline passes,
    /// [`accept`] drops it too and returns how it ended.
    pub async fn ask(&mut self, round: InfoRequest) -> Option<InfoResponse> {
        let (answers, answered) = oneshot::channel();
        self.rounds.send((round, answers)).await.ok()?;
        answered.await.ok()
    }
}

enum Pending {
    None(NoneRequest),
    Password(PasswordRequest),
    KeyboardInteractive(KeyboardInteractiveRequest),
}

#[derive(Default)]
struct Sorted {
    pending: Option<Pending>,
    answers: Option<InfoResponse>,
    closed: Option<Closed>,
}

async fn deliver<IO>(
    io: &mut IO,
    server: &mut Server,
    actions: Vec<Action>,
    events: &mut Vec<Action>,
    deadline: Option<Instant>,
) -> io::Result<Sorted>
where
    IO: AsyncWrite + Unpin,
{
    let mut out = Vec::new();
    let mut sorted = Sorted::default();
    for action in actions {
        match action {
            Action::Write(bytes) => out.extend_from_slice(&bytes),
            Action::NoneRequest(request) => sorted.pending = Some(Pending::None(request)),
            Action::PasswordRequest(request) => sorted.pending = Some(Pending::Password(request)),
            Action::KeyboardInteractiveRequest(request) => {
                sorted.pending = Some(Pending::KeyboardInteractive(request))
            }
            Action::InfoResponse(response) => sorted.answers = Some(response),
            Action::KeyboardInteractiveEnded => {}
            Action::Closed(c) => sorted.closed = Some(c),
            other => events.push(other),
        }
    }
    if !out.is_empty() && !write(io, &out, deadline).await? {
        sorted.closed = Some(cut_off(server, sorted.closed.take()));
    }
    Ok(sorted)
}

fn cut_off(server: &mut Server, closed: Option<Closed>) -> Closed {
    closed
        .or_else(|| {
            server
                .process(Event::DeadlineExceeded)
                .into_iter()
                .find_map(|a| match a {
                    Action::Closed(c) => Some(c),
                    _ => None,
                })
        })
        .expect("a deadline ends the connection")
}

enum Judged<T> {
    Verdict(Verdict<T>),
    Failed(Vec<Action>),
    Deadline,
    Closed(Closed),
}

enum Next<T> {
    Verdict(Verdict<T>),
    Round(Round),
    Read(io::Result<usize>),
    Deadline,
}

async fn judge<IO, T>(
    verdict: impl Future<Output = Verdict<T>>,
    mut rounds: mpsc::Receiver<Round>,
    io: &mut IO,
    server: &mut Server,
    buf: &mut [u8],
    events: &mut Vec<Action>,
    deadline: Option<Instant>,
) -> io::Result<Judged<T>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut verdict = pin!(verdict);
    let mut expiry = pin!(async {
        match deadline {
            Some(at) => sleep_until(at).await,
            None => std::future::pending().await,
        }
    });
    let mut owed: Option<oneshot::Sender<InfoResponse>> = None;
    loop {
        let room = server.input_room().min(buf.len());
        let next = poll_fn(|cx| {
            if let Poll::Ready(v) = verdict.as_mut().poll(cx) {
                return Poll::Ready(Next::Verdict(v));
            }
            if owed.is_none()
                && let Poll::Ready(Some(round)) = rounds.poll_recv(cx)
            {
                return Poll::Ready(Next::Round(round));
            }
            if room > 0 {
                let mut read = ReadBuf::new(&mut buf[..room]);
                if let Poll::Ready(r) = Pin::new(&mut *io).poll_read(cx, &mut read) {
                    return Poll::Ready(Next::Read(r.map(|()| read.filled().len())));
                }
            }
            match expiry.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Next::Deadline),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;
        let actions = match next {
            Next::Verdict(v) => return Ok(Judged::Verdict(v)),
            Next::Deadline => return Ok(Judged::Deadline),
            Next::Round((round, answers)) => {
                owed = Some(answers);
                server.process(Event::AuthInfoRequest(&round))
            }
            Next::Read(n) => match n? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                n => server.process(Event::Received(&buf[..n])),
            },
        };
        if actions
            .iter()
            .any(|a| matches!(a, Action::KeyboardInteractiveEnded))
        {
            return Ok(Judged::Failed(actions));
        }
        let sorted = deliver(io, server, actions, events, deadline).await?;
        if let Some(closed) = sorted.closed {
            return Ok(Judged::Closed(closed));
        }
        if let Some(answers) = sorted.answers
            && let Some(owed) = owed.take()
        {
            let _ = owed.send(answers);
        }
    }
}

/// The answer [`accept`]'s `authenticate` gives to one authentication attempt.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict<T> {
    /// The client is authenticated; [`accept`] returns the value with the connection.
    Accept(T),
    /// The attempt failed: the client may try again until the server's `max_auth_tries` is
    /// reached, which ends the connection with `too many authentication failures`. The client's
    /// first `none` request is not counted when nothing has failed before it. The client is told
    /// the methods of the last [`RejectWith`](Verdict::RejectWith) or
    /// [`PartialSuccess`](Verdict::PartialSuccess), or before one every method the server offers.
    Reject,
    /// The attempt failed as with [`Reject`](Verdict::Reject), and from now on only these methods
    /// may continue, as [`Event::AuthRejectedWith`] says.
    RejectWith(AuthMethods),
    /// The attempt succeeded, but authentication continues with one of these methods: the client
    /// is told so, the attempt is not counted against `max_auth_tries`, and [`accept`] goes on
    /// with the client's next request, as [`Event::AuthPartialSuccess`] says.
    PartialSuccess(AuthMethods),
    /// The connection ends at once with `SSH_MSG_DISCONNECT` carrying `reason` and
    /// `description` as given, without counting a failure; [`accept`] returns
    /// [`Closed::Requested`] with `reason`.
    Refuse {
        reason: DisconnectReason,
        description: String,
    },
}

/// Runs `server` over `io` through the handshake and user authentication, and returns as soon
/// as the client is authenticated. Each attempt is passed to `authenticate`, whose [`Verdict`]
/// answers it and which may take as long as it needs; the connection waits, and other
/// connections are not held up. A keyboard-interactive attempt comes with a [`Challenge`] that
/// asks the client rounds of questions before the verdict.
///
/// A client that leaves while `authenticate` judges ends `accept` at once, and the future
/// `authenticate` returned is dropped where it waits. What such a client sent before is not
/// judged. If it sent as much as [`Server::input_room`] allows, or more, its leaving is seen only
/// once `authenticate` answers or a deadline passes.
///
/// An I/O error, or the peer closing the stream without `SSH_MSG_DISCONNECT`, is returned as
/// `Err`; `server.phase()` then tells where the connection was.
pub async fn accept<IO, F, Fut, T>(
    mut io: IO,
    server: &mut Server,
    deadlines: &Deadlines,
    mut authenticate: F,
) -> io::Result<Accepted<IO, T>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(AuthRequest) -> Fut,
    Fut: Future<Output = Verdict<T>>,
{
    let start = Instant::now();
    let mut buf = vec![0u8; 32 * 1024];
    let mut accepted = None;
    let mut events = Vec::new();
    let mut deadline = None;
    let mut actions = server.process(Event::Connected);
    loop {
        if server.phase() != Phase::Closed {
            deadline = deadlines.until(start, server.phase());
        }
        let sorted = deliver(&mut io, server, actions, &mut events, deadline).await?;
        if let Some(closed) = sorted.closed {
            return Ok(Accepted::Closed(closed));
        }
        if server.phase() == Phase::Connected
            && let Some(value) = accepted
        {
            return Ok(Accepted::Authenticated { io, value, events });
        }

        if let Some(request) = sorted.pending {
            let (challenge, rounds) = mpsc::channel(1);
            let request = match request {
                Pending::None(request) => AuthRequest::None(request),
                Pending::Password(request) => AuthRequest::Password(request),
                Pending::KeyboardInteractive(request) => {
                    AuthRequest::KeyboardInteractive(request, Challenge { rounds: challenge })
                }
            };
            let judged = judge(
                authenticate(request),
                rounds,
                &mut io,
                &mut *server,
                &mut buf,
                &mut events,
                deadline,
            )
            .await?;
            actions = match judged {
                Judged::Verdict(Verdict::Accept(value)) => {
                    accepted = Some(value);
                    server.process(Event::AuthAccepted)
                }
                Judged::Verdict(Verdict::Reject) => server.process(Event::AuthRejected),
                Judged::Verdict(Verdict::RejectWith(methods)) => {
                    server.process(Event::AuthRejectedWith(methods))
                }
                Judged::Verdict(Verdict::PartialSuccess(methods)) => {
                    server.process(Event::AuthPartialSuccess(methods))
                }
                Judged::Verdict(Verdict::Refuse {
                    reason,
                    description,
                }) => server.process(Event::AuthRefused {
                    reason,
                    description: &description,
                }),
                Judged::Failed(actions) => actions,
                Judged::Deadline => server.process(deadlines.passed(server.phase())),
                Judged::Closed(closed) => return Ok(Accepted::Closed(closed)),
            };
            continue;
        }

        let read = match deadline {
            Some(at) => timeout_at(at, io.read(&mut buf)).await.ok(),
            None => Some(io.read(&mut buf).await),
        };
        actions = match read {
            None => server.process(deadlines.passed(server.phase())),
            Some(n) => match n? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                n => server.process(Event::Received(&buf[..n])),
            },
        };
    }
}

/// Writes and flushes `bytes`; `false` if `deadline` passed first.
async fn write<IO>(io: &mut IO, bytes: &[u8], deadline: Option<Instant>) -> io::Result<bool>
where
    IO: AsyncWrite + Unpin,
{
    let send = async {
        io.write_all(bytes).await?;
        io.flush().await
    };
    match deadline {
        Some(at) => match timeout_at(at, send).await {
            Ok(r) => r.map(|()| true),
            Err(_) => Ok(false),
        },
        None => send.await.map(|()| true),
    }
}

/// An authenticated connection: the stream and its [`Server`] or [`Client`](justssh::Client), run
/// through the connection protocol. [`next`](Session::next) hands over what the peer does; the
/// other methods send.
///
/// Every method is cancel-safe: output not yet written stays queued and goes out on the next
/// call. A command takes effect when it is called, so a cancelled one is not to be repeated.
pub struct Session<IO, E = Server> {
    io: IO,
    endpoint: E,
    buf: Vec<u8>,
    out: Vec<u8>,
    written: usize,
    events: std::collections::VecDeque<Action>,
    /// The peer closed the stream while output was being written.
    read_closed: bool,
}

impl<IO, E> Session<IO, E>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    E: Endpoint,
{
    /// A session over the stream and endpoint that [`accept`] or [`connect`] authenticated,
    /// starting with the `events` it returned.
    pub fn new(io: IO, endpoint: E, events: Vec<Action>) -> Self {
        Session {
            io,
            endpoint,
            buf: vec![0u8; 32 * 1024],
            out: Vec::new(),
            written: 0,
            events: events.into(),
            read_closed: false,
        }
    }

    pub fn endpoint(&self) -> &E {
        &self.endpoint
    }

    /// Opens a channel of type `kind`; the peer's answer comes from [`next`](Session::next) as
    /// [`Action::ChannelOpened`] or [`Action::ChannelOpenFailed`].
    pub async fn open_channel(
        &mut self,
        kind: impl AsRef<[u8]>,
        data: Vec<u8>,
    ) -> io::Result<Option<ChannelId>> {
        let (channel, actions) = self.endpoint.open_channel(kind.as_ref(), data);
        self.send(actions).await?;
        Ok(channel)
    }

    /// The next thing the peer did — never [`Action::Write`]. [`Action::Closed`] is the last
    /// one; after it, `None`. An I/O error, or the peer closing the stream without
    /// `SSH_MSG_DISCONNECT`, is returned as `Err`.
    pub async fn next(&mut self) -> io::Result<Option<Action>> {
        loop {
            self.flush().await?;
            if let Some(action) = self.events.pop_front() {
                return Ok(Some(action));
            }
            if self.endpoint.phase() == Phase::Closed {
                return Ok(None);
            }
            if self.read_closed {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let n = self.io.read(&mut self.buf).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let actions = self.endpoint.process(Event::Received(&self.buf[..n]));
            self.absorb(actions);
        }
    }

    pub async fn accept_channel(&mut self, channel: ChannelId, data: Vec<u8>) -> io::Result<()> {
        let actions = self.endpoint.accept_channel(channel, data);
        self.send(actions).await
    }

    pub async fn reject_channel(
        &mut self,
        channel: ChannelId,
        reason: OpenFailureReason,
        description: impl AsRef<[u8]>,
    ) -> io::Result<()> {
        let actions = self
            .endpoint
            .reject_channel(channel, reason, description.as_ref());
        self.send(actions).await
    }

    /// Queues `data` and sends what the peer's window allows, without waiting for the rest;
    /// [`Action::ChannelDrained`] from [`next`](Session::next) reports when what waited has gone.
    /// `ChannelInfo::queued` tells how much waits, which is the consumer's to bound.
    pub async fn queue_data(&mut self, channel: ChannelId, data: &[u8]) -> io::Result<()> {
        let actions = self.endpoint.channel_data(channel, data);
        self.send(actions).await
    }

    /// [`queue_data`](Session::queue_data) for extended data of type `code`.
    pub async fn queue_extended_data(
        &mut self,
        channel: ChannelId,
        code: u32,
        data: &[u8],
    ) -> io::Result<()> {
        let actions = self.endpoint.channel_extended_data(channel, code, data);
        self.send(actions).await
    }

    /// Sends `data` and returns once the peer's window has taken all of it, reading meanwhile;
    /// what the peer does in the meantime is kept for [`next`](Session::next).
    pub async fn data(&mut self, channel: ChannelId, data: &[u8]) -> io::Result<()> {
        let actions = self.endpoint.channel_data(channel, data);
        self.send(actions).await?;
        self.drain(channel).await
    }

    /// Sends extended data of type `code` (1 is stderr) and waits like [`data`](Session::data).
    pub async fn extended_data(
        &mut self,
        channel: ChannelId,
        code: u32,
        data: &[u8],
    ) -> io::Result<()> {
        let actions = self.endpoint.channel_extended_data(channel, code, data);
        self.send(actions).await?;
        self.drain(channel).await
    }

    /// Reads until nothing is queued for `channel`, it has closed, the connection has, or a key
    /// re-exchange waits for the host key to be judged.
    async fn drain(&mut self, channel: ChannelId) -> io::Result<()> {
        while self.endpoint.phase() != Phase::Closed
            && !self
                .events
                .iter()
                .any(|a| matches!(a, Action::VerifyHostKey { .. }))
            && self
                .endpoint
                .channel_info(channel)
                .is_some_and(|info| info.queued() > 0)
        {
            if self.read_closed {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let n = self.io.read(&mut self.buf).await?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let actions = self.endpoint.process(Event::Received(&self.buf[..n]));
            self.send(actions).await?;
        }
        Ok(())
    }

    /// Starts a key re-exchange, as the endpoint's `rekey`. A timer that rekeys every so often
    /// calls this.
    pub async fn rekey(&mut self) -> io::Result<()> {
        let actions = self.endpoint.rekey();
        self.send(actions).await
    }

    /// Answers the [`Action::VerifyHostKey`] a client's key re-exchange handed over from
    /// [`next`](Session::next): `accept` takes the key and the exchange goes on; otherwise the
    /// connection ends. Until it is answered nothing more from the peer is handled. Accepting without
    /// checking takes any key, a different one included, as x/crypto/ssh's callback would.
    pub async fn answer_host_key(&mut self, accept: bool) -> io::Result<()> {
        let event = if accept {
            Event::HostKeyAccepted
        } else {
            Event::HostKeyRejected
        };
        let actions = self.endpoint.process(event);
        self.send(actions).await
    }

    pub async fn eof(&mut self, channel: ChannelId) -> io::Result<()> {
        let actions = self.endpoint.channel_eof(channel);
        self.send(actions).await
    }

    pub async fn close(&mut self, channel: ChannelId) -> io::Result<()> {
        let actions = self.endpoint.channel_close(channel);
        self.send(actions).await
    }

    /// Closes `channel` now, dropping whatever is still queued for it.
    pub async fn abort(&mut self, channel: ChannelId) -> io::Result<()> {
        let actions = self.endpoint.channel_abort(channel);
        self.send(actions).await
    }

    /// Sends `SSH_MSG_DISCONNECT` and ends the connection; [`next`](Session::next) then
    /// returns the [`Action::Closed`].
    pub async fn disconnect(
        &mut self,
        reason: justssh::DisconnectReason,
        description: &str,
    ) -> io::Result<()> {
        let actions = self.endpoint.disconnect(reason, description);
        self.send(actions).await
    }

    /// Sends a channel request; when it wants a reply, the token returned comes back with it
    /// from [`next`](Session::next) in [`Action::ChannelRequestReply`].
    pub async fn request(
        &mut self,
        channel: ChannelId,
        kind: impl AsRef<[u8]>,
        want_reply: bool,
        data: Vec<u8>,
    ) -> io::Result<Option<RequestToken>> {
        let (token, actions) =
            self.endpoint
                .channel_request(channel, kind.as_ref(), want_reply, data);
        self.send(actions).await?;
        Ok(token)
    }

    pub async fn reply(&mut self, token: ReplyToken, ok: bool) -> io::Result<()> {
        let actions = self.endpoint.reply_channel_request(token, ok);
        self.send(actions).await
    }

    /// Sends a global request; when it wants a reply, the token returned comes back with it
    /// from [`next`](Session::next) in [`Action::GlobalRequestReply`].
    pub async fn global_request(
        &mut self,
        kind: impl AsRef<[u8]>,
        want_reply: bool,
        data: Vec<u8>,
    ) -> io::Result<Option<RequestToken>> {
        let (token, actions) = self
            .endpoint
            .global_request(kind.as_ref(), want_reply, data);
        self.send(actions).await?;
        Ok(token)
    }

    pub async fn reply_global(
        &mut self,
        token: GlobalReplyToken,
        ok: bool,
        data: Vec<u8>,
    ) -> io::Result<()> {
        let actions = self.endpoint.reply_global_request(token, ok, data);
        self.send(actions).await
    }

    /// Reports that `bytes` received on `channel` have been taken; see
    /// [`Server::channel_consumed`].
    pub async fn consumed(&mut self, channel: ChannelId, bytes: u32) -> io::Result<()> {
        let actions = self.endpoint.channel_consumed(channel, bytes);
        self.send(actions).await
    }

    async fn send(&mut self, actions: Vec<Action>) -> io::Result<()> {
        self.absorb(actions);
        self.flush().await
    }

    /// Queues writes as one buffer and everything else as events.
    fn absorb(&mut self, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Write(bytes) => self.out.extend_from_slice(&bytes),
                other => self.events.push_back(other),
            }
        }
    }

    /// Writes what is queued, one `write` at a time, remembering how far it got, then flushes.
    /// While a write or the flush waits, reads, and hands what arrives to the endpoint: its
    /// output joins the queue and the rest is kept for [`next`](Session::next).
    async fn flush(&mut self) -> io::Result<()> {
        enum Step {
            Wrote(usize),
            Flushed,
            Read(usize),
        }
        loop {
            let reading = !self.read_closed && self.endpoint.phase() != Phase::Closed;
            let (io, buf) = (&mut self.io, &mut self.buf);
            let rest = &self.out[self.written..];
            let step = poll_fn(|cx| {
                let wrote = if rest.is_empty() {
                    Pin::new(&mut *io).poll_flush(cx).map_ok(|()| Step::Flushed)
                } else {
                    Pin::new(&mut *io).poll_write(cx, rest).map_ok(Step::Wrote)
                };
                if wrote.is_ready() || !reading {
                    return wrote;
                }
                let mut read = ReadBuf::new(buf);
                match Pin::new(&mut *io).poll_read(cx, &mut read) {
                    Poll::Ready(r) => Poll::Ready(r.map(|()| Step::Read(read.filled().len()))),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await?;
            match step {
                Step::Wrote(0) => return Err(io::ErrorKind::WriteZero.into()),
                Step::Wrote(n) => self.written += n,
                Step::Flushed => {
                    self.out.clear();
                    self.written = 0;
                    return Ok(());
                }
                Step::Read(0) => self.read_closed = true,
                Step::Read(n) => {
                    let actions = self.endpoint.process(Event::Received(&self.buf[..n]));
                    self.absorb(actions);
                }
            }
        }
    }
}
