use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use justssh::{
    Action, Client, Closed, DisconnectReason, Event, InfoRequest, Phase, PrivateKey, Zeroizing,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::{Instant, timeout_at};

use crate::{Deadlines, write};

/// What a [`Login`] asks of the consumer, while it opens and during its attempts.
pub trait LoginHandler {
    /// Judges the server's host key blob, as
    /// [`ClientHandler::check_host_key`](crate::ClientHandler::check_host_key) does. Asked while
    /// the login opens, and again during an attempt when either side exchanges keys anew.
    fn check_host_key(&mut self, key: &[u8]) -> impl Future<Output = bool>;

    /// A message the server shows before authentication completes, unfiltered. Ignored by
    /// default.
    fn banner(&mut self, message: &[u8]) {
        let _ = message;
    }
}

impl<H: LoginHandler> LoginHandler for &mut H {
    fn check_host_key(&mut self, key: &[u8]) -> impl Future<Output = bool> {
        (**self).check_host_key(key)
    }

    fn banner(&mut self, message: &[u8]) {
        (**self).banner(message)
    }
}

/// How [`Login::open`] ended.
#[non_exhaustive]
pub enum Opened<'a, IO, H> {
    /// The host key was accepted and the server takes authentication requests.
    Ready(Login<'a, IO, H>),
    /// The connection ended first, as it does when the host key is refused.
    Closed(Closed),
}

/// The server's answer to one authentication attempt of a [`Login`], or to the answers given to
/// its questions.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attempt {
    /// The server accepted; [`Login::finish`] hands over the connection.
    Authenticated,
    /// The attempt did not complete authentication; `methods` may continue. With
    /// `partial_success` it succeeded, but more is required. `methods` are those the server last
    /// named: one that answers a password with a request to change it names none, and they are
    /// empty if it has named none yet.
    Failed {
        methods: Vec<String>,
        partial_success: bool,
    },
    /// The server refused the public key before a signature was sent. `methods` are those it
    /// last named.
    KeyRefused { methods: Vec<String> },
    /// The server asks these keyboard-interactive questions, for [`Login::answer`].
    Questions(InfoRequest),
    /// The connection ended. Every later attempt returns the same.
    Closed(Closed),
}

const LAST_READ: Duration = Duration::from_secs(1);

#[derive(Default)]
pub(crate) struct Sorted {
    out: Vec<u8>,
    host_key: Option<Vec<u8>>,
    answer: Option<Attempt>,
    pub(crate) cut_short: bool,
}

/// A client connection past its handshake, on which the caller makes one authentication attempt
/// per call and decides from each answer what to try next. [`connect`](crate::connect) makes
/// that choice itself, from methods given up front.
///
/// The login sets no limit on attempts and tries a method the server did not name if told to;
/// the server's own limit ends the connection. Nothing is read between calls: each call first
/// takes in, without waiting, what the server sent since the last, and a disconnect or an answer
/// to the attempt still pending found there is returned instead of sending the attempt. The
/// [`Deadlines`] run on between calls, and the call after one has passed ends the connection
/// instead of sending its attempt.
///
/// An I/O error, or the peer closing the stream without `SSH_MSG_DISCONNECT`, is returned as
/// `Err`. An attempt that meets an I/O error first reads, for at most a second and never past the
/// deadline, what the server sent before it, which needs the runtime's timers, and returns a disconnect found there as
/// [`Attempt::Closed`]. After an `Err`, or when a call is dropped before it finished, the
/// connection is unfit for another attempt: drop the login.
pub struct Login<'a, IO, H> {
    io: IO,
    pub(crate) client: &'a mut Client,
    pub(crate) handler: H,
    deadlines: Deadlines,
    start: Instant,
    pub(crate) deadline: Option<Instant>,
    buf: Vec<u8>,
    events: Vec<Action>,
    pub(crate) closed: Option<Closed>,
    owed: Option<usize>,
}

impl<'a, IO, H> Login<'a, IO, H>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    H: LoginHandler,
{
    /// Runs `client` over `io` through the handshake, `handler` judging the host key, and returns
    /// once the server takes authentication requests. None is sent, not even `none`. `deadlines`
    /// count from here until authentication.
    pub async fn open(
        io: IO,
        client: &'a mut Client,
        deadlines: &Deadlines,
        handler: H,
    ) -> io::Result<Opened<'a, IO, H>> {
        let mut login = Login {
            io,
            client,
            handler,
            deadlines: deadlines.clone(),
            start: Instant::now(),
            deadline: None,
            buf: vec![0u8; 32 * 1024],
            events: Vec::new(),
            closed: None,
            owed: None,
        };
        let mut actions = login.client.process(Event::Connected);
        loop {
            let sorted = login.deliver(actions).await?;
            if let Some(closed) = login.closed {
                return Ok(Opened::Closed(closed));
            }
            actions = match sorted.host_key {
                Some(key) => login.judge(&key).await,
                None if login.client.phase() == Phase::Auth => return Ok(Opened::Ready(login)),
                None => login.read().await?,
            };
        }
    }

    /// The client the login drives, such as for [`Client::server_sig_algs`] before
    /// [`publickey_as`](Login::publickey_as).
    pub fn client(&self) -> &Client {
        self.client
    }

    /// Tries `none`, which reports the methods the server takes.
    pub async fn none(&mut self) -> io::Result<Attempt> {
        self.attempt(|client| client.auth_none()).await
    }

    /// Tries `password`.
    pub async fn password(&mut self, password: Zeroizing<Vec<u8>>) -> io::Result<Attempt> {
        self.attempt(|client| client.auth_password(password)).await
    }

    /// Tries `key`, under the algorithm the server's `server-sig-algs` leads to: the server is
    /// asked whether it takes the key, and only then is a signature sent.
    /// [`Attempt::KeyRefused`] is its no to the question, [`Attempt::Failed`] to the signature.
    pub async fn publickey(&mut self, key: &PrivateKey) -> io::Result<Attempt> {
        self.attempt(|client| client.auth_publickey(key)).await
    }

    /// [`publickey`](Login::publickey) under `algorithm`, which must be one the key signs under;
    /// another ends the connection.
    pub async fn publickey_as(&mut self, key: &PrivateKey, algorithm: &str) -> io::Result<Attempt> {
        self.attempt(|client| client.auth_publickey_as(key, algorithm))
            .await
    }

    /// Tries keyboard-interactive (RFC 4256). The server's questions come back as
    /// [`Attempt::Questions`], for [`answer`](Login::answer).
    pub async fn keyboard_interactive(&mut self) -> io::Result<Attempt> {
        self.attempt(|client| client.auth_keyboard_interactive())
            .await
    }

    /// Answers the last [`Attempt::Questions`], one answer for each question in order; there may
    /// be none. The server may ask again, any number of times. A different number of answers, or
    /// answers nobody asked for, end the connection.
    ///
    /// Another attempt made in place of the answers first settles the questions: it answers each
    /// round with empty answers, as many times as the server asks, and reads the verdict, which
    /// the server counts as a failed attempt. On a failure the attempt is sent and its own answer
    /// returned; on success it returns [`Attempt::Authenticated`] and the attempt is not sent.
    pub async fn answer(&mut self, answers: Vec<Zeroizing<Vec<u8>>>) -> io::Result<Attempt> {
        self.owed = None;
        self.attempt(|client| client.answer_prompts(answers)).await
    }

    /// Gives up: sends `SSH_MSG_DISCONNECT` and ends the connection. Nothing is sent once it has
    /// ended.
    pub async fn disconnect(
        &mut self,
        reason: DisconnectReason,
        description: &str,
    ) -> io::Result<()> {
        let actions = self.client.disconnect(reason, description);
        self.deliver(actions).await?;
        Ok(())
    }

    /// After [`Attempt::Authenticated`], the stream, positioned with the [`Client`] at the start
    /// of the connection protocol, and what the server did that was handled along with its
    /// acceptance, both for [`Session::new`](crate::Session::new).
    pub fn finish(self) -> (IO, Vec<Action>) {
        (self.io, self.events)
    }

    pub(crate) async fn attempt(
        &mut self,
        request: impl FnOnce(&mut Client) -> Vec<Action>,
    ) -> io::Result<Attempt> {
        match self.send(request).await {
            Err(error) => {
                self.take_in_what_arrived().await;
                self.closed.clone().map(Attempt::Closed).ok_or(error)
            }
            answered => answered,
        }
    }

    async fn send(
        &mut self,
        request: impl FnOnce(&mut Client) -> Vec<Action>,
    ) -> io::Result<Attempt> {
        if let Some(arrived) = self.read_without_waiting()?
            && let Some(answer) = self.deliver_until_answer(arrived).await?
        {
            return Ok(answer);
        }
        if let Some(verdict) = self.settle_owed_rounds().await? {
            return Ok(verdict);
        }
        let actions = self.unless_overdue(request);
        self.run(actions).await
    }

    async fn settle_owed_rounds(&mut self) -> io::Result<Option<Attempt>> {
        while let Some(questions) = self.owed {
            let empty = vec![Zeroizing::new(Vec::new()); questions];
            let actions = self.unless_overdue(|client| client.answer_prompts(empty));
            match self.run(actions).await? {
                Attempt::Questions(_) => {}
                Attempt::Failed { .. } => return Ok(None),
                verdict => return Ok(Some(verdict)),
            }
        }
        Ok(None)
    }

    fn unless_overdue(&mut self, request: impl FnOnce(&mut Client) -> Vec<Action>) -> Vec<Action> {
        if self.deadline.is_some_and(|at| at <= Instant::now()) {
            self.deadline_passed()
        } else {
            request(self.client)
        }
    }

    fn read_without_waiting(&mut self) -> io::Result<Option<Vec<Action>>> {
        let mut read = ReadBuf::new(&mut self.buf);
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(result) = Pin::new(&mut self.io).poll_read(&mut cx, &mut read) else {
            return Ok(None);
        };
        result?;
        let n = read.filled().len();
        self.received(n).map(Some)
    }

    async fn take_in_what_arrived(&mut self) {
        let patience = Instant::now() + LAST_READ;
        let until = self.deadline.map_or(patience, |at| at.min(patience));
        while self.closed.is_none() {
            let read = within(Some(until), self.io.read(&mut self.buf)).await;
            let Some(Ok(arrived @ 1..)) = read else {
                return;
            };
            let actions = self.client.process(Event::Received(&self.buf[..arrived]));
            self.sort(actions);
        }
    }

    async fn run(&mut self, mut actions: Vec<Action>) -> io::Result<Attempt> {
        loop {
            if let Some(answer) = self.deliver_until_answer(actions).await? {
                return Ok(answer);
            }
            actions = self.read().await?;
        }
    }

    async fn deliver_until_answer(
        &mut self,
        mut actions: Vec<Action>,
    ) -> io::Result<Option<Attempt>> {
        loop {
            let sorted = self.deliver(actions).await?;
            if let Some(closed) = &self.closed {
                return Ok(Some(Attempt::Closed(closed.clone())));
            }
            if self.client.phase() == Phase::Connected {
                if let Some(key) = sorted.host_key {
                    self.events.push(Action::VerifyHostKey { key });
                }
                return Ok(Some(Attempt::Authenticated));
            }
            actions = match (sorted.host_key, sorted.answer) {
                (Some(key), _) => self.judge(&key).await,
                (None, None) => return Ok(None),
                (None, Some(answer)) => {
                    self.owed = match &answer {
                        Attempt::Questions(request) => Some(request.prompts().len()),
                        _ => None,
                    };
                    return Ok(Some(answer));
                }
            };
        }
    }

    pub(crate) async fn deliver(&mut self, actions: Vec<Action>) -> io::Result<Sorted> {
        if self.client.phase() != Phase::Closed {
            self.deadline = self.deadlines.until(self.start, self.client.phase());
        }
        let mut sorted = self.sort(actions);
        if !sorted.out.is_empty() && !write(&mut self.io, &sorted.out, self.deadline).await? {
            sorted.cut_short = true;
            let unsent = self.client.process(Event::DeadlineExceeded);
            self.sort(unsent);
        }
        Ok(sorted)
    }

    fn sort(&mut self, actions: Vec<Action>) -> Sorted {
        let mut sorted = Sorted::default();
        for action in actions {
            match action {
                Action::Write(bytes) => sorted.out.extend_from_slice(&bytes),
                Action::VerifyHostKey { key } => sorted.host_key = Some(key),
                Action::AuthBanner { message } => self.handler.banner(&message),
                Action::KeyboardInteractive(request) => {
                    sorted.answer = Some(Attempt::Questions(request));
                }
                Action::AuthFailure {
                    methods,
                    partial_success,
                } => {
                    sorted.answer = Some(Attempt::Failed {
                        methods,
                        partial_success,
                    });
                }
                Action::PublicKeyRefused { methods } => {
                    sorted.answer = Some(Attempt::KeyRefused { methods });
                }
                Action::Closed(closed) => self.closed = Some(closed),
                other => self.events.push(other),
            }
        }
        sorted
    }

    async fn judge(&mut self, key: &[u8]) -> Vec<Action> {
        match within(self.deadline, self.handler.check_host_key(key)).await {
            None => self.deadline_passed(),
            Some(true) => self.client.process(Event::HostKeyAccepted),
            Some(false) => self.client.process(Event::HostKeyRejected),
        }
    }

    async fn read(&mut self) -> io::Result<Vec<Action>> {
        let Some(n) = within(self.deadline, self.io.read(&mut self.buf)).await else {
            return Ok(self.deadline_passed());
        };
        self.received(n?)
    }

    fn received(&mut self, n: usize) -> io::Result<Vec<Action>> {
        match n {
            0 => Err(io::ErrorKind::UnexpectedEof.into()),
            n => Ok(self.client.process(Event::Received(&self.buf[..n]))),
        }
    }

    fn deadline_passed(&mut self) -> Vec<Action> {
        let phase = self.client.phase();
        self.client.process(self.deadlines.passed(phase))
    }
}

pub(crate) async fn within<F: Future>(deadline: Option<Instant>, future: F) -> Option<F::Output> {
    match deadline {
        Some(at) => timeout_at(at, future).await.ok(),
        None => Some(future.await),
    }
}
