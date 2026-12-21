//! The client side: connecting to a server and authenticating to it.

use std::future::Future;
use std::io;

use justssh::{Action, Client, Closed, DisconnectReason, InfoRequest, PrivateKey, Zeroizing};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::Deadlines;
use crate::login::{Attempt, Login, LoginHandler, Opened, within};

/// Authentication attempts of any outcome after which [`connect`] gives up.
const MAX_TRIED: usize = 64;

/// A way to authenticate, tried by [`connect`] when the server allows it.
#[non_exhaustive]
pub enum AuthMethod {
    Password(Zeroizing<Vec<u8>>),
    /// Keyboard-interactive (RFC 4256), its questions answered by
    /// [`ClientHandler::answer`].
    KeyboardInteractive,
    /// `publickey` with each key in turn, until one is accepted or the server stops allowing
    /// the method.
    PublicKeys(Vec<PrivateKey>),
}

impl AuthMethod {
    fn name(&self) -> &'static str {
        match self {
            AuthMethod::Password(_) => "password",
            AuthMethod::KeyboardInteractive => "keyboard-interactive",
            AuthMethod::PublicKeys(_) => PUBLICKEY,
        }
    }
}

const PUBLICKEY: &str = "publickey";

/// The algorithm an RSA certificate refused under `rsa-sha2-*-cert` is offered under again,
/// after the other keys.
const RSA_CERT_COMPAT: &str = "ssh-rsa-cert-v01@openssh.com";

/// The keys of a `publickey` method being tried, the way x/crypto/ssh's `publicKeyCallback`
/// tries its signers.
struct KeyQueue<'a> {
    /// Each key with the algorithm it is to be offered under, or `None` for the one
    /// `server-sig-algs` leads to.
    keys: Vec<(&'a PrivateKey, Option<&'static str>)>,
    /// The number of keys given, before compatibility retries are added.
    given: usize,
    /// The key being tried and the algorithm it was last offered under.
    current: usize,
    algorithm: &'static str,
    /// The methods of the last failure the method saw.
    methods: Vec<String>,
}

impl<'a> KeyQueue<'a> {
    fn new(keys: &'a [PrivateKey], methods: Vec<String>) -> Self {
        KeyQueue {
            keys: keys.iter().map(|k| (k, None)).collect(),
            given: keys.len(),
            current: 0,
            algorithm: "",
            methods,
        }
    }

    /// The request offering the current key.
    fn offer(&mut self, client: &mut Client) -> Vec<Action> {
        let (key, algorithm) = self.keys[self.current];
        let sig_algs = client.server_sig_algs();
        self.algorithm = algorithm.unwrap_or_else(|| key.algorithm_for(sig_algs.as_deref()));
        client.auth_publickey_as(key, self.algorithm)
    }

    fn advance(&mut self) -> bool {
        let next = self.current + 1;
        if next < self.keys.len() {
            self.current = next;
            true
        } else {
            false
        }
    }

    /// After the server refused the current key without a signature: queues the
    /// compatibility retry of an RSA certificate, and moves to the next key.
    fn refused(&mut self) -> bool {
        let key = self.keys[self.current].0;
        if self.current < self.given
            && self.algorithm != RSA_CERT_COMPAT
            && key.algorithms().contains(&RSA_CERT_COMPAT)
        {
            self.keys.push((key, Some(RSA_CERT_COMPAT)));
        }
        self.advance()
    }
}

/// What [`connect`] asks of the consumer while it connects.
pub trait ClientHandler {
    /// Judges the server's host key blob, its signature already verified: the certificate when a
    /// certificate algorithm was negotiated, whose own signature and validity are not checked.
    /// `false` ends the connection.
    fn check_host_key(&mut self, key: &[u8]) -> impl Future<Output = bool>;

    /// The answers to a keyboard-interactive request, one for each question, in order.
    fn answer(&mut self, request: &InfoRequest) -> impl Future<Output = Vec<Zeroizing<Vec<u8>>>>;

    /// A message the server shows before authentication completes, unfiltered. Ignored by
    /// default.
    fn banner(&mut self, message: &[u8]) {
        let _ = message;
    }
}

/// How [`connect`] ended.
#[non_exhaustive]
#[derive(Debug)]
pub enum Connected<IO> {
    /// The server accepted an authentication. `io` and the [`Client`] are positioned at the
    /// start of the connection protocol.
    Authenticated {
        io: IO,
        /// What the server did that was handled along with its acceptance.
        events: Vec<Action>,
    },
    /// No allowed method was left to try, and this side disconnected with
    /// [`DisconnectReason::NO_MORE_AUTH_METHODS_AVAILABLE`].
    NoMethodLeft {
        /// The methods that failed, `none` first, in the order tried.
        tried: Vec<&'static str>,
        /// The methods the server's last failure named.
        allowed: Vec<String>,
    },
    /// The connection ended before authentication otherwise.
    Closed(Closed),
}

/// Which method to try next, the way x/crypto/ssh picks it.
struct Picker<'a> {
    methods: &'a [AuthMethod],
    tried: Vec<&'static str>,
    partial: usize,
    current: &'static str,
    allowed: Vec<String>,
}

impl<'a> Picker<'a> {
    fn new(methods: &'a [AuthMethod]) -> Self {
        Picker {
            methods,
            tried: Vec::new(),
            partial: 0,
            current: "none",
            allowed: Vec::new(),
        }
    }

    /// Records the failure of the current attempt and picks the next method: the first in
    /// order not yet failed that the server allows.
    fn next(&mut self, allowed: Vec<String>, partial_success: bool) -> Option<&'a AuthMethod> {
        if partial_success {
            self.partial += 1;
        } else {
            self.tried.push(self.current);
        }
        self.allowed = allowed;
        if self.tried.len() + self.partial > MAX_TRIED {
            return None;
        }
        let next = self.methods.iter().find(|m| {
            !self.tried.contains(&m.name())
                && self.allowed.iter().any(|a| a == m.name())
                && !matches!(m, AuthMethod::PublicKeys(keys) if keys.is_empty())
        })?;
        self.current = next.name();
        Some(next)
    }
}

/// Runs `client` over `io` through the handshake and user authentication, and returns as soon
/// as the server accepts. It tries `none` first, then each of `methods` in order that the
/// server allows and that has not failed. `handler` judges the host key and answers
/// keyboard-interactive questions, and may take as long as it needs. A [`Login`] leaves the choice
/// of each attempt to the caller instead.
///
/// An I/O error, or the peer closing the stream without `SSH_MSG_DISCONNECT`, is returned as
/// `Err`; `client.phase()` then tells where the connection was. Each authentication attempt,
/// the answers to questions included, is made as a [`Login`] call makes it: it first takes in,
/// without waiting, what the server sent since the last, and one that meets an I/O error first
/// reads, for at most a second and never past the deadline, what the server sent before it,
/// which needs the runtime's timers. A disconnect found either way is returned as
/// [`Connected::Closed`] instead of the error.
pub async fn connect<IO, H>(
    io: IO,
    client: &mut Client,
    deadlines: &Deadlines,
    methods: &[AuthMethod],
    handler: &mut H,
) -> io::Result<Connected<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
    H: ClientHandler,
{
    let mut login = match Login::open(io, client, deadlines, Connecting(handler)).await? {
        Opened::Ready(login) => login,
        Opened::Closed(closed) => return Ok(Connected::Closed(closed)),
    };
    let mut picker = Picker::new(methods);
    let mut keys: Option<KeyQueue> = None;
    let mut attempt = login.none().await?;
    loop {
        let (allowed, partial_success) = match (attempt, keys.as_mut()) {
            (Attempt::Authenticated, _) => {
                let (io, events) = login.finish();
                return Ok(Connected::Authenticated { io, events });
            }
            (Attempt::Closed(closed), _) => return Ok(Connected::Closed(closed)),
            (Attempt::Questions(request), _) => {
                let answers = within(login.deadline, login.handler.0.answer(&request)).await;
                attempt = login.answer(answers.unwrap_or_default()).await?;
                continue;
            }
            (Attempt::KeyRefused { .. }, Some(queue)) => {
                if queue.refused() {
                    attempt = login.attempt(|client| queue.offer(client)).await?;
                    continue;
                }
                (queue.methods.clone(), false)
            }
            (
                Attempt::Failed {
                    methods,
                    partial_success: false,
                },
                Some(queue),
            ) if methods.iter().any(|m| m == PUBLICKEY) => {
                queue.methods = methods.clone();
                if queue.advance() {
                    attempt = login.attempt(|client| queue.offer(client)).await?;
                    continue;
                }
                (methods, false)
            }
            (
                Attempt::Failed {
                    methods,
                    partial_success,
                },
                _,
            ) => (methods, partial_success),
            (Attempt::KeyRefused { methods }, None) => (methods, false),
        };
        keys = None;
        attempt = match picker.next(allowed, partial_success) {
            Some(AuthMethod::PublicKeys(list)) => {
                let queue = keys.insert(KeyQueue::new(list, picker.allowed.clone()));
                login.attempt(|client| queue.offer(client)).await?
            }
            Some(AuthMethod::Password(password)) => login.password(password.clone()).await?,
            Some(AuthMethod::KeyboardInteractive) => login.keyboard_interactive().await?,
            None => {
                let goodbye = login.client.disconnect(
                    DisconnectReason::NO_MORE_AUTH_METHODS_AVAILABLE,
                    "no supported authentication methods remain",
                );
                let cut_short = login.deliver(goodbye).await?.cut_short;
                return Ok(match login.closed {
                    Some(closed) if cut_short => Connected::Closed(closed),
                    _ => Connected::NoMethodLeft {
                        tried: picker.tried,
                        allowed: picker.allowed,
                    },
                });
            }
        };
    }
}

struct Connecting<'a, H>(&'a mut H);

impl<H: ClientHandler> LoginHandler for Connecting<'_, H> {
    fn check_host_key(&mut self, key: &[u8]) -> impl Future<Output = bool> {
        self.0.check_host_key(key)
    }

    fn banner(&mut self, message: &[u8]) {
        self.0.banner(message)
    }
}
