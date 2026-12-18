//! User authentication (RFC 4252, RFC 4256): the server's attempt counting, the way
//! x/crypto/ssh counts it, and the client's requests.

use justssh_wire::{DecodeError, Reader, Writer, number};
use zeroize::Zeroizing;

use crate::event::{InfoRequest, InfoResponse, Prompt};
use crate::key::PrivateKey;

/// Authentication attempts of any outcome after which the server disconnects.
pub(crate) const MAX_ATTEMPTS: u32 = 128;

/// The service user authentication grants access to.
pub(crate) const CONNECTION: &str = "ssh-connection";

pub(crate) const NONE: &str = "none";
pub(crate) const PASSWORD: &str = "password";
pub(crate) const KEYBOARD_INTERACTIVE: &str = "keyboard-interactive";

/// A set of the authentication methods a [`Server`](crate::Server) can offer; empty when new.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct AuthMethods {
    password: bool,
    keyboard_interactive: bool,
}

impl AuthMethods {
    /// The empty set.
    pub const fn new() -> Self {
        AuthMethods {
            password: false,
            keyboard_interactive: false,
        }
    }

    /// Whether `password` is in the set.
    pub const fn password(mut self, include: bool) -> Self {
        self.password = include;
        self
    }

    /// Whether `keyboard-interactive` is in the set.
    pub const fn keyboard_interactive(mut self, include: bool) -> Self {
        self.keyboard_interactive = include;
        self
    }

    pub(crate) fn is_empty(self) -> bool {
        self == AuthMethods::new()
    }

    fn and(self, other: AuthMethods) -> AuthMethods {
        AuthMethods {
            password: self.password && other.password,
            keyboard_interactive: self.keyboard_interactive && other.keyboard_interactive,
        }
    }

    fn names(self) -> impl Iterator<Item = &'static str> {
        [
            (self.password, PASSWORD),
            (self.keyboard_interactive, KEYBOARD_INTERACTIVE),
        ]
        .into_iter()
        .filter_map(|(included, name)| included.then_some(name))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Awaiting {
    Request,
    NoneVerdict,
    PasswordVerdict,
    Round,
    Answers(usize),
}

pub(crate) struct ServerAuth {
    /// Failed attempts that end the connection once reached; 0 is no limit.
    max_tries: u32,
    failures: u32,
    attempts: u32,
    none_count: u32,
    first_user: Option<Vec<u8>>,
    offered: AuthMethods,
    allowed: AuthMethods,
    none_requests: bool,
    partial_success: bool,
    pub(crate) awaiting: Awaiting,
}

/// What an attempt answered with `SSH_MSG_USERAUTH_FAILURE`, failed or partly successful, leads
/// to.
pub(crate) enum AfterFailure {
    /// Disconnect without a final `SSH_MSG_USERAUTH_FAILURE`.
    TooManyFailures,
    /// Send `SSH_MSG_USERAUTH_FAILURE`, then disconnect.
    FailureThenTooManyAttempts,
    /// Send `SSH_MSG_USERAUTH_FAILURE`.
    Failure,
}

impl ServerAuth {
    pub(crate) fn new(max_tries: u32) -> Self {
        ServerAuth {
            max_tries,
            failures: 0,
            attempts: 0,
            none_count: 0,
            first_user: None,
            offered: AuthMethods::new(),
            allowed: AuthMethods::new(),
            none_requests: false,
            partial_success: false,
            awaiting: Awaiting::Request,
        }
    }

    pub(crate) fn offer(&mut self, methods: AuthMethods, none_requests: bool) {
        self.offered = methods;
        self.allowed = methods;
        self.none_requests = none_requests;
    }

    pub(crate) fn allow(&mut self, methods: AuthMethods) {
        self.allowed = methods.and(self.offered);
    }

    pub(crate) fn allowed_names(&self) -> Vec<String> {
        self.allowed.names().map(str::to_owned).collect()
    }

    pub(crate) fn judged_by_consumer(&self, method: &str) -> bool {
        self.allowed.names().any(|m| m == method)
            || (self.none_requests && !self.partial_success && method == NONE)
    }

    pub(crate) fn pending(&self) -> bool {
        matches!(
            self.awaiting,
            Awaiting::NoneVerdict | Awaiting::PasswordVerdict | Awaiting::Round
        )
    }

    pub(crate) fn verdict_due(&self) -> bool {
        self.pending() || matches!(self.awaiting, Awaiting::Answers(_))
    }

    pub(crate) fn pending_method(&self) -> &'static str {
        match self.awaiting {
            Awaiting::NoneVerdict => NONE,
            Awaiting::PasswordVerdict => PASSWORD,
            _ => KEYBOARD_INTERACTIVE,
        }
    }

    pub(crate) fn attempts_exhausted(&self) -> bool {
        self.attempts >= MAX_ATTEMPTS
    }

    pub(crate) fn fix_user(&mut self, user: &[u8]) -> bool {
        self.first_user.get_or_insert_with(|| user.to_vec()) == user
    }

    /// Counts a request with `method` before it is judged.
    pub(crate) fn attempt(&mut self, method: &str) {
        self.attempts += 1;
        if method == NONE {
            self.none_count += 1;
        }
    }

    /// Counts a failed attempt with `method`. The first `none`, sent before any failure, is free.
    pub(crate) fn failed(&mut self, method: &str) -> AfterFailure {
        if self.failures > 0 || method != NONE || self.none_count != 1 {
            self.failures += 1;
        }
        if self.max_tries > 0 && self.failures >= self.max_tries {
            AfterFailure::TooManyFailures
        } else {
            self.after_answer()
        }
    }

    pub(crate) fn succeeded_partially(&mut self, methods: AuthMethods) -> AfterFailure {
        self.allow(methods);
        self.partial_success = true;
        self.after_answer()
    }

    fn after_answer(&self) -> AfterFailure {
        if self.attempts_exhausted() {
            AfterFailure::FailureThenTooManyAttempts
        } else {
            AfterFailure::Failure
        }
    }
}

/// An `SSH_MSG_USERAUTH_REQUEST` read in place, so the password in `method_data` is not copied.
pub(crate) struct Request<'a> {
    pub(crate) user: &'a [u8],
    pub(crate) service: &'a str,
    pub(crate) method: &'a str,
    pub(crate) method_data: &'a [u8],
}

/// Reads the request in `payload`, message number included.
pub(crate) fn request(payload: &[u8]) -> Result<Request<'_>, DecodeError> {
    let mut r = Reader::new(payload.get(1..).ok_or(DecodeError::Empty)?);
    Ok(Request {
        user: r.string()?,
        service: r.utf8()?,
        method: r.utf8()?,
        method_data: r.remaining(),
    })
}

pub(crate) fn none(method_data: &[u8]) -> Result<(), DecodeError> {
    Reader::new(method_data).finish()
}

/// The password in a `password` request's method data: `boolean FALSE, string password`.
/// A password change request (`TRUE`) is refused as malformed.
pub(crate) fn password(method_data: &[u8]) -> Result<Zeroizing<Vec<u8>>, DecodeError> {
    let mut r = Reader::new(method_data);
    if r.u8()? != 0 {
        return Err(DecodeError::InvalidValue);
    }
    let password = Zeroizing::new(r.string()?.to_vec());
    r.finish()?;
    Ok(password)
}

pub(crate) fn keyboard_interactive(method_data: &[u8]) -> Result<(), DecodeError> {
    let mut r = Reader::new(method_data);
    r.string()?;
    r.string()?;
    r.finish()
}

pub(crate) fn info_request_payload(request: &InfoRequest) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(number::USERAUTH_INFO_REQUEST)
        .string(&request.name)
        .string(&request.instruction)
        .string(b"")
        .u32(u32::try_from(request.prompts.len()).expect("more than u32::MAX prompts"));
    for p in &request.prompts {
        w.string(&p.text).bool(p.echo);
    }
    w.into_bytes()
}

pub(crate) fn info_response_answers(
    payload: &[u8],
    questions: usize,
) -> Result<InfoResponse, DecodeError> {
    let mut r = Reader::new(payload.get(1..).ok_or(DecodeError::Empty)?);
    if usize::try_from(r.u32()?) != Ok(questions) {
        return Err(DecodeError::InvalidValue);
    }
    let mut answers = Vec::with_capacity(questions);
    for _ in 0..questions {
        answers.push(Zeroizing::new(r.string()?.to_vec()));
    }
    r.finish()?;
    Ok(InfoResponse { answers })
}

/// A client authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    None,
    Password,
    KeyboardInteractive,
    PublicKey,
}

impl Method {
    fn name(self) -> &'static str {
        match self {
            Method::None => NONE,
            Method::Password => PASSWORD,
            Method::KeyboardInteractive => KEYBOARD_INTERACTIVE,
            Method::PublicKey => PUBLICKEY,
        }
    }
}

const PUBLICKEY: &str = "publickey";

/// A `publickey` attempt: the key, the algorithm it is offered under, and whether the signed
/// request has gone.
pub(crate) struct KeyAttempt {
    pub(crate) key: PrivateKey,
    pub(crate) algorithm: &'static str,
    pub(crate) signed: bool,
}

/// The client's authentication state.
pub(crate) struct ClientAuth {
    pub(crate) user: Vec<u8>,
    /// The method of the request awaiting the server's answer.
    pub(crate) attempt: Option<Method>,
    /// The number of keyboard-interactive questions awaiting the consumer's answers.
    pub(crate) questions: Option<usize>,
    /// Whether `SSH_MSG_EXT_INFO` has arrived during the outstanding attempt.
    pub(crate) ext_info: bool,
    /// The methods the last `SSH_MSG_USERAUTH_FAILURE` named.
    pub(crate) methods: Vec<String>,
    /// The outstanding `publickey` attempt.
    pub(crate) key: Option<KeyAttempt>,
}

impl ClientAuth {
    pub(crate) fn new(user: Vec<u8>) -> Self {
        ClientAuth {
            user,
            attempt: None,
            questions: None,
            ext_info: false,
            methods: Vec::new(),
            key: None,
        }
    }
}

/// A payload that may hold a secret, written into one zeroizing allocation of its final size.
struct SecretPayload(Zeroizing<Vec<u8>>);

impl SecretPayload {
    fn with_len(len: usize) -> Self {
        SecretPayload(Zeroizing::new(Vec::with_capacity(len)))
    }

    fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }

    fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    fn string(&mut self, s: &[u8]) -> &mut Self {
        self.u32(u32::try_from(s.len()).expect("string longer than u32::MAX"));
        self.0.extend_from_slice(s);
        self
    }

    fn finish(self) -> Zeroizing<Vec<u8>> {
        debug_assert_eq!(self.0.len(), self.0.capacity());
        self.0
    }
}

/// An `SSH_MSG_USERAUTH_REQUEST` for `method`; `password` is sent with [`Method::Password`].
pub(crate) fn client_request(user: &[u8], method: Method, password: &[u8]) -> Zeroizing<Vec<u8>> {
    let data = match method {
        Method::None | Method::PublicKey => 0,
        Method::Password => 1 + 4 + password.len(),
        Method::KeyboardInteractive => 8,
    };
    let len = 1 + 4 + user.len() + 4 + CONNECTION.len() + 4 + method.name().len() + data;
    let mut p = SecretPayload::with_len(len);
    p.u8(number::USERAUTH_REQUEST)
        .string(user)
        .string(CONNECTION.as_bytes())
        .string(method.name().as_bytes());
    match method {
        Method::None | Method::PublicKey => {}
        Method::Password => {
            p.u8(0).string(password);
        }
        Method::KeyboardInteractive => {
            p.string(b"").string(b"");
        }
    }
    p.finish()
}

/// An `SSH_MSG_USERAUTH_INFO_RESPONSE` carrying `answers`.
pub(crate) fn info_response(answers: &[Zeroizing<Vec<u8>>]) -> Zeroizing<Vec<u8>> {
    let len = 1 + 4 + answers.iter().map(|a| 4 + a.len()).sum::<usize>();
    let mut p = SecretPayload::with_len(len);
    p.u8(number::USERAUTH_INFO_RESPONSE)
        .u32(u32::try_from(answers.len()).expect("more than u32::MAX answers"));
    for a in answers {
        p.string(a);
    }
    p.finish()
}

/// Reads the `SSH_MSG_USERAUTH_INFO_REQUEST` in `payload`, message number included.
pub(crate) fn info_request(payload: &[u8]) -> Result<InfoRequest, DecodeError> {
    let mut r = Reader::new(payload.get(1..).ok_or(DecodeError::Empty)?);
    let name = r.string()?.to_vec();
    let instruction = r.string()?.to_vec();
    r.string()?;
    let count = r.u32()?;
    let mut prompts = Vec::new();
    for _ in 0..count {
        let text = r.string()?.to_vec();
        let echo = r.bool()?;
        prompts.push(Prompt { text, echo });
    }
    r.finish()?;
    Ok(InfoRequest {
        name,
        instruction,
        prompts,
    })
}

/// A `publickey` request (RFC 4252 §7) for `algorithm` and public key `blob`: a query without
/// `signature`, the signed request with it.
pub(crate) fn publickey_request(
    user: &[u8],
    algorithm: &str,
    blob: &[u8],
    signature: Option<&[u8]>,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(number::USERAUTH_REQUEST)
        .string(user)
        .string(CONNECTION.as_bytes())
        .string(PUBLICKEY.as_bytes())
        .bool(signature.is_some())
        .string(algorithm.as_bytes())
        .string(blob);
    if let Some(signature) = signature {
        w.string(signature);
    }
    w.into_bytes()
}

/// What a `publickey` signature covers: the session identifier and the signed request's fields.
pub(crate) fn publickey_signed_data(
    session_id: &[u8],
    user: &[u8],
    algorithm: &str,
    blob: &[u8],
) -> Vec<u8> {
    let mut w = Writer::new();
    w.string(session_id)
        .u8(number::USERAUTH_REQUEST)
        .string(user)
        .string(CONNECTION.as_bytes())
        .string(PUBLICKEY.as_bytes())
        .bool(true)
        .string(algorithm.as_bytes())
        .string(blob);
    w.into_bytes()
}

/// The algorithm and public key blob of an `SSH_MSG_USERAUTH_PK_OK` in `payload`, message
/// number included.
pub(crate) fn pk_ok(payload: &[u8]) -> Result<(&str, &[u8]), DecodeError> {
    let mut r = Reader::new(payload.get(1..).ok_or(DecodeError::Empty)?);
    let algorithm = r.utf8()?;
    let blob = r.string()?;
    r.finish()?;
    Ok((algorithm, blob))
}
