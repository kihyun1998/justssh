//! Sans-IO SSH client and server: the transport, authentication and connection state machines.

mod client;
mod config;
mod connection;
mod endpoint;
mod event;
mod handshake;
mod key;
pub mod requests;
mod server;
mod transport;

pub use client::Client;
pub use config::{ClientConfig, ClientConfigBuilder, HostKey, ServerConfig, ServerConfigBuilder};
pub use connection::{
    ChannelId, ChannelInfo, ChannelOpenRequest, ChannelRequest, GlobalReplyToken, GlobalRequest,
    OpenFailureReason, ReplyToken, RequestToken,
};
pub use endpoint::Endpoint;
pub use event::{
    Action, Closed, DisconnectReason, Error, Event, InfoRequest, InfoResponse,
    KeyboardInteractiveRequest, NoneRequest, PasswordRequest, Phase, Prompt,
};
pub use handshake::{AlgorithmCategory, Algorithms, Handshake, KexInitRecord};
pub use justssh_wire::{DecodeError, Name};
pub use key::{EcdsaCurve, KeyError, PrivateKey};
pub use rand_core;
pub use server::Server;
pub use transport::{AuthMethods, KexAlgorithm};
pub use zeroize::Zeroizing;
