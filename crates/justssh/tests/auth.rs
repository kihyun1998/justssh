mod common;

use common::*;
use justssh::{
    Action, AuthMethods, Client, Closed, DisconnectReason, Error, Event, InfoRequest, Phase,
    Prompt, Server, Zeroizing,
};
use justssh_wire::{Message, Ping, UserauthRequest, Writer, number};

const USER: &[u8] = b"\xffsrv1@10.0.0.5:22";

fn password_data(password: &[u8]) -> Vec<u8> {
    let mut d = vec![0];
    d.extend((password.len() as u32).to_be_bytes());
    d.extend(password);
    d
}

fn request(method: &str, data: Vec<u8>) -> Vec<u8> {
    request_as(USER, method, data)
}

fn request_as(user: &[u8], method: &str, data: Vec<u8>) -> Vec<u8> {
    Message::UserauthRequest(UserauthRequest::new(
        user.to_vec(),
        "ssh-connection",
        method,
        data,
    ))
    .encode()
}

fn password(pw: &[u8]) -> Vec<u8> {
    request("password", password_data(pw))
}

fn none() -> Vec<u8> {
    request("none", Vec::new())
}

/// A server with `max_auth_tries` and a client in raw mode, both past the service request.
fn at_auth(max_auth_tries: u32) -> (Server, Client) {
    at_auth_with(|b| b.max_auth_tries(std::num::NonZeroU32::new(max_auth_tries).unwrap()))
}

fn at_auth_with(
    edit: impl FnOnce(justssh::ServerConfigBuilder) -> justssh::ServerConfigBuilder,
) -> (Server, Client) {
    let mut server = server_with(edit);
    let mut client = client();
    let (s, c) = pump(&mut server, &mut client, usize::MAX);
    assert!(s.closed.is_none() && c.closed.is_none());
    assert_eq!(server.phase(), Phase::Auth);
    client.set_raw_receive(true);
    (server, client)
}

/// What the server did with `payloads` from the client, and the messages the client got back.
struct Exchange {
    server: Vec<Action>,
    replies: Vec<Message>,
    info_requests: Vec<Vec<u8>>,
}

fn sent(client: &mut Client, payload: &[u8]) -> Vec<u8> {
    client
        .send_raw(payload)
        .into_iter()
        .filter_map(|a| match a {
            Action::Write(b) => Some(b),
            _ => None,
        })
        .flatten()
        .collect()
}

fn deliver(server: &mut Server, client: &mut Client, payloads: &[Vec<u8>]) -> Exchange {
    let bytes: Vec<u8> = payloads.iter().flat_map(|p| sent(client, p)).collect();
    let actions = server.process(Event::Received(&bytes));
    exchange(client, actions)
}

fn answer(server: &mut Server, client: &mut Client, event: Event<'_>) -> Exchange {
    let actions = server.process(event);
    exchange(client, actions)
}

fn exchange(client: &mut Client, actions: Vec<Action>) -> Exchange {
    let mut replies = Vec::new();
    let mut info_requests = Vec::new();
    for a in &actions {
        if let Action::Write(b) = a {
            for r in client.process(Event::Received(b)) {
                if let Action::RawReceived(p) = r {
                    if p[0] == number::USERAUTH_INFO_REQUEST {
                        info_requests.push(p);
                    } else {
                        replies.push(Message::decode(&p).unwrap());
                    }
                }
            }
        }
    }
    Exchange {
        server: actions,
        replies,
        info_requests,
    }
}

fn password_requests(actions: &[Action]) -> Vec<(Vec<u8>, Vec<u8>)> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::PasswordRequest(r) => Some((r.user().to_vec(), r.password().to_vec())),
            _ => None,
        })
        .collect()
}

fn closed(actions: &[Action]) -> Option<&Closed> {
    actions.iter().find_map(|a| match a {
        Action::Closed(c) => Some(c),
        _ => None,
    })
}

fn failure_methods(m: &Message) -> Option<Vec<String>> {
    match m {
        Message::UserauthFailure(f) if !f.partial_success => Some(f.methods.clone()),
        _ => None,
    }
}

#[test]
fn a_password_request_reaches_the_consumer_with_user_and_password_as_sent() {
    let (mut server, mut client) = at_auth(6);
    let x = deliver(&mut server, &mut client, &[password(b"pw\x00\xfe")]);
    assert_eq!(
        password_requests(&x.server),
        vec![(USER.to_vec(), b"pw\x00\xfe".to_vec())]
    );
    assert!(
        x.replies.is_empty(),
        "the server answered before the consumer decided"
    );
}

#[test]
fn an_accepted_password_sends_success_and_enters_the_connected_phase() {
    let (mut server, mut client) = at_auth(6);
    deliver(&mut server, &mut client, &[password(b"pw")]);
    let x = answer(&mut server, &mut client, Event::AuthAccepted);
    assert!(matches!(x.replies[..], [Message::UserauthSuccess(_)]));
    assert_eq!(server.phase(), Phase::Connected);
}

#[test]
fn with_a_limit_of_one_the_first_none_is_free_and_a_wrong_password_disconnects() {
    let (mut server, mut client) = at_auth(1);
    let x = deliver(&mut server, &mut client, &[none()]);
    assert_eq!(
        x.replies
            .iter()
            .filter_map(failure_methods)
            .collect::<Vec<_>>(),
        vec![vec!["password".to_string()]]
    );
    deliver(&mut server, &mut client, &[password(b"wrong")]);
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    match &x.replies[..] {
        [Message::Disconnect(d)] => {
            assert_eq!(d.reason, 2);
            assert_eq!(d.description, "too many authentication failures");
        }
        other => panic!("expected only a disconnect, got {other:?}"),
    }
    assert_eq!(
        closed(&x.server),
        Some(&Closed::Local {
            reason: DisconnectReason::PROTOCOL_ERROR,
            error: Error::TooManyAuthFailures,
            phase: Phase::Auth,
        })
    );
}

#[test]
fn a_second_none_counts_as_a_failure() {
    let (mut server, mut client) = at_auth(1);
    let x = deliver(&mut server, &mut client, &[none(), none()]);
    assert!(matches!(
        x.replies[..],
        [Message::UserauthFailure(_), Message::Disconnect(_)]
    ));
}

#[test]
fn a_method_the_server_does_not_offer_counts_as_a_failure() {
    let (mut server, mut client) = at_auth(2);
    let x = deliver(&mut server, &mut client, &[request("publickey", vec![0])]);
    assert_eq!(x.replies.iter().filter_map(failure_methods).count(), 1);
    deliver(&mut server, &mut client, &[password(b"wrong")]);
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert!(matches!(x.replies[..], [Message::Disconnect(_)]));
}

#[test]
fn requests_sent_without_waiting_are_answered_in_order() {
    let (mut server, mut client) = at_auth(6);
    let x = deliver(&mut server, &mut client, &[password(b"one"), none()]);
    assert_eq!(
        password_requests(&x.server).len(),
        1,
        "second request handled too early"
    );
    assert!(x.replies.is_empty());
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert_eq!(x.replies.iter().filter_map(failure_methods).count(), 2);
}

#[test]
fn a_request_after_success_is_ignored() {
    let (mut server, mut client) = at_auth(6);
    let x = deliver(
        &mut server,
        &mut client,
        &[password(b"pw"), password(b"again")],
    );
    assert_eq!(password_requests(&x.server).len(), 1);
    let x = answer(&mut server, &mut client, Event::AuthAccepted);
    assert!(matches!(x.replies[..], [Message::UserauthSuccess(_)]));
    assert!(password_requests(&x.server).is_empty());
    assert!(closed(&x.server).is_none());
    assert_eq!(server.phase(), Phase::Connected);
}

#[test]
fn a_service_other_than_ssh_connection_is_refused() {
    let (mut server, mut client) = at_auth(6);
    let req = Message::UserauthRequest(UserauthRequest::new(
        USER.to_vec(),
        "other-service",
        "none",
        Vec::new(),
    ))
    .encode();
    let x = deliver(&mut server, &mut client, &[req]);
    assert!(matches!(
        closed(&x.server),
        Some(Closed::Local {
            reason: DisconnectReason::SERVICE_NOT_AVAILABLE,
            ..
        })
    ));
}

#[test]
fn a_password_change_request_is_a_protocol_error() {
    let (mut server, mut client) = at_auth(6);
    let mut data = password_data(b"old");
    data[0] = 1;
    let x = deliver(&mut server, &mut client, &[request("password", data)]);
    assert!(password_requests(&x.server).is_empty());
    assert!(matches!(
        closed(&x.server),
        Some(Closed::Local {
            reason: DisconnectReason::PROTOCOL_ERROR,
            ..
        })
    ));
}

#[test]
fn a_verdict_with_nothing_pending_is_an_unexpected_event() {
    for verdict in [
        Event::AuthAccepted,
        Event::AuthRejected,
        Event::AuthRejectedWith(PASSWORD_ONLY),
        Event::AuthPartialSuccess(PASSWORD_ONLY),
        Event::AuthRefused {
            reason: DisconnectReason::BY_APPLICATION,
            description: "refused",
        },
    ] {
        let (mut server, mut client) = at_auth(6);
        let x = answer(&mut server, &mut client, verdict);
        match &x.replies[..] {
            [Message::Disconnect(d)] => {
                assert_eq!(d.reason, 2, "{verdict:?}");
                assert_eq!(d.description, "unexpected event", "{verdict:?}");
            }
            other => panic!("{verdict:?}: expected only a disconnect, got {other:?}"),
        }
        assert!(
            matches!(
                closed(&x.server),
                Some(Closed::Local {
                    error: Error::UnexpectedEvent,
                    ..
                })
            ),
            "{verdict:?}"
        );
    }
}

const REFUSAL: &str = "대상 서버가 저장된 자격 증명을 거절했습니다";

#[test]
fn a_refused_password_sends_only_the_consumers_disconnect_and_closes_as_requested() {
    for max_auth_tries in [1, 6] {
        let (mut server, mut client) = at_auth(max_auth_tries);
        deliver(&mut server, &mut client, &[password(b"pw")]);
        let reason = DisconnectReason::from_code(14);
        let x = answer(
            &mut server,
            &mut client,
            Event::AuthRefused {
                reason,
                description: REFUSAL,
            },
        );
        match &x.replies[..] {
            [Message::Disconnect(d)] => {
                assert_eq!(d.reason, 14, "limit {max_auth_tries}");
                assert_eq!(d.description, REFUSAL, "limit {max_auth_tries}");
                assert_eq!(d.language, "", "limit {max_auth_tries}");
            }
            other => panic!("limit {max_auth_tries}: expected only a disconnect, got {other:?}"),
        }
        assert_eq!(
            closed(&x.server),
            Some(&Closed::Requested {
                reason,
                phase: Phase::Auth,
            }),
            "limit {max_auth_tries}"
        );
        assert_eq!(server.phase(), Phase::Closed);
    }
}

#[test]
fn after_128_attempts_the_server_answers_the_last_and_disconnects() {
    let (mut server, mut client) = at_auth_with(|b| b.unlimited_auth_tries());
    let requests: Vec<Vec<u8>> = (0..128).map(|_| request("publickey", vec![0])).collect();
    let x = deliver(&mut server, &mut client, &requests);
    assert_eq!(x.replies.iter().filter_map(failure_methods).count(), 128);
    match x.replies.last() {
        Some(Message::Disconnect(d)) => {
            assert_eq!(d.reason, 2);
            assert_eq!(d.description, "too many authentication attempts");
        }
        other => panic!("expected a disconnect last, got {other:?}"),
    }
}

#[test]
fn ping_is_answered_with_pong_once_connected() {
    let (mut server, mut client) = at_auth(6);
    deliver(&mut server, &mut client, &[password(b"pw")]);
    answer(&mut server, &mut client, Event::AuthAccepted);
    let ping = Message::Ping(Ping::new(b"tick".to_vec())).encode();
    let x = deliver(&mut server, &mut client, &[ping]);
    assert!(matches!(&x.replies[..], [Message::Pong(p)] if p.data == b"tick"));
}

#[test]
fn ping_before_authentication_closes_the_connection() {
    let (mut server, mut client) = at_auth(6);
    let ping = Message::Ping(Ping::new(b"tick".to_vec())).encode();
    let x = deliver(&mut server, &mut client, &[ping]);
    assert!(closed(&x.server).is_some());
}

#[test]
fn an_exceeded_deadline_closes_with_the_phase_it_was_in() {
    let (mut server, mut client) = at_auth(6);
    let x = answer(&mut server, &mut client, Event::DeadlineExceeded);
    assert_eq!(
        closed(&x.server),
        Some(&Closed::Local {
            reason: DisconnectReason::BY_APPLICATION,
            error: Error::DeadlineExceeded,
            phase: Phase::Auth,
        })
    );
    assert!(matches!(x.replies[..], [Message::Disconnect(_)]));
}

#[test]
fn an_exceeded_deadline_given_a_description_disconnects_with_it() {
    let (mut server, mut client) = at_auth(6);
    let x = answer(
        &mut server,
        &mut client,
        Event::DeadlineExceededSaying("로그인 시간 3분이 지났습니다"),
    );
    assert_eq!(
        closed(&x.server),
        Some(&Closed::Local {
            reason: DisconnectReason::BY_APPLICATION,
            error: Error::DeadlineExceeded,
            phase: Phase::Auth,
        })
    );
    match &x.replies[..] {
        [Message::Disconnect(d)] => {
            assert_eq!(d.reason, 11);
            assert_eq!(d.description, "로그인 시간 3분이 지났습니다");
        }
        other => panic!("expected one disconnect, got {other:?}"),
    }
}

#[test]
fn a_peer_disconnect_reports_the_phase_it_arrived_in() {
    let (mut server, mut client) = at_auth(6);
    let bye = Message::Disconnect(justssh_wire::Disconnect::new(11, "bye", "")).encode();
    let x = deliver(&mut server, &mut client, &[bye]);
    assert!(matches!(
        closed(&x.server),
        Some(Closed::Peer {
            phase: Phase::Auth,
            ..
        })
    ));
}

fn bye() -> Vec<u8> {
    Message::Disconnect(justssh_wire::Disconnect::new(11, "bye", "")).encode()
}

fn left_saying_bye() -> Closed {
    Closed::Peer {
        reason: DisconnectReason::BY_APPLICATION,
        description: "bye".to_owned(),
        phase: Phase::Auth,
    }
}

#[test]
fn a_disconnect_while_a_verdict_is_pending_ends_the_connection_with_its_reason() {
    let (mut server, mut client) = at_auth(6);
    let x = deliver(&mut server, &mut client, &[password(b"pw")]);
    assert_eq!(password_requests(&x.server).len(), 1);
    let x = deliver(&mut server, &mut client, &[bye()]);
    assert_eq!(closed(&x.server), Some(&left_saying_bye()));
    assert_eq!(server.phase(), Phase::Closed);
    assert!(x.replies.is_empty(), "{:?}", x.replies);
}

#[test]
fn a_disconnect_behind_other_messages_ends_the_connection_while_the_verdict_is_pending() {
    let ignore = Message::Ignore(justssh_wire::Ignore::new(vec![0; 40])).encode();
    let (mut server, mut client) = at_auth(6);
    let x = deliver(
        &mut server,
        &mut client,
        &[password(b"pw"), ignore, password(b"next"), bye()],
    );
    assert_eq!(password_requests(&x.server).len(), 1);
    assert_eq!(closed(&x.server), Some(&left_saying_bye()));
}

#[test]
fn a_disconnect_while_answers_await_a_verdict_ends_the_connection_with_its_reason() {
    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    let x = deliver(
        &mut server,
        &mut client,
        &[info_response(&[b"x", b"y"]), bye()],
    );
    assert_eq!(answers(&x.server).len(), 1);
    assert_eq!(closed(&x.server), Some(&left_saying_bye()));
}

#[test]
fn input_filling_the_room_a_pending_verdict_leaves_is_held_and_one_byte_more_is_not() {
    for over in [0, 1] {
        let (mut server, mut client) = at_auth(6);
        assert_eq!(server.input_room(), usize::MAX);
        deliver(&mut server, &mut client, &[password(b"pw")]);
        let room = server.input_room();
        assert_eq!(room, 256 * 1024 + 4 + 64);
        let next = sent(&mut client, &none());
        assert!(server.process(Event::Received(&next)).is_empty());
        assert_eq!(server.input_room(), room - next.len());
        let rest = vec![0; room - next.len() + over];
        let actions = server.process(Event::Received(&rest));
        if over == 0 {
            assert!(actions.is_empty(), "{actions:?}");
            assert_eq!(server.input_room(), 0);
        } else {
            assert!(matches!(
                closed(&actions),
                Some(Closed::Local {
                    error: Error::InputOverflow,
                    ..
                })
            ));
        }
    }
}

#[test]
fn a_request_received_with_more_than_the_room_behind_it_leaves_none() {
    let (mut server, mut client) = at_auth(6);
    let mut bytes = sent(&mut client, &password(b"pw"));
    bytes.extend(vec![0; 512 * 1024]);
    let actions = server.process(Event::Received(&bytes));
    assert_eq!(password_requests(&actions).len(), 1);
    assert_eq!(server.input_room(), 0);
}

#[test]
fn input_handled_after_a_verdict_no_longer_takes_the_room_of_the_next() {
    let (mut server, mut client) = at_auth(6);
    deliver(&mut server, &mut client, &[password(b"pw")]);
    let room = server.input_room();
    deliver(&mut server, &mut client, &[none(), password(b"next")]);
    assert!(server.input_room() < room);
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert_eq!(password_requests(&x.server).len(), 1);
    assert_eq!(server.input_room(), room);
}

#[test]
fn an_unknown_message_held_during_a_verdict_is_answered_with_its_own_sequence_number() {
    let sequence_of_unimplemented = |held: bool| {
        let (mut server, mut client) = at_auth(6);
        let mut messages = vec![password(b"pw")];
        if held {
            messages.extend([vec![200], vec![2, 0, 0, 0, 0]]);
        }
        deliver(&mut server, &mut client, &messages);
        let mut x = answer(&mut server, &mut client, Event::AuthAccepted);
        if !held {
            x = deliver(&mut server, &mut client, &[vec![200]]);
        }
        match x.replies.last() {
            Some(Message::Unimplemented(u)) => u.sequence_number,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(
        sequence_of_unimplemented(true),
        sequence_of_unimplemented(false)
    );
}

#[test]
fn input_that_cannot_be_read_ends_the_connection_only_after_what_came_before_it() {
    let (mut server, mut client) = at_auth(6);
    deliver(&mut server, &mut client, &[password(b"pw")]);
    let mut bytes = sent(&mut client, &none());
    let mut forged = sent(&mut client, &none());
    *forged.last_mut().unwrap() ^= 1;
    bytes.extend(forged);
    assert!(server.process(Event::Received(&bytes)).is_empty());
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert_eq!(x.replies.iter().filter_map(failure_methods).count(), 2);
    assert!(matches!(
        closed(&x.server),
        Some(Closed::Local {
            error: Error::MacMismatch,
            ..
        })
    ));
}

#[test]
fn nothing_after_a_key_change_is_read_under_the_old_keys_while_a_verdict_is_pending() {
    let (mut server, mut client) = at_auth(6);
    deliver(&mut server, &mut client, &[password(b"pw")]);
    let init = Message::KexEcdhInit(justssh_wire::KexEcdhInit::new([9; 32].to_vec())).encode();
    let new_keys = Message::NewKeys(justssh_wire::NewKeys::default()).encode();
    let mut bytes = Vec::new();
    for payload in [client_kexinit(|_| ()), init, new_keys, password(b"next")] {
        bytes.extend(sent(&mut client, &payload));
    }
    assert!(server.process(Event::Received(&bytes)).is_empty());
    let actions = server.process(Event::AuthRejected);
    assert!(password_requests(&actions).is_empty());
    assert!(
        matches!(
            closed(&actions),
            Some(Closed::Local {
                error: Error::MalformedPacket | Error::MacMismatch,
                ..
            })
        ),
        "{:?}",
        closed(&actions)
    );
}

#[test]
fn input_piling_up_while_a_verdict_is_pending_ends_the_connection() {
    let (mut server, mut client) = at_auth(6);
    deliver(&mut server, &mut client, &[password(b"pw")]);
    let flood = vec![0u8; 512 * 1024];
    let actions = server.process(Event::Received(&flood));
    assert!(matches!(
        closed(&actions),
        Some(Closed::Local {
            error: Error::InputOverflow,
            ..
        })
    ));
}

fn keyboard_interactive() -> Vec<u8> {
    let mut d = Writer::new();
    d.string(b"").string(b"");
    request("keyboard-interactive", d.into_bytes())
}

fn info_response(answers: &[&[u8]]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(number::USERAUTH_INFO_RESPONSE)
        .u32(answers.len() as u32);
    for a in answers {
        w.string(a);
    }
    w.into_bytes()
}

fn kbd_only(b: justssh::ServerConfigBuilder) -> justssh::ServerConfigBuilder {
    b.password(false).keyboard_interactive(true)
}

fn kbd_at_auth(max_auth_tries: u32) -> (Server, Client) {
    at_auth_with(|b| {
        b.keyboard_interactive(true)
            .max_auth_tries(std::num::NonZeroU32::new(max_auth_tries).unwrap())
    })
}

const OTP_NAME: &[u8] = b"upstream";
const OTP_INSTRUCTION: &[u8] = b"\xffenter the code";
const OTP_PROMPTS: [(&[u8], bool); 2] = [(b"Password: ", false), (b"OTP: ", true)];

fn otp_round() -> InfoRequest {
    InfoRequest::new(
        OTP_NAME.to_vec(),
        OTP_INSTRUCTION.to_vec(),
        OTP_PROMPTS
            .iter()
            .map(|(text, echo)| Prompt::new(text.to_vec(), *echo))
            .collect(),
    )
}

fn kbd_requests(actions: &[Action]) -> Vec<Vec<u8>> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::KeyboardInteractiveRequest(r) => Some(r.user().to_vec()),
            _ => None,
        })
        .collect()
}

fn answers(actions: &[Action]) -> Vec<Vec<Vec<u8>>> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::InfoResponse(r) => Some(r.answers().iter().map(|a| a.to_vec()).collect()),
            _ => None,
        })
        .collect()
}

#[test]
fn the_failure_names_the_methods_offered_in_x_crypto_ssh_order() {
    for (password, kbd, want) in [
        (true, false, vec!["password"]),
        (true, true, vec!["password", "keyboard-interactive"]),
        (false, true, vec!["keyboard-interactive"]),
    ] {
        let (mut server, mut client) =
            at_auth_with(|b| b.password(password).keyboard_interactive(kbd));
        let x = deliver(&mut server, &mut client, &[none()]);
        assert_eq!(
            x.replies
                .iter()
                .filter_map(failure_methods)
                .collect::<Vec<_>>(),
            vec![want.iter().map(|m| m.to_string()).collect::<Vec<_>>()],
            "password {password}, keyboard-interactive {kbd}"
        );
    }
}

#[test]
#[should_panic(expected = "offer password or keyboard-interactive")]
fn a_server_offering_no_method_is_refused_when_built() {
    server_with(|b| b.password(false));
}

#[test]
fn a_method_not_offered_counts_as_a_failure_without_reaching_the_consumer() {
    let (mut server, mut client) = at_auth(2);
    let x = deliver(&mut server, &mut client, &[keyboard_interactive()]);
    assert!(kbd_requests(&x.server).is_empty());
    assert_eq!(x.replies.iter().filter_map(failure_methods).count(), 1);
    let (mut server, mut client) = at_auth_with(kbd_only);
    let x = deliver(&mut server, &mut client, &[password(b"pw")]);
    assert!(password_requests(&x.server).is_empty());
    assert_eq!(
        x.replies
            .iter()
            .filter_map(failure_methods)
            .collect::<Vec<_>>(),
        vec![vec!["keyboard-interactive".to_string()]]
    );
}

#[test]
fn a_keyboard_interactive_request_reaches_the_consumer_with_the_user_as_sent() {
    let (mut server, mut client) = kbd_at_auth(6);
    let x = deliver(&mut server, &mut client, &[keyboard_interactive()]);
    assert_eq!(kbd_requests(&x.server), vec![USER.to_vec()]);
    assert!(x.replies.is_empty() && x.info_requests.is_empty());
}

#[test]
fn a_round_goes_out_as_an_info_request_with_an_empty_language_tag() {
    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    assert_eq!(
        x.info_requests,
        vec![common::info_request(
            OTP_NAME,
            OTP_INSTRUCTION,
            &OTP_PROMPTS
        )]
    );
    assert!(x.replies.is_empty());
}

#[test]
fn one_round_answered_and_accepted_authenticates() {
    let (mut server, mut client) = kbd_at_auth(1);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    let x = deliver(
        &mut server,
        &mut client,
        &[info_response(&[b"pw", b"\x00123"])],
    );
    assert_eq!(
        answers(&x.server),
        vec![vec![b"pw".to_vec(), b"\x00123".to_vec()]]
    );
    assert!(
        x.replies.is_empty(),
        "the server answered before the consumer decided"
    );
    let x = answer(&mut server, &mut client, Event::AuthAccepted);
    assert!(matches!(x.replies[..], [Message::UserauthSuccess(_)]));
    assert_eq!(server.phase(), Phase::Connected);
}

#[test]
fn several_rounds_go_out_one_by_one_and_each_answer_reaches_the_consumer() {
    let (mut server, mut client) = kbd_at_auth(1);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    let rounds = [
        InfoRequest::new(
            Vec::new(),
            Vec::new(),
            vec![Prompt::new(b"Password: ".to_vec(), false)],
        ),
        InfoRequest::new(
            b"2FA".to_vec(),
            Vec::new(),
            vec![Prompt::new(b"OTP: ".to_vec(), true)],
        ),
        InfoRequest::new(b"notice".to_vec(), b"welcome".to_vec(), Vec::new()),
    ];
    let replies: [&[&[u8]]; 3] = [&[b"pw"], &[b"123456"], &[]];
    for (round, reply) in rounds.iter().zip(replies) {
        let x = answer(&mut server, &mut client, Event::AuthInfoRequest(round));
        assert_eq!(x.info_requests.len(), 1);
        let x = deliver(&mut server, &mut client, &[info_response(reply)]);
        assert_eq!(
            answers(&x.server),
            vec![reply.iter().map(|a| a.to_vec()).collect::<Vec<_>>()]
        );
        assert!(x.replies.is_empty() && x.info_requests.is_empty());
    }
    let x = answer(&mut server, &mut client, Event::AuthAccepted);
    assert!(matches!(x.replies[..], [Message::UserauthSuccess(_)]));
}

#[test]
fn the_core_client_answers_the_server_core_through_two_rounds() {
    let mut server = server_with(kbd_only);
    let mut client = client();
    pump(&mut server, &mut client, usize::MAX);
    let at_server = to_server(&mut server, client.auth_keyboard_interactive());
    assert_eq!(kbd_requests(&at_server), vec![CLIENT_USER.to_vec()]);
    for (round, reply) in [
        (otp_round(), vec![&b"pw"[..], b"42"]),
        (otp_round(), vec![b"a", b"b"]),
    ] {
        let at_client = to_client(&mut client, server.process(Event::AuthInfoRequest(&round)));
        assert!(
            matches!(&at_client[..], [Action::KeyboardInteractive(r)] if *r == round),
            "{at_client:?}"
        );
        let reply: Vec<_> = reply.iter().map(|a| Zeroizing::new(a.to_vec())).collect();
        let at_server = to_server(&mut server, client.answer_prompts(reply.clone()));
        assert_eq!(
            answers(&at_server),
            vec![reply.iter().map(|a| a.to_vec()).collect::<Vec<_>>()]
        );
    }
    to_client(&mut client, server.process(Event::AuthAccepted));
    assert_eq!(server.phase(), Phase::Connected);
    assert_eq!(client.phase(), Phase::Connected);
}

#[test]
fn answers_are_redacted_in_debug() {
    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    let x = deliver(
        &mut server,
        &mut client,
        &[info_response(&[b"hunter2", b"987654"])],
    );
    let shown = format!("{:?}", x.server);
    assert!(shown.contains("InfoResponse"), "{shown}");
    for secret in ["hunter2", "987654", "104, 117"] {
        assert!(!shown.contains(secret), "{secret} shown: {shown}");
    }
}

#[test]
fn a_rejected_attempt_counts_once_however_many_rounds_it_had() {
    let (mut server, mut client) = kbd_at_auth(2);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    for _ in 0..3 {
        answer(
            &mut server,
            &mut client,
            Event::AuthInfoRequest(&otp_round()),
        );
        deliver(&mut server, &mut client, &[info_response(&[b"x", b"y"])]);
    }
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert_eq!(
        x.replies
            .iter()
            .filter_map(failure_methods)
            .collect::<Vec<_>>(),
        vec![vec![
            "password".to_string(),
            "keyboard-interactive".to_string()
        ]]
    );
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    match &x.replies[..] {
        [Message::Disconnect(d)] => {
            assert_eq!(d.reason, 2);
            assert_eq!(d.description, "too many authentication failures");
        }
        other => panic!("expected only a disconnect, got {other:?}"),
    }
    assert!(matches!(
        closed(&x.server),
        Some(Closed::Local {
            error: Error::TooManyAuthFailures,
            ..
        })
    ));
}

#[test]
fn a_refused_keyboard_interactive_attempt_closes_as_requested() {
    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    deliver(&mut server, &mut client, &[info_response(&[b"x", b"y"])]);
    let reason = DisconnectReason::BY_APPLICATION;
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthRefused {
            reason,
            description: REFUSAL,
        },
    );
    assert!(matches!(&x.replies[..], [Message::Disconnect(d)] if d.description == REFUSAL));
    assert_eq!(
        closed(&x.server),
        Some(&Closed::Requested {
            reason,
            phase: Phase::Auth,
        })
    );
}

#[test]
fn nothing_is_processed_while_a_round_or_verdict_is_pending() {
    let (mut server, mut client) = kbd_at_auth(6);
    let x = deliver(&mut server, &mut client, &[keyboard_interactive(), none()]);
    assert_eq!(kbd_requests(&x.server).len(), 1);
    assert!(x.replies.is_empty(), "the none was answered too early");
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert_eq!(x.replies.iter().filter_map(failure_methods).count(), 2);

    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    let x = deliver(
        &mut server,
        &mut client,
        &[info_response(&[b"x", b"y"]), password(b"pw")],
    );
    assert_eq!(answers(&x.server).len(), 1);
    assert!(password_requests(&x.server).is_empty(), "handled too early");
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert_eq!(x.replies.iter().filter_map(failure_methods).count(), 1);
    assert_eq!(password_requests(&x.server).len(), 1);
}

#[test]
fn input_piling_up_while_answers_await_a_verdict_ends_the_connection() {
    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    deliver(&mut server, &mut client, &[info_response(&[b"x", b"y"])]);
    let flood = vec![0u8; 512 * 1024];
    let actions = server.process(Event::Received(&flood));
    assert!(matches!(
        closed(&actions),
        Some(Closed::Local {
            error: Error::InputOverflow,
            ..
        })
    ));
}

fn failed_attempts(actions: &[Action]) -> usize {
    actions
        .iter()
        .filter(|a| matches!(a, Action::KeyboardInteractiveEnded))
        .count()
}

const OFFERED: [&str; 2] = ["password", "keyboard-interactive"];

fn failures(x: &Exchange) -> Vec<Vec<String>> {
    x.replies.iter().filter_map(failure_methods).collect()
}

#[test]
fn malformed_answers_fail_the_attempt_as_rfc_4256_and_x_crypto_ssh_do() {
    let mut extra = info_response(&[b"x", b"y"]);
    extra.push(0);
    let mut short = info_response(&[b"x", b"y"]);
    short.pop();
    for (label, response) in [
        ("too few", info_response(&[b"x"])),
        ("too many", info_response(&[b"x", b"y", b"z"])),
        ("trailing byte", extra),
        ("truncated", short),
    ] {
        let (mut server, mut client) = kbd_at_auth(6);
        deliver(&mut server, &mut client, &[keyboard_interactive()]);
        answer(
            &mut server,
            &mut client,
            Event::AuthInfoRequest(&otp_round()),
        );
        let x = deliver(&mut server, &mut client, &[response]);
        assert!(answers(&x.server).is_empty(), "{label}");
        assert_eq!(failed_attempts(&x.server), 1, "{label}");
        assert_eq!(
            failures(&x),
            vec![OFFERED.map(String::from).to_vec()],
            "{label}"
        );
        assert_eq!(closed(&x.server), None, "{label}");
        let x = deliver(&mut server, &mut client, &[keyboard_interactive()]);
        assert_eq!(kbd_requests(&x.server).len(), 1, "{label}");
    }
}

#[test]
fn malformed_answers_at_a_limit_of_one_end_in_too_many_authentication_failures() {
    let (mut server, mut client) = kbd_at_auth(1);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    let x = deliver(&mut server, &mut client, &[info_response(&[b"x"])]);
    assert_eq!(failed_attempts(&x.server), 1);
    assert!(matches!(
        closed(&x.server),
        Some(Closed::Local {
            error: Error::TooManyAuthFailures,
            ..
        })
    ));
}

#[test]
fn a_malformed_keyboard_interactive_request_ends_the_connection() {
    let (mut server, mut client) = kbd_at_auth(6);
    let x = deliver(
        &mut server,
        &mut client,
        &[request("keyboard-interactive", vec![0, 0])],
    );
    assert!(kbd_requests(&x.server).is_empty());
    assert!(matches!(
        closed(&x.server),
        Some(Closed::Local {
            reason: DisconnectReason::PROTOCOL_ERROR,
            error: Error::Decode(_),
            ..
        })
    ));
}

#[test]
fn answers_nobody_asked_for_end_the_connection() {
    for before_a_round in [true, false] {
        let (mut server, mut client) = kbd_at_auth(6);
        if !before_a_round {
            deliver(&mut server, &mut client, &[keyboard_interactive()]);
            answer(
                &mut server,
                &mut client,
                Event::AuthInfoRequest(&otp_round()),
            );
            deliver(&mut server, &mut client, &[info_response(&[b"x", b"y"])]);
            answer(&mut server, &mut client, Event::AuthRejected);
        }
        let x = deliver(&mut server, &mut client, &[info_response(&[])]);
        assert_eq!(
            closed(&x.server),
            Some(&Closed::Local {
                reason: DisconnectReason::PROTOCOL_ERROR,
                error: Error::UnexpectedMessage { number: 61 },
                phase: Phase::Auth,
            }),
            "before a round: {before_a_round}"
        );
    }
}

#[test]
fn a_new_request_while_answers_are_awaited_abandons_the_attempt_uncounted_as_rfc_4252_says() {
    let (mut server, mut client) = kbd_at_auth(2);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    let x = deliver(&mut server, &mut client, &[password(b"pw")]);
    assert_eq!(failed_attempts(&x.server), 1);
    assert!(failures(&x).is_empty());
    assert_eq!(
        password_requests(&x.server),
        vec![(USER.to_vec(), b"pw".to_vec())]
    );
    assert_eq!(closed(&x.server), None);
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert_eq!(failures(&x), vec![OFFERED.map(String::from).to_vec()]);
    assert_eq!(closed(&x.server), None);
}

#[test]
fn answers_after_a_new_request_abandoned_their_attempt_end_the_connection() {
    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    let x = deliver(&mut server, &mut client, &[none()]);
    assert_eq!(failed_attempts(&x.server), 1);
    assert_eq!(failures(&x), vec![OFFERED.map(String::from).to_vec()]);
    let x = deliver(&mut server, &mut client, &[info_response(&[b"x", b"y"])]);
    assert!(answers(&x.server).is_empty());
    assert_eq!(
        closed(&x.server),
        Some(&Closed::Local {
            reason: DisconnectReason::PROTOCOL_ERROR,
            error: Error::UnexpectedMessage { number: 61 },
            phase: Phase::Auth,
        })
    );
}

#[test]
fn a_request_after_128_attempts_of_which_the_last_was_abandoned_ends_the_connection_unjudged() {
    let (mut server, mut client) = kbd_at_auth(6);
    for attempt in 1..=128 {
        let x = deliver(&mut server, &mut client, &[keyboard_interactive()]);
        assert_eq!(kbd_requests(&x.server).len(), 1, "attempt {attempt}");
        assert_eq!(closed(&x.server), None, "attempt {attempt}");
        answer(
            &mut server,
            &mut client,
            Event::AuthInfoRequest(&otp_round()),
        );
    }
    let x = deliver(&mut server, &mut client, &[keyboard_interactive()]);
    assert!(kbd_requests(&x.server).is_empty());
    assert!(failures(&x).is_empty());
    assert!(matches!(
        x.replies.last(),
        Some(Message::Disconnect(d)) if d.reason == 2 && d.description == "too many authentication attempts"
    ));
    assert_eq!(
        closed(&x.server),
        Some(&Closed::Local {
            reason: DisconnectReason::PROTOCOL_ERROR,
            error: Error::TooManyAuthAttempts,
            phase: Phase::Auth,
        })
    );
}

#[test]
fn a_round_with_no_keyboard_interactive_attempt_pending_is_an_unexpected_event() {
    let round = otp_round();
    for password_pending in [false, true] {
        let (mut server, mut client) = kbd_at_auth(6);
        if password_pending {
            deliver(&mut server, &mut client, &[password(b"pw")]);
        }
        let x = answer(&mut server, &mut client, Event::AuthInfoRequest(&round));
        assert!(
            x.info_requests.is_empty(),
            "password pending: {password_pending}"
        );
        assert!(
            matches!(
                closed(&x.server),
                Some(Closed::Local {
                    error: Error::UnexpectedEvent,
                    ..
                })
            ),
            "password pending: {password_pending}"
        );
    }
}

#[test]
fn a_round_while_answers_are_awaited_is_an_unexpected_event() {
    let round = otp_round();
    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(&mut server, &mut client, Event::AuthInfoRequest(&round));
    let x = answer(&mut server, &mut client, Event::AuthInfoRequest(&round));
    assert!(x.info_requests.is_empty());
    assert!(matches!(
        closed(&x.server),
        Some(Closed::Local {
            error: Error::UnexpectedEvent,
            ..
        })
    ));
}

fn answers_owed() -> (Server, Client) {
    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    (server, client)
}

#[test]
fn an_acceptance_while_answers_are_owed_authenticates_at_once() {
    let (mut server, mut client) = answers_owed();
    let x = answer(&mut server, &mut client, Event::AuthAccepted);
    assert!(matches!(x.replies[..], [Message::UserauthSuccess(_)]));
    assert_eq!(server.phase(), Phase::Connected);
}

#[test]
fn an_acceptance_during_a_key_exchange_the_client_started_waits_for_it_to_end() {
    let mut server = server_with(kbd_only);
    let mut client = client();
    pump(&mut server, &mut client, usize::MAX);
    to_server(&mut server, client.auth_keyboard_interactive());
    let owed = to_client(
        &mut client,
        server.process(Event::AuthInfoRequest(&otp_round())),
    );
    assert!(
        matches!(&owed[..], [Action::KeyboardInteractive(_)]),
        "{owed:?}"
    );
    let mut from_server = to_server(&mut server, client.rekey());
    from_server.extend(server.process(Event::AuthAccepted));
    let mut ended = Vec::new();
    while from_server.iter().any(|a| matches!(a, Action::Write(_))) {
        let actions = to_client(&mut client, from_server);
        let from_client = accepting_host_keys(&mut client, actions);
        ended.extend(from_client.iter().filter_map(|a| match a {
            Action::Closed(c) => Some(c.clone()),
            _ => None,
        }));
        from_server = to_server(&mut server, from_client);
        ended.extend(closed(&from_server).cloned());
    }
    assert_eq!(ended, Vec::new());
    assert_eq!(server.phase(), Phase::Connected);
    assert_eq!(client.phase(), Phase::Connected);
}

#[test]
fn a_rejection_while_answers_are_owed_fails_the_attempt_and_late_answers_end_the_connection() {
    let (mut server, mut client) = answers_owed();
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert_eq!(failures(&x), vec![OFFERED.map(String::from).to_vec()]);
    assert_eq!(closed(&x.server), None);
    let x = deliver(&mut server, &mut client, &[info_response(&[b"x", b"y"])]);
    assert!(answers(&x.server).is_empty());
    assert_eq!(
        closed(&x.server),
        Some(&Closed::Local {
            reason: DisconnectReason::PROTOCOL_ERROR,
            error: Error::UnexpectedMessage { number: 61 },
            phase: Phase::Auth,
        })
    );
}

#[test]
fn a_refusal_while_answers_are_owed_closes_as_requested() {
    let (mut server, mut client) = answers_owed();
    let reason = DisconnectReason::BY_APPLICATION;
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthRefused {
            reason,
            description: REFUSAL,
        },
    );
    assert!(matches!(&x.replies[..], [Message::Disconnect(d)] if d.description == REFUSAL));
    assert_eq!(
        closed(&x.server),
        Some(&Closed::Requested {
            reason,
            phase: Phase::Auth,
        })
    );
}

const OTHER_USER: &[u8] = b"\xfesrv1@10.0.0.5:22";

fn assert_ended_by_the_changed_user_name(x: &Exchange, after: &str) {
    assert!(
        password_requests(&x.server).is_empty() && kbd_requests(&x.server).is_empty(),
        "{after}: the request reached the consumer"
    );
    match &x.replies[..] {
        [Message::Disconnect(d)] => {
            assert_eq!(d.reason, 2, "{after}");
            assert_eq!(d.description, "change of user name not allowed", "{after}");
        }
        other => panic!("{after}: expected only a disconnect, got {other:?}"),
    }
    assert_eq!(
        closed(&x.server),
        Some(&Closed::Local {
            reason: DisconnectReason::PROTOCOL_ERROR,
            error: Error::UserNameChanged,
            phase: Phase::Auth,
        }),
        "{after}"
    );
}

#[test]
fn a_request_with_another_user_name_ends_the_connection() {
    let renamed = || request_as(OTHER_USER, "password", password_data(b"pw"));

    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[none()]);
    let x = deliver(&mut server, &mut client, &[renamed()]);
    assert_ended_by_the_changed_user_name(&x, "after a none");

    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[password(b"pw")]);
    answer(&mut server, &mut client, Event::AuthRejected);
    let x = deliver(&mut server, &mut client, &[renamed()]);
    assert_ended_by_the_changed_user_name(&x, "after a rejected attempt");

    let (mut server, mut client) = answers_owed();
    let x = deliver(&mut server, &mut client, &[renamed()]);
    assert_ended_by_the_changed_user_name(&x, "while answers are owed");
    assert_eq!(failed_attempts(&x.server), 0);
}

#[test]
fn a_changed_user_name_ends_the_connection_whatever_the_later_request_asks_for() {
    for (label, later) in [
        ("none", request_as(OTHER_USER, "none", Vec::new())),
        (
            "a method not offered",
            request_as(OTHER_USER, "publickey", vec![0]),
        ),
        (
            "a name cut short",
            request_as(&USER[..4], "none", Vec::new()),
        ),
        ("an empty name", request_as(b"", "none", Vec::new())),
    ] {
        let (mut server, mut client) = kbd_at_auth(6);
        deliver(&mut server, &mut client, &[request("publickey", vec![0])]);
        let x = deliver(&mut server, &mut client, &[later]);
        assert_ended_by_the_changed_user_name(&x, label);
    }
}

#[test]
fn a_request_with_another_user_name_after_success_is_ignored() {
    let (mut server, mut client) = at_auth(6);
    deliver(&mut server, &mut client, &[password(b"pw")]);
    answer(&mut server, &mut client, Event::AuthAccepted);
    let renamed = request_as(OTHER_USER, "password", password_data(b"pw"));
    let x = deliver(&mut server, &mut client, &[renamed]);
    assert!(x.server.is_empty(), "{:?}", x.server);
    assert_eq!(server.phase(), Phase::Connected);
}

const PASSWORD_ONLY: AuthMethods = AuthMethods::new().password(true);
const BOTH: AuthMethods = PASSWORD_ONLY.keyboard_interactive(true);

fn named(x: &Exchange) -> Vec<String> {
    match &failures(x)[..] {
        [methods] => methods.clone(),
        other => panic!("expected one failure, got {other:?}"),
    }
}

fn assert_keyboard_interactive_is_left_out(server: &mut Server, client: &mut Client) {
    let x = deliver(server, client, &[keyboard_interactive()]);
    assert!(kbd_requests(&x.server).is_empty());
    assert_eq!(named(&x), ["password"]);
}

fn assert_ended_by_too_many_attempts(x: &Exchange, after: &str) {
    match x.replies.last() {
        Some(Message::Disconnect(d)) => {
            assert_eq!(d.reason, 2, "{after}");
            assert_eq!(d.description, "too many authentication attempts", "{after}");
        }
        other => panic!("{after}: expected a disconnect last, got {other:?}"),
    }
    assert_eq!(
        closed(&x.server),
        Some(&Closed::Local {
            reason: DisconnectReason::PROTOCOL_ERROR,
            error: Error::TooManyAuthAttempts,
            phase: Phase::Auth,
        }),
        "{after}"
    );
}

fn assert_ended_by_too_many_failures(x: &Exchange, after: &str) {
    assert_eq!(
        closed(&x.server),
        Some(&Closed::Local {
            reason: DisconnectReason::PROTOCOL_ERROR,
            error: Error::TooManyAuthFailures,
            phase: Phase::Auth,
        }),
        "{after}"
    );
}

#[test]
fn a_method_left_out_of_a_rejections_list_is_not_named_and_no_longer_reaches_the_consumer() {
    let (mut server, mut client) = kbd_at_auth(3);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthRejectedWith(PASSWORD_ONLY),
    );
    assert_eq!(named(&x), ["password"]);
    assert_keyboard_interactive_is_left_out(&mut server, &mut client);
    let x = deliver(&mut server, &mut client, &[password(b"wrong")]);
    assert_eq!(password_requests(&x.server).len(), 1);
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert_ended_by_too_many_failures(&x, "the third failure");
}

#[test]
fn requests_sent_before_reading_a_list_are_judged_by_it() {
    let (mut server, mut client) = kbd_at_auth(6);
    let x = deliver(
        &mut server,
        &mut client,
        &[
            keyboard_interactive(),
            keyboard_interactive(),
            keyboard_interactive(),
        ],
    );
    assert_eq!(kbd_requests(&x.server).len(), 1);
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthRejectedWith(PASSWORD_ONLY),
    );
    assert!(kbd_requests(&x.server).is_empty());
    assert_eq!(failures(&x), vec![vec!["password".to_string()]; 3]);
}

#[test]
fn a_list_stays_in_force_until_another_replaces_it() {
    let (mut server, mut client) = kbd_at_auth(10);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(
        &mut server,
        &mut client,
        Event::AuthRejectedWith(PASSWORD_ONLY),
    );
    deliver(&mut server, &mut client, &[password(b"wrong")]);
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert_eq!(named(&x), ["password"], "a plain rejection");
    for (label, request) in [
        ("none", none()),
        ("a method not offered", request("publickey", vec![0])),
    ] {
        let x = deliver(&mut server, &mut client, &[request]);
        assert_eq!(named(&x), ["password"], "{label}");
    }
    deliver(&mut server, &mut client, &[password(b"wrong")]);
    let x = answer(&mut server, &mut client, Event::AuthRejectedWith(BOTH));
    assert_eq!(named(&x), OFFERED);
    let x = deliver(&mut server, &mut client, &[keyboard_interactive()]);
    assert_eq!(kbd_requests(&x.server).len(), 1);
}

#[test]
fn a_listed_method_the_configuration_does_not_offer_is_neither_named_nor_accepted() {
    let (mut server, mut client) = at_auth(6);
    deliver(&mut server, &mut client, &[password(b"wrong")]);
    let x = answer(&mut server, &mut client, Event::AuthRejectedWith(BOTH));
    assert_eq!(named(&x), ["password"]);
    assert_keyboard_interactive_is_left_out(&mut server, &mut client);
}

fn raw_replies(server: &mut Server, client: &mut Client, event: Event<'_>) -> Vec<Action> {
    server
        .process(event)
        .iter()
        .filter_map(|a| match a {
            Action::Write(b) => Some(client.process(Event::Received(b))),
            _ => None,
        })
        .flatten()
        .collect()
}

#[test]
fn an_empty_list_is_sent_as_an_empty_name_list_and_no_method_continues() {
    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[password(b"wrong")]);
    let sent = raw_replies(
        &mut server,
        &mut client,
        Event::AuthRejectedWith(AuthMethods::new()),
    );
    assert!(
        matches!(&sent[..], [Action::RawReceived(p)] if p[..] == [51, 0, 0, 0, 0, 0]),
        "{sent:?}"
    );
    let x = deliver(
        &mut server,
        &mut client,
        &[password(b"pw"), keyboard_interactive()],
    );
    assert!(password_requests(&x.server).is_empty());
    assert!(kbd_requests(&x.server).is_empty());
    assert_eq!(failures(&x), vec![Vec::<String>::new(); 2]);
}

#[test]
fn a_rejection_with_a_list_that_reaches_the_limit_ends_the_connection() {
    let (mut server, mut client) = kbd_at_auth(1);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthRejectedWith(PASSWORD_ONLY),
    );
    assert!(
        matches!(&x.replies[..], [Message::Disconnect(d)]
            if d.reason == 2 && d.description == "too many authentication failures"),
        "{:?}",
        x.replies
    );
    assert_ended_by_too_many_failures(&x, "the first failure");
}

#[test]
fn a_rejection_with_a_list_while_answers_are_owed_fails_the_attempt() {
    let (mut server, mut client) = answers_owed();
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthRejectedWith(PASSWORD_ONLY),
    );
    assert_eq!(named(&x), ["password"]);
    assert_eq!(closed(&x.server), None);
}

fn none_at_auth(max_auth_tries: u32) -> (Server, Client) {
    at_auth_with(|b| {
        b.none_requests(true)
            .keyboard_interactive(true)
            .max_auth_tries(std::num::NonZeroU32::new(max_auth_tries).unwrap())
    })
}

fn none_requests(actions: &[Action]) -> Vec<Vec<u8>> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::NoneRequest(r) => Some(r.user().to_vec()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_none_request_reaches_only_a_consumer_that_asked_for_it() {
    let (mut server, mut client) = kbd_at_auth(6);
    let x = deliver(&mut server, &mut client, &[none()]);
    assert!(none_requests(&x.server).is_empty());
    assert_eq!(named(&x), OFFERED);

    let (mut server, mut client) = none_at_auth(6);
    let x = deliver(&mut server, &mut client, &[none(), none()]);
    assert_eq!(none_requests(&x.server), vec![USER.to_vec()]);
    assert!(
        x.replies.is_empty(),
        "the server answered before the consumer decided"
    );
}

#[test]
fn the_first_none_rejected_is_not_counted_and_the_second_is() {
    for verdict in [Event::AuthRejected, Event::AuthRejectedWith(BOTH)] {
        let (mut server, mut client) = none_at_auth(1);
        deliver(&mut server, &mut client, &[none()]);
        let x = answer(&mut server, &mut client, verdict);
        assert_eq!(named(&x), OFFERED, "{verdict:?}");
        assert_eq!(closed(&x.server), None, "{verdict:?}");
        let x = deliver(&mut server, &mut client, &[none()]);
        assert_eq!(none_requests(&x.server).len(), 1, "{verdict:?}");
        let x = answer(&mut server, &mut client, verdict);
        assert_ended_by_too_many_failures(&x, &format!("{verdict:?}"));
    }
}

#[test]
fn a_none_rejected_with_a_list_leaves_only_the_listed_methods() {
    let (mut server, mut client) = none_at_auth(6);
    deliver(&mut server, &mut client, &[none()]);
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthRejectedWith(PASSWORD_ONLY),
    );
    assert_eq!(named(&x), ["password"]);
    assert_keyboard_interactive_is_left_out(&mut server, &mut client);
    let x = deliver(&mut server, &mut client, &[password(b"pw")]);
    assert_eq!(password_requests(&x.server).len(), 1);
}

#[test]
fn a_none_still_reaches_the_consumer_after_an_empty_list() {
    let (mut server, mut client) = none_at_auth(6);
    deliver(&mut server, &mut client, &[none()]);
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthRejectedWith(AuthMethods::new()),
    );
    assert_eq!(named(&x), Vec::<String>::new());
    let x = deliver(&mut server, &mut client, &[none()]);
    assert_eq!(none_requests(&x.server).len(), 1);
}

#[test]
fn an_accepted_none_authenticates() {
    let (mut server, mut client) = none_at_auth(6);
    deliver(&mut server, &mut client, &[none()]);
    let x = answer(&mut server, &mut client, Event::AuthAccepted);
    assert!(matches!(x.replies[..], [Message::UserauthSuccess(_)]));
    assert_eq!(server.phase(), Phase::Connected);
}

#[test]
fn a_refused_none_closes_as_requested() {
    let (mut server, mut client) = none_at_auth(6);
    deliver(&mut server, &mut client, &[none()]);
    let reason = DisconnectReason::BY_APPLICATION;
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthRefused {
            reason,
            description: REFUSAL,
        },
    );
    assert!(matches!(&x.replies[..], [Message::Disconnect(d)] if d.description == REFUSAL));
    assert_eq!(
        closed(&x.server),
        Some(&Closed::Requested {
            reason,
            phase: Phase::Auth,
        })
    );
}

#[test]
fn a_round_in_answer_to_a_none_is_an_unexpected_event() {
    let (mut server, mut client) = none_at_auth(6);
    deliver(&mut server, &mut client, &[none()]);
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    assert!(x.info_requests.is_empty());
    assert!(matches!(
        closed(&x.server),
        Some(Closed::Local {
            error: Error::UnexpectedEvent,
            ..
        })
    ));
}

#[test]
fn a_none_handed_over_with_method_data_ends_the_connection_as_sshd_does() {
    let (mut server, mut client) = none_at_auth(6);
    let x = deliver(&mut server, &mut client, &[request("none", vec![0])]);
    assert!(none_requests(&x.server).is_empty());
    assert!(matches!(
        closed(&x.server),
        Some(Closed::Local {
            reason: DisconnectReason::PROTOCOL_ERROR,
            error: Error::Decode(_),
            ..
        })
    ));

    let (mut server, mut client) = kbd_at_auth(6);
    let x = deliver(&mut server, &mut client, &[request("none", vec![0])]);
    assert_eq!(named(&x), OFFERED);
}

#[test]
fn a_none_in_place_of_the_answers_abandons_the_attempt_and_reaches_the_consumer() {
    let (mut server, mut client) = none_at_auth(6);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    answer(
        &mut server,
        &mut client,
        Event::AuthInfoRequest(&otp_round()),
    );
    let x = deliver(&mut server, &mut client, &[none()]);
    assert_eq!(failed_attempts(&x.server), 1);
    assert_eq!(none_requests(&x.server).len(), 1);
    assert!(x.replies.is_empty());
}

#[test]
#[should_panic(expected = "offer password or keyboard-interactive")]
fn handing_none_requests_over_does_not_stand_in_for_a_method() {
    server_with(|b| b.password(false).none_requests(true));
}

const KBD_LIST: AuthMethods = AuthMethods::new().keyboard_interactive(true);

fn partial_successes(x: &Exchange) -> Vec<Vec<String>> {
    x.replies
        .iter()
        .filter_map(|m| match m {
            Message::UserauthFailure(f) if f.partial_success => Some(f.methods.clone()),
            _ => None,
        })
        .collect()
}

fn after_a_partial_success(
    edit: impl FnOnce(justssh::ServerConfigBuilder) -> justssh::ServerConfigBuilder,
) -> (Server, Client) {
    let (mut server, mut client) = at_auth_with(|b| edit(b.keyboard_interactive(true)));
    deliver(&mut server, &mut client, &[password(b"pw")]);
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthPartialSuccess(KBD_LIST),
    );
    assert_eq!(partial_successes(&x), [["keyboard-interactive"]]);
    assert_eq!(x.replies.len(), 1, "{:?}", x.replies);
    assert_eq!(closed(&x.server), None);
    (server, client)
}

#[test]
fn a_password_answered_with_partial_success_names_the_list_and_the_next_method_authenticates() {
    let (mut server, mut client) = after_a_partial_success(|b| b);
    let x = deliver(&mut server, &mut client, &[keyboard_interactive()]);
    assert_eq!(kbd_requests(&x.server), [USER.to_vec()]);
    let x = answer(&mut server, &mut client, Event::AuthAccepted);
    assert!(matches!(x.replies[..], [Message::UserauthSuccess(_)]));
    assert_eq!(server.phase(), Phase::Connected);
}

#[test]
fn a_method_left_out_by_a_partial_success_fails_without_reaching_the_consumer() {
    let (mut server, mut client) =
        after_a_partial_success(|b| b.max_auth_tries(std::num::NonZeroU32::new(3).unwrap()));
    let x = deliver(&mut server, &mut client, &[password(b"pw")]);
    assert!(password_requests(&x.server).is_empty());
    assert_eq!(named(&x), ["keyboard-interactive"]);
    deliver(&mut server, &mut client, &[keyboard_interactive()]);
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert_eq!(named(&x), ["keyboard-interactive"], "a plain rejection");
    let x = deliver(&mut server, &mut client, &[password(b"pw")]);
    assert!(password_requests(&x.server).is_empty());
    assert_ended_by_too_many_failures(&x, "the third failure");
}

#[test]
fn a_partial_success_is_not_counted_against_max_auth_tries() {
    let (mut server, mut client) =
        after_a_partial_success(|b| b.max_auth_tries(std::num::NonZeroU32::new(1).unwrap()));
    let x = deliver(&mut server, &mut client, &[keyboard_interactive()]);
    assert_eq!(kbd_requests(&x.server).len(), 1);
    let x = answer(&mut server, &mut client, Event::AuthRejected);
    assert_ended_by_too_many_failures(&x, "the first failure");
}

#[test]
fn partial_successes_count_toward_the_cap_of_128_attempts() {
    let (mut server, mut client) =
        at_auth_with(|b| b.keyboard_interactive(true).unlimited_auth_tries());
    for attempt in 1..=128 {
        let x = deliver(&mut server, &mut client, &[password(b"pw")]);
        assert_eq!(password_requests(&x.server).len(), 1, "attempt {attempt}");
        let x = answer(&mut server, &mut client, Event::AuthPartialSuccess(BOTH));
        assert_eq!(partial_successes(&x), [OFFERED], "attempt {attempt}");
        if attempt < 128 {
            assert_eq!(closed(&x.server), None, "attempt {attempt}");
        } else {
            assert_ended_by_too_many_attempts(&x, "the 128th attempt");
        }
    }
}

#[test]
fn a_keyboard_interactive_attempt_succeeds_partially_while_answers_are_owed() {
    let (mut server, mut client) = answers_owed();
    let x = answer(
        &mut server,
        &mut client,
        Event::AuthPartialSuccess(PASSWORD_ONLY),
    );
    assert_eq!(partial_successes(&x), [["password"]]);
    assert_eq!(closed(&x.server), None);
    let x = deliver(&mut server, &mut client, &[password(b"pw")]);
    assert_eq!(password_requests(&x.server).len(), 1);
}

#[test]
fn a_none_after_a_partial_success_no_longer_reaches_the_consumer() {
    let (mut server, mut client) = after_a_partial_success(|b| {
        b.none_requests(true)
            .max_auth_tries(std::num::NonZeroU32::new(1).unwrap())
    });
    let x = deliver(&mut server, &mut client, &[none()]);
    assert!(none_requests(&x.server).is_empty());
    assert_eq!(named(&x), ["keyboard-interactive"]);
    assert_eq!(closed(&x.server), None, "the first none is still free");
    let x = deliver(&mut server, &mut client, &[keyboard_interactive()]);
    assert_eq!(kbd_requests(&x.server).len(), 1);
}

#[test]
fn a_partial_success_list_is_cut_down_to_the_methods_offered_and_may_be_empty() {
    let (mut server, mut client) = at_auth(6);
    deliver(&mut server, &mut client, &[password(b"pw")]);
    let x = answer(&mut server, &mut client, Event::AuthPartialSuccess(BOTH));
    assert_eq!(partial_successes(&x), [["password"]]);
    assert_keyboard_interactive_is_left_out(&mut server, &mut client);

    let (mut server, mut client) = kbd_at_auth(6);
    deliver(&mut server, &mut client, &[password(b"pw")]);
    let sent = raw_replies(
        &mut server,
        &mut client,
        Event::AuthPartialSuccess(AuthMethods::new()),
    );
    assert!(
        matches!(&sent[..], [Action::RawReceived(p)] if p[..] == [51, 0, 0, 0, 0, 1]),
        "{sent:?}"
    );
}
