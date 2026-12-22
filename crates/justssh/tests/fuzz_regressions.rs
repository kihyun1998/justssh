//! Every input kept in `fuzz/regressions/<target>/` through the check that fuzz target runs
//! (`fuzz/src/lib.rs`), on the stable toolchain.

use std::path::{Path, PathBuf};

use justssh::{Action, Closed, Error};

#[path = "../../../fuzz/src/lib.rs"]
mod fuzz;

fn kept(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/regressions")
        .join(target)
}

fn replay(target: &str, check: fn(&[u8])) {
    let dir = kept(target);
    let mut replayed = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let input = std::fs::read(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if std::panic::catch_unwind(|| check(&input)).is_err() {
            panic!("{target}: {name}");
        }
        replayed += 1;
    }
    assert!(replayed > 0, "nothing kept in {}", dir.display());
}

#[test]
fn every_kept_wire_input_passes_the_wire_check() {
    replay("wire", fuzz::wire);
}

#[test]
fn every_kept_transport_input_passes_the_transport_check() {
    replay("transport", |data| {
        fuzz::transport(data);
    });
}

fn kept_transport(name: &str) -> Vec<Action> {
    fuzz::transport(&std::fs::read(kept("transport").join(name)).unwrap())
}

fn requests(seen: &[Action]) -> usize {
    seen.iter()
        .filter(|a| matches!(a, Action::KeyboardInteractiveRequest(_)))
        .count()
}

#[test]
fn a_kept_round_is_answered_and_the_answers_reach_the_consumer() {
    let seen = kept_transport("keyboard-interactive-answers-reach-the-consumer-who-accepts");
    assert_eq!(requests(&seen), 1, "{seen:?}");
    let answers: Vec<_> = seen
        .iter()
        .filter_map(|a| match a {
            Action::InfoResponse(r) => Some(r.answers().to_vec()),
            _ => None,
        })
        .collect();
    assert_eq!(answers, [vec![justssh::Zeroizing::new(b"a".to_vec())]]);
    assert!(
        !seen.iter().any(|a| matches!(a, Action::Closed(_))),
        "{seen:?}"
    );
}

#[test]
fn kept_answers_that_do_not_match_the_round_end_the_attempt() {
    let seen = kept_transport("keyboard-interactive-answers-not-matching-the-round-fail-it");
    assert!(
        matches!(
            seen.as_slice(),
            [
                Action::KeyboardInteractiveRequest(_),
                Action::KeyboardInteractiveEnded,
                Action::Closed(Closed::Local {
                    error: Error::UnexpectedMessage { number: 61 },
                    ..
                }),
            ]
        ),
        "{seen:?}"
    );
}

#[test]
fn a_kept_new_request_abandons_the_round() {
    let seen = kept_transport("keyboard-interactive-round-abandoned-by-a-new-request");
    assert!(
        matches!(
            seen.as_slice(),
            [
                Action::KeyboardInteractiveRequest(_),
                Action::KeyboardInteractiveEnded,
                Action::KeyboardInteractiveRequest(_),
            ]
        ),
        "{seen:?}"
    );
}

#[test]
fn kept_abandoned_rounds_reach_the_attempt_cap() {
    let seen = kept_transport("keyboard-interactive-abandoned-rounds-reach-the-attempt-cap");
    assert_eq!(requests(&seen), 128);
    assert!(
        matches!(
            seen.last(),
            Some(Action::Closed(Closed::Local {
                error: Error::TooManyAuthAttempts,
                ..
            }))
        ),
        "{:?}",
        seen.last()
    );
}

#[test]
fn a_kept_change_of_user_name_ends_the_connection() {
    let seen = kept_transport("user-name-changed-between-requests-ends-the-connection");
    assert!(
        matches!(
            seen.as_slice(),
            [Action::Closed(Closed::Local {
                error: Error::UserNameChanged,
                ..
            })]
        ),
        "{seen:?}"
    );
}

#[test]
fn a_kept_list_in_answer_to_a_none_leaves_only_the_listed_method() {
    let seen = kept_transport("none-answered-with-a-method-list");
    assert!(
        matches!(
            seen.as_slice(),
            [Action::NoneRequest(_), Action::PasswordRequest(_)]
        ),
        "{seen:?}"
    );
}

#[test]
fn a_kept_list_keeps_a_method_from_the_consumer_until_another_list_brings_it_back() {
    let seen = kept_transport("method-left-out-of-the-list-does-not-reach-the-consumer");
    assert!(
        matches!(
            seen.as_slice(),
            [
                Action::KeyboardInteractiveRequest(_),
                Action::PasswordRequest(_),
                Action::KeyboardInteractiveRequest(_),
            ]
        ),
        "{seen:?}"
    );
}

#[test]
fn a_kept_partial_success_keeps_none_and_the_methods_left_out_from_the_consumer() {
    let seen =
        kept_transport("password-answered-with-partial-success-keeps-none-from-the-consumer");
    assert!(
        matches!(
            seen.as_slice(),
            [
                Action::PasswordRequest(_),
                Action::KeyboardInteractiveRequest(_),
            ]
        ),
        "{seen:?}"
    );
}

#[test]
fn a_kept_disconnect_behind_a_second_request_ends_the_connection_before_the_verdict() {
    let seen = kept_transport("disconnect-while-a-password-is-judged-ends-the-connection");
    assert!(
        matches!(
            seen.as_slice(),
            [
                Action::PasswordRequest(_),
                Action::Closed(Closed::Peer { .. })
            ]
        ),
        "{seen:?}"
    );
}

#[test]
fn a_kept_disconnect_behind_a_key_change_is_not_expected_before_the_verdict() {
    let seen = kept_transport("disconnect-behind-a-key-change-while-a-password-is-judged-waits");
    assert!(
        matches!(
            seen.as_slice(),
            [
                Action::PasswordRequest(_),
                Action::Closed(Closed::Local {
                    error: Error::UnexpectedMessage { number: 21 },
                    ..
                })
            ]
        ),
        "{seen:?}"
    );
}
