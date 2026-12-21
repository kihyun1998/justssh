# Out-of-order messages end the connection

A known message that the current state does not allow ends the connection. Examples are a `USERAUTH_SUCCESS` sent to a server (libssh CVE-2018-10933) and channel traffic arriving during key exchange.

An unknown message number is treated differently depending on when it arrives:
- Before the connection is established (during key exchange or authentication), it ends the connection.
- After that, it is answered with `SSH_MSG_UNIMPLEMENTED`, as RFC 4253 §11.4 requires.

When strict-kex is negotiated, `IGNORE`, `DEBUG` and `UNIMPLEMENTED` during the first key exchange also end the connection. This is OpenSSH's response to Terrapin.

Which messages each state allows is decided in one table, and that table is a fuzzing target. Most ordering vulnerabilities come from that decision being scattered across the code.

This differs from x/crypto/ssh in one place. Go never sends `UNIMPLEMENTED` and closes the connection instead. We follow the RFC here, because the RFC is binding and Go is binding only for behaviour acwbroker can observe.

## Addendum (2026-10-21): the peer is told why

Before closing because of an error, this side sends `SSH_MSG_DISCONNECT` with a reason code (RFC 4253 §11.1) and a description, once its identification line has been sent. x/crypto/ssh closes the socket without one. This is a difference the client can observe ("Received disconnect … 14: no authentication methods available" instead of "Connection closed"); the maintainer chose it for diagnosability (#3).

## Exception (2026-10-21): requests after authentication are ignored

An `SSH_MSG_USERAUTH_REQUEST` that reaches a server after it has sent `SSH_MSG_USERAUTH_SUCCESS` is dropped without a reply, not treated as an out-of-order message. A client may send several requests without waiting (RFC 4252 §5), so one can legitimately arrive after the success it did not wait for; RFC 4252 §5 says to ignore it, and OpenSSH's sshd does (`auth2.c` switches the handler to `dispatch_protocol_ignore`). x/crypto/ssh closes the connection instead. Nothing is granted by ignoring it, since the request is never evaluated. The maintainer chose this on #4, shown the RFC text and the OpenSSH source, and told that no client was found that sends requests without waiting.

## Addendum (2026-12-16): a new request abandons a keyboard-interactive attempt

An `SSH_MSG_USERAUTH_REQUEST` that reaches a server while the client owes the answers to a keyboard-interactive round abandons that attempt: the server counts no failure, sends no `SSH_MSG_USERAUTH_FAILURE` for it, and judges the new request. RFC 4252 §5 says the client "MAY at any time continue with a new SSH_MSG_USERAUTH_REQUEST message, in which case the server MUST abandon the previous authentication attempt and continue with the new one", and "A SSH_MSG_USERAUTH_FAILURE message MUST NOT be sent for an aborted method." OpenSSH's sshd does so: `input_userauth_request` in `auth2.c` resets the challenge with `auth2_challenge_stop` before it handles the new request. x/crypto/ssh v0.55 differs: its `Challenge` returns an error for any message other than `SSH_MSG_USERAUTH_INFO_RESPONSE` (`server.go` 1093–1094), which counts a failure, sends `FAILURE` and drops the request. We follow the RFC here, for the reason given above. Answers that do not match the round are not affected: RFC 4256 §3.4 requires a failure for them, and they count as one, as in Go. An abandoned attempt still counts toward the cap of 128 attempts of any outcome, which is checked when a request arrives, as Go checks it (`server.go` 691–700), so a client cannot abandon attempts without end: the request after the 128th attempt is not judged, and the connection ends with "too many authentication attempts". The maintainer chose this on #111, shown both RFC sentences, OpenSSH's `auth2.c` and Go's `Challenge`, and the cap where Go's loop checks it.

Since 2026-12-17 this holds only for a new request with the connection's user name. One with another user name ends the connection instead, as OpenSSH's `input_userauth_request` does before it reaches `auth2_challenge_stop` (#123, `docs/map/user-authentication.md`).

## Addendum (2026-12-21): a client settles unanswered questions before its next request

A client that holds unanswered keyboard-interactive questions and is asked for another attempt answers every outstanding round with empty answers, reads the server's verdict, and only then sends the new request; a verdict of success there authenticates, and the new request is not sent. It does not use the freedom RFC 4252 §5 gives a client to send the new request in place of the answers, because `SSH_MSG_USERAUTH_FAILURE` names no attempt and servers answer that request differently: OpenSSH's sshd abandons the round (`auth2.c` calls `auth2_challenge_stop`), as our server does (the addendum above), while x/crypto/ssh v0.55 reads the request as the round's answer, drops it and sends `FAILURE` for the abandoned attempt (`server.go` 1093–1094), which the client would take for the new request's answer. Settling costs one failed attempt against the server's limit and is read right against every server. No other client was found to replace a round: OpenSSH's `ssh` and Dropbear write the answers as they read the questions, PuTTY disconnects with `AUTH_CANCELLED_BY_USER` when its prompt is cancelled, and x/crypto/ssh ends authentication when its challenge callback fails; libssh lets a new request go out after `SSH_AUTH_INFO` and does nothing about a stale `FAILURE` (sources read on 2026-12-21, not run). The maintainer chose this on #127 over replacing the round as RFC 4252 allows and over keeping the error.
