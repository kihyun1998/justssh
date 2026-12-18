# justssh

A Rust SSH client and server library whose connection layer carries requests without interpreting them, so a gatekeeper can pass a session through to an upstream server unchanged.

## Language

**Opaque Request**:
A global or channel request held as its name, want_reply flag and payload bytes, with nothing parsed out of the payload.
_Avoid_: raw request, envelope

**Opaque Channel Open**:
A channel open held as its channel type and type-specific payload bytes.
_Avoid_: raw channel open

**Pass-through**:
Handing an Opaque Request, Opaque Channel Open or channel data to the other side without interpreting it.
_Avoid_: relay, forward, envelope relay (봉투째 중계)

**Verdict**:
The consumer's answer to the pending authentication attempt, password, keyboard-interactive or a `none` request the server hands over: accept, reject, partial success or refuse. It applies to whichever attempt is pending, a keyboard-interactive one also while the client still owes the answers to a round.

**Accept**:
The verdict that authenticates the client.

**Reject**:
The verdict that fails the attempt and counts it against the failure limit, except the client's first `none` request when nothing has failed before it; the client may try again until the limit is reached. A reject may carry a Method List.

**Partial Success**:
The verdict that the attempt succeeded but authentication continues with another method (RFC 4252 §5.1). It carries a Method List, is not counted against the failure limit, though it counts toward the cap of 128 attempts, and from then on a `none` request no longer reaches the consumer.

**Method List**:
The authentication methods that may continue, given with a Reject or a Partial Success. It stays in force until the consumer gives another: every failure sent to the client names it, and a request for a method outside it fails without reaching the consumer. A `none` request is outside the list and reaches a consumer that asked for them whatever the list holds, until a Partial Success. Before any is given, every method the server offers may continue.
_Avoid_: allowed methods, remaining methods

**Refuse**:
The verdict that ends the connection at once with a disconnect reason and description the consumer chooses, without counting a failure.

**Round**:
One set of keyboard-interactive questions the consumer has the server ask before its verdict; the client's answers come back to the consumer. An attempt may have any number of rounds.
_Avoid_: challenge (the adapter's handle that sends rounds), prompt (one question of a round)
