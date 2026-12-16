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
The consumer's answer to the pending authentication attempt, password or keyboard-interactive: accept, reject or refuse. It applies to whichever attempt is pending, a keyboard-interactive one also while the client still owes the answers to a round.

**Accept**:
The verdict that authenticates the client.

**Reject**:
The verdict that fails the attempt and counts it against the failure limit; the client may try again until the limit is reached.

**Refuse**:
The verdict that ends the connection at once with a disconnect reason and description the consumer chooses, without counting a failure.

**Round**:
One set of keyboard-interactive questions the consumer has the server ask before its verdict; the client's answers come back to the consumer. An attempt may have any number of rounds.
_Avoid_: challenge (the adapter's handle that sends rounds), prompt (one question of a round)
