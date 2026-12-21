The refactoring standard: one line per choice, its reason and the issue it came from. `check-it`'s refactoring reviewer reads it; `ask-it` adds a line only where the person keeps it.

- A test value that two lines must agree on is bound once, or the coupling is removed (#112).
- Fixtures copied across test files for different clients are not moved into a shared tests module: the copies differ per client, and sharing would tie the harnesses together (#111).
- Duplication a change reveals but did not introduce is left to its own issue, not fixed in that change (#111).
- Steps a change copies within one test file are moved into a helper in that file: no other file is tied to it (#121).
- A function that changes state is not named as a query (`is_...`): a reader would take the call for a check (#123).
- A platform `cfg` gate goes on the items that must leave that platform, not on an import other code would share: a gated import breaks a later test on that platform only, where CI does not run (#131).
- A private helper is not named with a word the docs use for a different, documented behaviour: one word with two meanings misleads the reader (#127).
