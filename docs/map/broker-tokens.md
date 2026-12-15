# Broker tokens

Who may present a token and for how long, in the minimal broker. The code is in `crates/justssh-broker/src/tokens.rs`, `caller.rs`, `rule.rs` and `peer/`. It follows acwbroker's `service/tokens`, `domain/model` and `infrastructure/peer`. Measuring a caller and judging it are kept apart, as in Go: `peer` reads the operating system and `tokens` decides. So the judgement is tested on any platform.

## What is judged, in order

`Tokens::authorize` asks, in Go's `Authorize` order:
1. The logon session, when this process's session is known.
2. Whether any process owns the connection, found by its whole four-tuple (see below).
3. The account, when this process's account is known.
4. The token. Every live token is compared in constant time, with no early return.
5. The username the token was issued for.
6. The caller rule (`rule.rs`, below).
7. The pin rules (`pin`).

A refusal before the token leaves the token usable.

The freeze comes before all of them: frozen tokens refuse everything (#63).

The pin rules have four phases (Go `pinLocked`). A terminal-bound token first requires the caller to descend from one of the terminal's holders, by pid and start time.
1. Nothing has used the token. The window (60 s) still applies, and the caller claims the token.
2. Within the grace of the first connection (5 s, or the ISSUE's 0x1f), any caller that passes the rule may claim it too.
3. After that, only the pinned processes and their descendants get in.
4. Once admission closes (60 s after the first connection), nothing new gets in, pinned or not.

What a claim pins is `Caller::identity`:
- inside the tree of the app (this process's parent), the caller and its ancestors below the app;
- outside it, the caller alone.

A pin is a process, its pid and its start time, and a caller matches it only when both are equal and the start time is known on both sides (`ProcessKey::same`, #95). A pid alone does not tell a process apart: a later process that took a pinned pid was let in as `Pin`, or its child as `Descendant`. That happened when the pinned process could not be watched, so it stayed pinned after it exited, and with a watch when the new process connected between the exit and `Tokens::gone`. The maintainer put such a process (same user, same session, same admitted executable) inside the threat model on #95, since after the grace the pin rules are the only check that tells it apart. So:
- A start time unknown on either side matches nothing. A caller whose ancestry was not walked is pinned by its pid with no start time: it is watched, but cannot get back in after the grace.
- `Pin` or `Descendant` is chosen on the caller's own key (`Caller::pinned_by`), so a process that reused a pinned pid under a pinned parent enters as `Descendant`.
- The "already pinned" check of a claim uses the same comparison, so a process with no start time is watched on each claim. Two such processes cannot be told apart, and skipping the second watch would let the first one's exit dispose of the token while the second is connected.
- An exit removes the exited process's own key.
- The terminal binding (`Caller::descends_from_any`) compares holders the same way. Its derived `==` took two unknown start times as equal.

acwbroker-core does the same (acra_client#816), except that its claim skips a key equal to one already pinned, unknown start times included. Go acwbroker still pins bare pids (`entry.go` `pins []uint32`). The pin decision is not observable as upstream payload bytes, so the parity bar is not affected.

## How long a token lives

A token is disposed of when:
- its window closes unused;
- every pinned process that could be watched has exited (Go "program exited");
- its last connection has been gone for the idle time (60 s), or admission closes with nothing connected, whichever is sooner.

A pinned process that cannot be watched stays pinned and does not count towards "every one exited". A timer re-checks under the lock when it fires, as Go's `disposeIfIdle` does. Two guards therefore change nothing alone (measured on #62 by mutation, both survived):
- the early return when another connection remains;
- stopping the idle timer on a reconnection.

Aborting a timer does not stop one that has already woken. tokio cancels a task only once the poll that is running completes, and a woken timer is blocked on the tokens' std mutex, which is not an await point. So a timer from an earlier close can get the lock after a reconnection and a second close, when `conns == 0` again. The idle timer therefore also checks that it is still the entry's latest (`Entry::idle_generation`), as well as `conns == 0`. Without that check, the old timer disposed of the token at its own deadline, 17–90 µs after the last close instead of the idle time (#96). Go's `disposeIfIdle` has the race. acwbroker's Rust copy (`acwbroker-core`) checks that the timer is still the entry's current one, as here (acra_client#817).

The other tasks the tokens abort are not exposed to it, since each re-checks a state that does not come back. The expiry timer checks `first_at.is_none()`. A launch watch's `launch_gone` returns once `first_at` is set, after recording `launched_gone`, which changes nothing once the token is used. A pin watch is aborted only by disposal, after which its entry is gone (read on #96).

`tests/tokens.rs` reaches the race on a paused clock. A `Hold` holds the tokens' lock during a grace claim on another thread. The test moves the clock to the idle timer's deadline only once the `Hold` is called, so the claim always has the lock before the timer is due. The `Hold` waits until the test has moved the clock, then `WOKEN_TIMER_REACHES_THE_LOCK` (300 ms) of real time for the woken timer to block on the lock, and returns:
- With the reconnection closed at once, the old timer must not dispose early. That needs the reconnection's lock release to win against the waiting timer, so the test repeats it 10 times.
- With the reconnection kept open, the old timer must leave it alone. That order is fixed, and only the `conns == 0` check holds it.

That wait is the one real-time wait left. When it is too short, the reconnection aborts the timer before it runs, and the race is not reached: the test passes without testing it, and cannot fail for it. The claiming thread enters the runtime, since tokio's `Instant::now()` outside a runtime reads the real clock, not the paused one (tokio 1.54.1, `src/time/clock.rs`).

Removing either check, or never bumping the generation, turned a test red (measured on #96). Measured again on #112 on Windows 11, with each test binary run 16 at a time and about 10 other agents on the machine: without the generation check the first test failed 64 of 64 runs; without `conns == 0` the second failed 64 of 64; never bumping the generation, the first failed 64 of 64; unchanged, each passed 200 of 200.

Before #112 these tests ran on the real clock with 4 worker threads, and failed now and then. Of 80 runs, 8 at a time, 3 failed: the claiming thread started 339–636 ms after the close, past the 300 ms idle, so the timer had disposed of the token and the claim was refused `UnknownToken`. The check for an early disposal, after a 75 ms sleep, ran up to 330 ms after the close, past the next deadline.

Disposal tells each live connection of the token to end its upstream. The relay then sends the upstream `SSH_MSG_DISCONNECT` (`BY_APPLICATION`). Go closes the upstream connection without one. The token and the credential are zeroed as the entry drops.

Go fails the dial of a credential disposed of between the judgement and the dial (`ErrCredentialWiped`). Here the upstream is ended as soon as the relay starts instead: a disposal before it begins leaves a stored notification.

The timers run on the runtime `Tokens::new` is given. Each deadline is fixed when the timer is set. A deadline read when the task first ran came out late by however long the task waited to run. The four tests of idle, admission and window disposal failed on that before it was fixed (measured on #62).

Go's tests move a clock while its timers run in real time. So a token presented after its window, before the timer fires, is refused as expired and removed then. `tests/tokens.rs` reaches that case with `Bench::without_timers`, whose timers run on a runtime nothing drives.

## Freezing, attached paths and launched processes

These follow Go's `registry.go` (#63).

- **Freezing:** every authorization is refused from then on, and every credential is wiped by dropping its zeroizing buffers. Every attached path is shredded.
  - No token is disposed of. Open connections go on, and the tokens' timers and watches still end them.
- **Attached paths:** a path attached to a token is handed to the shredder, once, at whichever comes first:
  - the token's first use;
  - its expiry (by its timer, or when presented after its window);
  - its disposal;
  - a freeze.

  A path attached to a token already used, or while frozen, is handed over at once. A second path for one token is refused.
- **Launched processes:** each process the app reports for a token is told CLAIMED when the token is first used, or DISPOSED when the token is disposed of before its first use, and never both.
  - The report is answered "already used", and nothing is recorded, when the token was used.
  - A reported process is watched while the token is unused, unless frozen.
  - When the last process watched exits, the cut-off is fixed: when the first of them exited.
  - Then the processes of this session (`Peer::candidates`) are read. Those that the token's rule admits, that are not the one that exited, and that did not start after the cut-off are watched in its place. When there are none, the token is disposed of.
  - The token is left to its window when it has no rule, when there is no process list, or when a process named like the program cannot be read.
  - The first use stops these watches.
- **When callbacks run:** CLAIMED, DISPOSED and shredding are handed to the tokens' runtime rather than run under the lock, as Go hands them to goroutines.

The cut-off and a process's start are wall-clock times (`SystemTime`), where the timers use the runtime's clock. A process's start is the operating system's, so the cut-off must be on the same clock.

## The caller rule

A rule is one of:
- kind 1: the exact executable;
- kind 2: any executable in its folder;
- kind 3: its folder, or else an executable whose version resource has the company and product contained and the original filename equal.

Further paths are admitted by path alone, whatever the kind. An executable that could not be read is refused for that reason.

Paths are compared as Go compares them on Windows: cleaned as `filepath.Clean` cleans them, and without regard to case. That is done on every platform. Go cleans with its own platform's rules, so on macOS, where callers are measured too (#68), the two differ for a path holding `\` or starting like a volume, which no macOS executable path this broker has seen carried. Separators are `\` and `/`, and the volume is `C:` or `\\host\share`. Case is folded by `char::to_lowercase`, where Go uses `strings.EqualFold`'s simple folding; the two differ only for characters no executable path here has carried.

## Measuring a caller on Windows

`peer/windows.rs` holds every Win32 call. It uses `windows-sys` 0.61, as acwbroker uses `x/sys/windows`; the maintainer chose that on #62 over the `windows` crate and over higher-level crates. Those offer no connection owner, session, SID or version resource. The calls and what each relies on:
- `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` for IPv4 and IPv6, sized and read again while the table grows. The buffer is `u32`-aligned, and each row is read unaligned and only while it fits. A row's port is in network order in the low word of a DWORD, and an IPv4 address is in network order in a DWORD. A row is matched on both ends, local and remote: a local address and port alone is not unique, since a second socket can reuse-bind it, so the connection's remote end (the address it reached the broker on) is part of the match (#75).
- `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, closed on drop, then:
  - `QueryFullProcessImageNameW` into a 32768-unit buffer, then `GetLongPathNameW`;
  - `GetProcessTimes` for the start time;
  - `OpenProcessToken` and `GetTokenInformation(TokenUser)` into a `u64`-aligned buffer, then `ConvertSidToStringSidW`, whose string is freed with `LocalFree`.
- `ProcessIdToSessionId` from the pid alone, so the session is known even when the image is not.
- `CreateToolhelp32Snapshot` for the ancestry and for this process's parent, which Go's `os.Getppid` reads the same way. Start times are read per process visited.
- `GetFileVersionInfoW` and `VerQueryValueW` for the version resource. The translation table is tried, then `040904b0` and `040904e4`. Results are cached by path, size and modification time.
- `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE)` for the exit watch. One thread owns the handle and waits 500 ms at a time, until the exit or until the hold is dropped. A wait that fails is a watch that ended, not an exit.

The ancestry walk (`caller::walk`) goes up 12 processes at most. It stops on a cycle, and where a parent started after any link below it whose start time is known, since that pid was reused; the parent is left out. Go acwbroker's `peer.Walk` compares a parent with its direct child only, and acwbroker-core does the same (acra_client#835). The walk is not observable as upstream payload bytes, so the parity bar is not affected. A real ancestor starts before every one of its descendants, so this never cuts one, as long as start times, which are wall-clock times, were not set back between the two starts: a clock set back can make a real ancestor read as younger, and the walk then cuts it, across a link with no start time too. A link with no start time is kept and moves nothing, since the lineage also feeds the caller rule (`descends_from` the app's root) and stopping there would change the tree verdict. What this leaves open, as an accepted limit: above a link with no start time, a parent that started after that link but before every known link below it is not caught. That is a link with no start time that is itself a reused pid, or a real process with no start time whose parent exited and whose pid another process took before the caller started. Start times cannot tell either apart.

## Measuring a caller on macOS

`peer/macos.rs` follows Go's `peer_darwin.go`, `table_darwin.go` and `hold_darwin.go` (#68), through `libc`:
- **The owner:** macOS keeps no table from socket to process, so every process this one may read is asked: `proc_listpids`, sized and read again with room for 128 more; `proc_pidinfo(PROC_PIDLISTFDS)` for its descriptors, keeping the sockets; `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` for each, keeping a TCP socket whose local and remote ends are both the ones asked about (`insi_laddr`/`insi_faddr`), since a local address and port alone is not unique (#75). A process that cannot be read is passed over, since those are other users' (Go measured 257 of 613), and a caller is always this user's. Nothing found is the error `no socket owns that endpoint`, never pid 0. Go measured a full miss over about 600 processes at under 3 ms. The image is `proc_pidpath`.
- **The socket record:** `libc` has no `socket_fdinfo`, so `SocketFdInfo` and the structures in it are written out from xnu's `bsd/sys/proc_info.h`: 792 bytes, the union `soi_proto` sized by its largest arm (`un_sockinfo`, 528). A copy shorter than that is not read. A port is in network order in the low half of `insi_lport`/`insi_fport`. An IPv4 address is the last four bytes of `insi_laddr`/`insi_faddr` (`in4in6_addr`, offset 12), chosen by `insi_vflag`; Go measured that reading offset 0 misses every IPv4 lookup while IPv6 goes on working.
- **The process list:** one `sysctl` of `kern.proc.all`, so the walk reads one instant, as Toolhelp gives on Windows. `kinfo_proc` is read at fixed offsets: 648 bytes; the start time at 0 (seconds) and 8 (microseconds), `p_pid` at 40, `p_comm` (16 bytes and a NUL) at 243, `e_ppid` at 560, `e_tdev` at 572, the same on arm64 and x86-64. They were read off x/sys/unix v0.47.0's `KinfoProc`, generated from the headers, by having the Go compiler report each `unsafe.Offsetof` for `GOOS=darwin`. The start time is in the same copy as the pid, so it is never missing here. A controlling terminal of `NODEV` (-1) is none.
- **A link's terminal:** each process carries its controlling terminal (`ProcessInfo::tty`), which a chain renders as `(name tty=N)`, as Go's `Chain.String` does, so a refusal for the wrong terminal names the terminals the chain held.
- **A terminal's holders:** a fresh snapshot's processes whose controlling terminal is the one asked about, by pid and start time, which is what the token is bound to; terminal numbers are reused as soon as they are released.
- **The exit watch:** a kqueue `EVFILT_PROC` `NOTE_EXIT` filter, registered before the hold returns, so a pid with no process is an error. One thread owns the descriptor and waits 500 ms at a time until the exit or the hold is dropped. A wait that fails is a watch that ended, not an exit. Go's tests of releasing a hold have no counterpart: a dropped `Held` has no receiver left to report to.

No session, account, version resource or process list of a session is read on macOS, as in Go's `*_other.go`: those checks are off, a kind 3 rule cannot match by metadata, and a launched process that exits is not replaced.

On any other platform nothing is measured, as in Go's `stub_other.go`. Every caller reads as having no owner and is refused. So `tests/relay.rs` gives the broker a probe that always reports the same process.

CI runs on Ubuntu, so the Windows code is linted there with `--target x86_64-pc-windows-msvc` and not run. The maintainer chose that on #62 over a Windows runner. For macOS the maintainer chose on #68 a `macos-latest` job that lints and runs the broker's tests, over linting alone. `tests/peer.rs` runs only on Windows. It checks the owner of a connection this process opened (IPv4 and IPv6), its image, session, account and ancestry, a child's exit, and a version resource.

`tests/peer_macos.rs` runs only on macOS. It ports Go's darwin tests: the owner of a connection another process opened over IPv4 and IPv6, an unowned port failing at the owner step, the address compared as well as the port, the remote end part of the match (#75), the scan under 100 ms, the snapshot against the kernel and after a process exits, a start time to better than a second, a child's parent, the controlling terminal of a process with one and one without against `ps` and `stat`, a terminal's holders under `script(1)` and `NODEV` holding nothing, and the exit watch of a process that exits, one that runs on and one already gone. Go's test of a non-TCP address has no counterpart, since `owner` takes a `SocketAddr`. A later run passed all 15 (measured on #75).

## Not here

- The verdict (in-tree, out-of-tree, unmeasured), the admission branch and the reasons for a disposal are only logged, as in Go (`broker-log.md`).

## How it is proven

`tests/tokens.rs` ports acwbroker's tests of the pin rules, admission, the admission window, disposal, the owner, session and user checks and their order, terminal binding, the caller rule, a failed watch, authorisation, issuing and the shell policy. It also ports the ancestry walk tests. Mutating each rule turned its test red (measured on #62), except the two guards above.

Against acwbroker's blackbox, `TestATokenIsGoneOnceTheProgramThatClaimedItExits` passes with the real measurement: plink is pinned, watched, and its exit disposes of the token.

#63 adds acwbroker's tests of attaching, claiming, freezing, launched processes and disposal before use. The session's FREEZE, ATTACH and unasked frames are tested in process (`tests/session.rs`), and shredding against real files (`tests/shred.rs`):
- A hard link outside the root shows the file was zeroed before it was removed.
- A file held open without sharing shows the retries (Windows only).

Every rule's mutation turned a test red (measured on #63). The absolute-path check and the zero-fill each needed a test of their own for that.
