# 0009: The configuration is read again on a signal

Status: accepted (2026-12-23)

## Context

ADR 0003 has the operator's file read at start, so that every change of a caller
or a grant restarts the one instance. No token is minted while it is down, and
since ADR 0008 a restart also loses what targets registered. A leaked
credential has to be withdrawn quickly all the same.

## Decision

- On `SIGHUP` the core reads its configuration file again. It does not watch the
  file. Reloads run one at a time.
- Callers, grants and targets are applied. The certificates, the keys, the
  published keys and the listen address are read at start only.
- A reload applies the whole file or nothing. The file passes the checks of a
  start, or the core keeps what it has and logs why. A file that changes the
  `server` member or the issuer is refused whole.
- A removed credential is refused from the next request, on open connections
  too. A request already authenticated may be answered with the grants it was
  authenticated with.
- A target keeps what it registered only while its scope names, its marks and
  the caller that may register it are the same, and that caller has lost no
  credential. Otherwise it holds nothing until the target registers again.
- The core logs each reload and each refusal of one, with the SHA-384 of the
  file that it read.

## Consequences

- A change of callers, grants or targets no longer stops the core.
- What the core holds can differ from the file on disk: until the signal, and
  after a refused reload. A restart applies the file on disk.
- The signal returns nothing. The operator learns from the log whether the
  reload was applied, which matters most when a credential is withdrawn.
- A change of the `server` member, of the issuer or of the content of a file
  that the member names takes a restart, as before.
- Tokens minted before a reload pass until they expire.
- A caller learns of a new grant only by asking again, since a reload closes no
  connection.
- A core run from a terminal reloads when the terminal closes, where it ended
  before.

## Alternatives considered

- Restarts only, as ADR 0003 has it: every added caller stops all minting.
- Watching the file: a half written file is read, and a change takes effect
  before the operator means it to.
- A call of the API that reloads: a new privilege and a new way into the core.
- Applying the rest of a file that changes the `server` member: what runs would
  be a state that no file describes.
- Dropping every registration at a reload: every target would be unavailable
  after adding one caller.
- Reading the certificates and keys again too: rotation gains, and is left for
  a decision of its own.
