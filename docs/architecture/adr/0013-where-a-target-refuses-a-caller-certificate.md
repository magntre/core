# 0013: Where a target refuses a caller certificate

Status: accepted (2026-12-25)

## Context

[ADR 0012](0012-what-a-target-refuses-and-counts.md) has a target refuse a
caller certificate that fails in the handshake. A target is written in any
language, and some TLS libraries that verify a certificate which a caller need
not present give their answer only after the handshake.

## Decision

- A target refuses in the handshake where its TLS library allows it, as the
  core's TLS profile does.
- Otherwise it judges the certificate before it reads or acts on anything the
  caller sent, before a protocol session or a handler exists, and closes the
  connection.
- Either way it never goes on as if no certificate had been presented, refuses
  to resume the connection, and counts and logs the refusal.

## Consequences

- A caller of a target that judges after the handshake sees a closed connection
  where another would send a TLS alert, so it cannot tell from it that its
  certificate was the reason.
- No call is served on either kind of target.

## Alternatives considered

- Keep the handshake as the only place: targets could not be written where the
  library answers later.
- Require a certificate in the handshake: a caller that holds a secret has none.
