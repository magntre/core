# 0012: What a target refuses, and which fetches it counts

Status: accepted (2026-12-25), partly superseded by 0013 (where a target refuses a certificate)

## Context

The token specification left a verifier in another language to guess three
things. It did not say what a target does with a caller certificate that is
presented and fails, which the core's TLS profile refuses in the handshake. It
did not say which certificates that profile takes as a caller's. And it allowed
a fetch for an unknown `kid` once in 30 seconds without saying which fetches
count.

## Decision

- A target refuses the connection in the handshake when the certificate
  presented does not verify, is outside its dates or breaks the TLS rules. It
  never goes on as if none had been presented.
- A caller certificate is not a CA certificate, and its extended key usage is
  client authentication and no other.
- Only a fetch made for an unknown `kid` counts toward one in 30 seconds. The
  scheduled fetches and the retries do not, and a call that joins a fetch in
  progress starts none.

## Consequences

- A token without `cnf` does not pass on a connection whose certificate failed,
  although it would on one with no certificate.
- After a key is replaced at once, a verifier that has just fetched for an
  unknown `kid` refuses tokens of the new key for up to 30 seconds.
- The test vectors cannot show what happens on a connection, so the
  specification lists, under Conformance, checks to make against a running
  target.

## Alternatives considered

- Ignore a certificate that fails: a caller could not tell a broken
  certificate from a working one until it sent a bound token.
- Count every fetch: a scheduled fetch made just before a rotation would block
  the one that the new key needs.
- Allow a second fetch after a key was removed: a verifier cannot know that one
  was, and anyone can send an unknown `kid`.
