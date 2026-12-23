# 0004: The core serves before every library can complete a handshake with it

Status: accepted (2026-12-23)

## Context

ADR 0002 has the server wait for a Go release that completes the TLS handshakes
with every library, because Go 1.27.5 cannot with some (golang/go issue 84037).
A fix is expected in Go 1.27.6, which has no release date. Until the core
serves, nothing can be built or tried against a running core.

The fault is in one part of the handshake. Go 1.27.5 leaves ML-DSA out of the
certificate signature algorithms that it says it accepts. A library that heeds
this list sends no ML-DSA certificate to a Go server, and offers none to a Go
client.

Tried with a stock Go 1.27.5 server, an ML-DSA-87 server certificate,
ML-KEM-1024 and AES-256, and the client of one such library:

- without a client certificate the handshake completes;
- with one configured, the client sends none and reports nothing;
- in the other direction, a Go client cannot connect to that library's server.

## Decision

- The core serves on Go 1.27.5. It moves to the first release that completes
  these handshakes as ADR 0001 says. No patched toolchain is used.
- The TLS rules of the token specification do not change. Nothing weaker is
  accepted to reach a library that the fault affects.

## Consequences

- Until then a caller whose library drops its certificate can authenticate only
  with a secret. Its tokens are not bound to a certificate, live at most 60
  seconds and cannot list a method marked for certificate callers.
- Such a caller that is configured with a certificate is refused as one that
  presents no credential. The specification of the core's API says so while it
  holds.
- Fetching the key set needs no client certificate, so a verifier built on such
  a library can fetch it.
- A Go program cannot call a server built on such a library, so a conformance
  check written in Go cannot reach such a verifier yet.
- The move to a fixed release changes no contract: callers with certificates
  start to work. An operator then moves a caller that was given a secret for
  this reason back to a certificate.

## Alternatives considered

- Waiting for the release, as ADR 0002 has it: no date, and every caller and
  verifier waits, those that the fault does not affect included.
- A patched toolchain: not what was released, against the one pinned image of
  ADR 0001.
