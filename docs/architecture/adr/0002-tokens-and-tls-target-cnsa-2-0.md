# 0002: Tokens and TLS target CNSA 2.0

Status: accepted (2026-12-22), partly superseded by 0004 (the server waiting for a Go release that completes every handshake)

## Context

ADR 0024 of `magntre/ledger` has plugins call each other directly, each call
carrying a short-lived token that the core signed. It leaves the algorithm, the
claims, the lifetimes, key publication and the rules of a connection to this
repository. Forged tokens would cross every tenant boundary, so the signature
has to hold against a quantum computer. SDKs are planned for many languages,
so the format has to be one that they can implement.

## Decision

- The core targets CNSA 2.0: ML-DSA-87 for tokens and certificates (FIPS 204,
  RFC 9964), ML-KEM-1024 alone for key exchange, AES-256-GCM and SHA-384. There
  is no setting for anything weaker and no classical fallback.
- The algorithms are required from the first code, not later. The project does not claim CNSA 2.0
  compliance until Go offers a TLS profile for it that the core uses, and
  certificates can be revoked.
- Go is kept. Until it has such a profile, the core narrows the internal list of
  TLS 1.3 cipher suites of `crypto/tls` to AES-256, and a handshake test fails
  when another suite is negotiated. The package that does this is importable,
  for Go plugins.
- A token names one audience and one tenant and lists methods. It lives at most
  300 seconds when bound to the caller's certificate and 60 seconds when not.
- Verifiers fetch the public keys from the core and stop using a set older than
  10 minutes. With the core down that long every honest token has expired, so
  the limit costs nothing and bounds how long a withdrawn key is trusted.
- A refusal carries a named reason, so that a caller knows whether a new token
  can help.
- The details are in `docs/spec/token.md`, which is the contract with plugins.

## Consequences

- A token is up to 8 KB, most of it the signature, and goes with every call. It
  has room for 16 methods.
- The AES-256 override is not supported by Go. A release can remove it, which
  breaks the build, or stop using it, which the handshake test catches.
- Go cannot limit the signature algorithms it offers. A certificate of another
  algorithm is refused by the check of the chain.
- A caller and a target need libraries with ML-KEM-1024 and ML-DSA-87 in TLS.
  Where a language's gRPC library lacks them, its SDK waits.
- Some TLS libraries accept weaker groups, suites or certificates unless
  configured not to, so each SDK configures its own and tests that they are
  refused.
- Go 1.27.5 cannot complete these handshakes with some other TLS libraries
  (golang/go issue 84037). The server waits for a release that can, taken up as
  ADR 0001 says.
- A token can be replayed within its life by whoever can present it. Binding to
  a certificate limits that for every caller that has one.
- After the signing key is removed from the core, a verifier can trust it for
  up to 10 minutes.
- There is no certificate revocation yet, which compliance needs.
- No validated cryptographic module is used or required.
- If Go has no CNSA 2.0 profile by release 1.29, the choice of language is
  looked at again.

## Alternatives considered

- ML-DSA-65 with X25519MLKEM768: smaller tokens and wider support, but below
  CNSA 2.0.
- A choice between 65 and 87 for the operator: two sets to test and a weaker
  one to fall back to.
- A hybrid key exchange with ML-KEM-1024: keeps a classical exchange should
  ML-KEM fail, but the CNSA 2.0 profile does not allow it.
- Another language whose TLS library restricts every algorithm through
  supported settings: its server would need its own TLS wiring, or part of the
  restriction would live in a configuration file of the host.
- SLH-DSA: much larger signatures, and not part of CNSA 2.0.
- A classical signature (ECDSA, Ed25519, RSA): forgeable by a quantum computer.
