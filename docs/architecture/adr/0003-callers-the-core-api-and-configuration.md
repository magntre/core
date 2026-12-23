# 0003: Callers, the core's API and the operator's configuration

Status: accepted (2026-12-23), partly superseded by 0008 (a target's methods come from its registration, grants name scopes, and the marks count within a target), partly superseded by 0009 (the file is read again on a signal)

## Context

ADR 0024 of `magntre/ledger` has a caller authenticate to the core before it
gets a token, has the core refuse by default, and keeps callers and grants in
the operator's configuration, without a database. It leaves to this repository
how a caller authenticates, how it asks for a token and how the operator writes
the policy. Part of that policy is that some methods go only to a caller with a
certificate, and that some are never held by one caller together. ADR 0002 has
the core target CNSA 2.0, so the thumbprints and digests here are SHA-384.

## Decision

### Callers

- A caller authenticates with a certificate or with a secret, and is configured
  with one kind only.
- A certificate caller is listed by the SHA-384 thumbprint of its certificate.
  Several may be listed, to replace a certificate. The chain is also verified
  against the CA of caller certificates. A certificate outside its validity
  dates is refused on every request, not only in the handshake.
- A secret is 32 random bytes written as 43 base64url characters and sent as
  `authorization: Secret <secret>`. The configuration holds the SHA-384 of
  those 43 characters. Several may be listed.
- A request that presents both a certificate and a secret is refused. A
  certificate that is not listed is refused: there is no fall back to a secret.
- A credential is withdrawn by removing it from the configuration and
  restarting the core. This is not the certificate revocation that ADR 0002
  waits for.

### API

- The core's API is gRPC, in the package `magntre.platform.v1`:
  `TokenService/Mint`, `KeyService/GetKeys`, which needs no authentication, and
  `RegistryService/List`. Plugins already speak gRPC over post-quantum TLS, so
  there is one stack. It needs the gRPC and protocol buffer modules.
- `Mint` takes the caller's name from its authentication, never from the
  request. The caller names a target, a tenant and methods, and every method
  must be granted for that target and tenant. It returns the token and when it
  expires.
- A refusal is `UNAUTHENTICATED` for the credential, `PERMISSION_DENIED` for
  anything not granted, without saying which part, and `INVALID_ARGUMENT` for a
  request that is malformed or would make too large a token. The core logs the
  exact reason. The named reasons of ADR 0002 are a verifier's.
- `List` returns only what the caller is granted: each target's name and
  address, with the tenants and methods.
- A token gets the longest lifetime that the token specification allows. There
  is no setting.

### Configuration

- One JSON file, read at start. A change takes a restart. A member that is
  unknown or repeated makes the file invalid, and so do two targets or two
  callers with one name and a thumbprint or digest listed twice.
- It lists the targets with their methods, and the callers with their grants.
  It holds thumbprints and digests, never a secret.
- Nothing is allowed that it does not list. There are no wildcards.
- A target can mark methods as for certificate callers only, and two lists of
  methods that no caller may hold both of, counting all its grants and tenants.
  The core does not start with a file that breaks a mark.
- The core refuses a file that its group or others can write.
- An error names the place in the file and never repeats a value from it.

### OAuth 2.1

The core follows the security practice of OAuth 2.1
(draft-ietf-oauth-v2-1) where a gRPC API allows it, and is not an OAuth 2.1
authorization server or resource server: that draft covers HTTP only. A new
choice about authentication or tokens starts from what OAuth 2.1 does, and says
why when it differs.

It is followed in this: a token is for one target, grants no more than was
asked and allowed, lives minutes and is bound to the caller's certificate where
there is one, and a request uses one way of authenticating.

It is departed from in this:

- There is no HTTP token endpoint, and no OAuth requests, responses or error
  codes.
- A secret is sent with its own scheme, `Secret`, and no client identifier.
- A token names the certificate by its SHA-384 thumbprint, in a member that the
  token specification defines, not the SHA-256 member of RFC 8705.
- A verifier takes the word `Bearer` only as spelled.
- Guessing a secret is not rate limited. It rests on the secret being random,
  which the core cannot check.

## Consequences

- A caller needs a gRPC library. OAuth client libraries do not work against the
  core.
- An HTTP token endpoint can be added later over the same callers and grants.
  It would take a new ADR.
- Every change of a caller or a grant restarts the one instance, and no token
  is minted while it is down. Callers keep the tokens they hold, at most 300
  seconds with a certificate and 60 without.
- A leaked certificate or secret works until it is removed from the file, and
  the tokens got with it work until they expire.
- Whoever can write the file can grant anything.
- The marks catch a caller that is granted too much, not two callers whose
  credentials were given to one process.
- How to authenticate and call `Mint` is added to `docs/spec/` with the proto
  files.

## Alternatives considered

- An OAuth 2.1 token endpoint over HTTP: a second listener with its own
  requests and errors, and OAuth libraries would still need the TLS of
  ADR 0002.
- Identifying a certificate caller by a name inside its certificate: renewal
  would need no change to the file, but without revocation a leaked certificate
  would work until it expires.
- Naming certificate files in the configuration: more files to distribute.
- A password hash for secrets: a random value of 256 bits does not need one.
- Leaving methods that must be kept apart to the operator: a verifier sees one
  token at a time and cannot catch it.
- Reloading the file without a restart: state that changes at runtime.
- Targets without a list of methods: a misspelt grant would go unnoticed.
