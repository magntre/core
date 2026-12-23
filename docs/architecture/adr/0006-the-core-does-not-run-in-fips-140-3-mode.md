# 0006: The core does not run in Go's FIPS 140-3 mode

Status: accepted (2026-12-23)

## Context

ADR 0002 has the core keep TLS 1.3 to AES-256 by narrowing the list of cipher
suites in `crypto/tls`. In Go's FIPS 140-3 mode, `crypto/tls` takes its suites
from another list, with AES-128 first, and that list cannot be narrowed the
same way: the linker refuses the link to it.

The TLS rules of the core still refuse a connection on AES-128. In that mode
the core would therefore refuse every caller that offers AES-128 as well as
AES-256, although the token specification only forbids using it. A Go caller
in the same mode offers both. Such a caller sees only a failed handshake.

## Decision

- The core does not serve in FIPS 140-3 mode, and `check` fails in it.
- The core looks at this again when a Go release can keep TLS 1.3 to AES-256 in
  FIPS mode, for example with a CNSA 2.0 profile (golang/go issues 79043 and
  79406). A later ADR then replaces this one.

## Consequences

- An operator who requires that mode cannot run the core.
- ADR 0002 stands: no validated cryptographic module is used or required.
- A Go plugin in that mode is not helped by the importable TLS package: its
  client offers AES-128, and a server that it makes with the package refuses a
  caller that does.

## Alternatives considered

- Run and document it: an operator would meet refused handshakes from some
  callers and not from others.
- Warn at start and run: the same, with one line in a log.
- Narrow the FIPS list as the others are: it does not link.
