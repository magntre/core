# Architecture Decision Records

One ADR per architectural decision, so decisions are not relitigated. An
ADR is immutable once accepted: to change a decision, write a new ADR that
supersedes it and update the old one's status line.

ADR numbers are per repository. A reference to another repository's ADR names
the repository, for example `ledger ADR 0024`.

## Format

File name: `NNNN-short-title.md`, numbered in order.

```
# NNNN: Title

Status: proposed | accepted (date) | accepted (date), partly superseded by NNNN (what), repeated for each | superseded by NNNN

## Context
## Decision
## Consequences
## Alternatives considered
```

## Index

- [0001](0001-the-core-is-written-in-go.md): The core is written in Go
- [0002](0002-tokens-and-tls-target-cnsa-2-0.md): Tokens and TLS target CNSA 2.0
- [0003](0003-callers-the-core-api-and-configuration.md): Callers, the core's API and the operator's configuration
- [0004](0004-the-core-serves-before-every-handshake-completes.md): The core serves before every library can complete a handshake with it
- [0005](0005-a-key-set-with-no-usable-key-is-a-failed-fetch.md): A key set with no usable key is a failed fetch
- [0006](0006-the-core-does-not-run-in-fips-140-3-mode.md): The core does not run in Go's FIPS 140-3 mode
- [0007](0007-the-core-is-shipped-as-source.md): The core is shipped as source, and whoever runs it builds its image
- [0008](0008-targets-register-what-their-scopes-hold.md): Targets register what their scopes hold
- [0009](0009-the-configuration-is-read-again-on-a-signal.md): The configuration is read again on a signal
- [0010](0010-grants-can-hold-a-caller-to-some-values.md): Grants can hold a caller to some values
- [0011](0011-what-a-verifier-reads-as-json.md): What a verifier reads as JSON
- [0012](0012-what-a-target-refuses-and-counts.md): What a target refuses, and which fetches it counts
- [0013](0013-where-a-target-refuses-a-caller-certificate.md): Where a target refuses a caller certificate
