# Magntre Core

[![CI](https://github.com/magntre/core/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/magntre/core/actions/workflows/ci.yml)
[![CodeQL](https://github.com/magntre/core/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/magntre/core/actions/workflows/github-code-scanning/codeql)
[![Vulnerabilities](https://github.com/magntre/core/actions/workflows/vuln.yml/badge.svg?branch=main)](https://github.com/magntre/core/actions/workflows/vuln.yml)
[![License](https://img.shields.io/github/license/magntre/core)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/magntre/core)](go.mod)

The platform core of Magntre, written in Go: the authority on identity, policy
and the plugin registry for a modular system. Plugins are separate processes
that call each other directly over gRPC. Each call carries a short-lived signed
token that the core minted, and the core is not in the call path. It knows
nothing about what plugins do.

> [!IMPORTANT]
> **Early development, not ready for use.** There is no release, no published
> image and no certificate revocation. The core serves its whole API, but some
> TLS libraries cannot send it a client certificate until it moves to a later Go
> release ([ADR 0004](docs/architecture/adr/0004-the-core-serves-before-every-handshake-completes.md)).

## Features

- **Refuses by default.** Nothing is allowed unless the operator's
  configuration file grants it.
- **Short-lived tokens.** A token names one audience and one tenant and lists
  the gRPC methods it allows. It lives at most 300 seconds when bound to the
  caller's certificate, and 60 seconds when not.
- **Quantum-resistant from the start.** Tokens are signed with ML-DSA-87. The
  core's connections are TLS 1.3 with ML-KEM-1024, AES-256-GCM and ML-DSA-87
  certificates, with no setting for anything weaker, and the specification
  requires the same between plugins.
- **Scopes that plugins define.** The operator grants scopes by name, and each
  plugin registers which of its methods a scope holds.
- **Restricted grants.** A grant can hold a caller to some values, which the
  token carries and the called plugin checks.
- **Reload without a restart.** Callers, grants and targets are read again on a
  signal.
- **Little to run.** One process and no database. It needs a configuration
  file, a signing key and TLS certificates.
- **A written contract.** The [token specification](docs/spec/token.md) and its
  [test vectors](docs/spec/vectors/README.md) let a verifier be written in any
  language.

The project targets CNSA 2.0 and does not claim compliance
([ADR 0002](docs/architecture/adr/0002-tokens-and-tls-target-cnsa-2-0.md)).

## How it fits together

```mermaid
flowchart LR
    operator[Operator] -- configuration file --> core[Core]
    caller[Calling plugin] -- gets a token --> core
    target[Called plugin] -- registers its scopes, reads the public keys --> core
    caller -- gRPC call with the token --> target
```

The core is a repository of its own, apart from its plugins, as ADR 0024 of
`magntre/ledger` records.

## Getting started

You need Git and Docker with the Compose plugin. Nothing else is installed on
your machine: every tool runs in a container through `./dev`.

```sh
git clone https://github.com/magntre/core.git
cd core
./dev check
```

`./dev check` checks the format, the proto files and the generated code, then
builds and tests.

## Running it

No image is published. Build one from a commit:

```sh
docker build -t magntre-core https://github.com/magntre/core.git#<commit>
```

[Operating the core](docs/operator/README.md) covers the configuration file, the
keys and certificates, the commands and how to run the container. There is an
[example configuration](docs/operator/example.json).

## Writing a plugin

Plugins are built against the [specifications](docs/spec/README.md). For Go,
this module has:

| Package | What it gives |
| --- | --- |
| [`token`](token) | A verifier for the core's tokens. The plugin fetches the key set |
| [`gen/magntre/platform/v1`](gen/magntre/platform/v1) | The generated client of the core API |
| [`tlsprofile`](tlsprofile/README.md) | The TLS rules for a server |

There are no SDKs for other languages yet.

## Documentation

| Topic | Where |
| --- | --- |
| The Magntre documentation site | [magntre.github.io](https://magntre.github.io/) |
| Running and operating the core | [docs/operator/](docs/operator/README.md) |
| The contracts with plugins | [docs/spec/](docs/spec/README.md) |
| Architecture decisions | [docs/architecture/adr/](docs/architecture/adr/README.md) |
| Development, testing and CI | [docs/dev/](docs/dev/README.md) |
| Dependencies and their licenses | [docs/dev/licenses.md](docs/dev/licenses.md) |

## Repository layout

| Path | Contents |
| --- | --- |
| `cmd/magntre-core` | The executable: `serve`, `check`, `reload` and helpers |
| `internal` | Policy, registry, minting and the server |
| `proto` | The core's gRPC contract |
| `gen` | The Go code made from `proto` |
| `token` | The token format: signing, verification and the key set |
| `tlsprofile` | The platform's TLS rules in Go |
| `docs` | Specifications, decisions and guides |

## Contributing

Bug reports and questions are welcome as
[issues](https://github.com/magntre/core/issues).
[CONTRIBUTING.md](CONTRIBUTING.md) says how to propose and make a change.

## Security

Please do not report a vulnerability in a public issue. [SECURITY.md](SECURITY.md)
says how to report one privately.

## License

[Apache License 2.0](LICENSE).
