# Contributing

Thank you for your interest in the Magntre core. It is in
[early development](README.md), so much is still moving. Everyone taking part
follows the [code of conduct](CODE_OF_CONDUCT.md).

## Before you start

- Bug reports and questions are welcome as
  [issues](https://github.com/magntre/core/issues).
- Open an issue before starting a large change.
- Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes.
- Check that the change belongs here. The core authenticates callers, decides
  which caller may call which service and methods for which tenant and which
  values it is held to there, mints tokens, publishes the key set and a registry
  listing, and provides what checks a verifier. It stays out of the call path.
  Anything else is a plugin.

## Development

You need Git and Docker with the Compose plugin. Every tool runs in a container
through `./dev`, and `./dev check` is what the CI build runs.
[docs/dev/](docs/dev/README.md) covers the commands, generated code, pins and
testing.

## Rules for code

- No plugin's domain: the core knows nothing about what plugins do, in code,
  proto files, tests or docs.
- Refuse by default, and never take a tenant from a field of a plugin's request.
- Never log, trace or return a token, a credential or a key.
- No comments in code: names and structure should say it.
- A type receives what it depends on through its constructor, and the code that
  uses a dependency declares the interface for it. No package-level mutable
  state and no dependency injection framework.
- Write a unit test where one can show the behaviour, and a test that starts a
  process or opens a socket only where nothing else can. A CI run is meant to
  finish within two minutes.
- Prefer the standard library. A new module needs a stated reason and a
  [license check](docs/dev/licenses.md), and its version is pinned.
- No breaking change to the [token specification](docs/spec/token.md), the proto
  files or the test vectors without an ADR.
- No names of other existing platforms or products in repository text. Standards
  such as RFC numbers are fine.

## Pull requests

- Keep them small, about 500 lines without tests, one change at a time.
- Agree a new architectural decision first, and record it as an
  [ADR](docs/architecture/adr/README.md).
- If existing code makes your change awkward, change that first, in a pull
  request of its own.
- Sign off each commit with `git commit -s`, which certifies the
  [Developer Certificate of Origin](https://developercertificate.org/).
- Never include secrets, real personal data or private details, in code, tests,
  commit messages or the pull request text.
- CI must pass.

Contributions are licensed under the [Apache License 2.0](LICENSE), as section 5
of the license describes.
