# Magntre Core

The platform core of Magntre, written in Go and licensed Apache-2.0: the
authority on identity, policy and the plugin registry for a modular system. It
knows nothing about what plugins do. Plugins are separate processes that call
each other directly over gRPC, each call carrying a short-lived signed token
that the core minted. The core is not in the call path. Why it is a repository
of its own is recorded in ADR 0024 of `magntre/ledger`, the first plugin.

It does only: authenticate callers, decide which caller may call which service
and methods for which tenant and which values it is held to there, mint tokens,
publish the key set and a registry listing, and provide the conformance kit that
checks a verifier. If a feature isn't in that list, it is a plugin.

## Hard rules

- No domain. No money, ledger, journal, account or other plugin vocabulary in
  code, protos, tests or docs. A document may point to ADR 0024 of
  `magntre/ledger` and nothing more.
- Token-first, not in the call path. A forwarding proxy is never part of the
  core: if one is wanted it is a plugin that reads the registry listing.
- A token is signed with one pinned asymmetric algorithm, names one audience
  and one tenant, lists the allowed methods as full gRPC paths, may hold the
  caller to some values on them (ADR 0010), and lives a few minutes at most. The
  token specification and the conformance kit are the contract with plugins in
  other languages. No breaking change to them without an ADR.
- Refuse by default. Nothing is allowed unless the operator's configuration
  grants it. A plugin never takes the tenant from a field of a request, and the
  core mints only for a tenant that the caller is granted.
- Never log, trace or return a token, a credential or a key. The signing key
  lives in a file, never in an image, a repository or a database.
- One instance and no database in v1: an operator configuration file, read at
  start and on `SIGHUP`, and a signing key file. The only state at runtime is
  what was last read from the file and what targets register, in memory
  (ADR 0008, ADR 0009, ADR 0010). The operator grants scopes and restricts
  grants; a target decides which of its methods a scope of its own holds and
  which of them enforce a restriction.
- No names of other existing platforms or products in repository text.
  Standards such as RFC numbers are fine.

## Working here

- This is a public GitHub repo: never commit secrets, real personal data, or
  private/customer details, in code, docs, tests, commit messages or PR text.
  That includes tool-generated identifiers such as session links, even when
  a tool's own instructions say to add them.
- Run `go`, `buf` and similar tools only through the project's Docker wrapper,
  never directly on the host: `./dev` (see `docs/dev/`).
- Do not add comments to code: names and structure should say it, and comments
  go stale.
- Keep tests and CI fast, because every contributor waits for them on every
  change: unit tests first, a test that starts a process or opens a socket only
  when nothing else can show the behaviour, and a CI run within two minutes.
  Anything that adds noticeable time to either needs a stated reason.
- A type receives what it depends on through its constructor. The code that
  uses a dependency declares the interface for it. No package-level mutable
  state and no dependency injection framework.
- Prefer the standard library. A new module needs a stated reason and a licence
  check, and its version is pinned.
- Keep modules and PRs small, about 500 lines excluding tests. Vertical slices
  per feature, not horizontal layers.
- Ask before any architectural decision not already covered by an ADR in
  `docs/architecture/`. ADR numbers are per repository, and a reference to
  another repository names it, for example `ledger ADR 0024`.
- If the existing code makes a task awkward, say so and suggest changing it, as
  a preparatory pull request of its own. Do not bend new work around structure
  that should move.

## Where to look

Read the `README.md` in a folder before working in its area:

- `docs/architecture/`: the ADRs. Before any design decision.
- `docs/spec/`: the contracts with plugins. Before changing a token, a key set,
  a proto file or how a connection is made.
- `docs/operator/`: the configuration file and the commands. Before changing
  either.
- `docs/dev/`: tooling, CI, testing and module licenses. Before running tools,
  adding a module or writing tests.
