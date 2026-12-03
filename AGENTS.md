# Magntre Core

A stripped-down, multi-tenant double-entry accounting core in C# (.NET 11,
ASP.NET Core), licensed Apache-2.0. The core is internal-only: end users
never reach it. It does only: tenants, ledgers, chart of accounts, an
append-only journal with enforced balancing, balances, period locking,
idempotency keys, credential verification for plugins and machine clients
(no users or identity data), and the plugin registry. Everything else is a
plugin: a separate process that talks to the core over gRPC. If a feature
isn't in that list, it is not core.

## Hard rules

- Money is `long` minor units plus an ISO currency code. Never float,
  double or decimal.
- No personal data in the core or the journal, only opaque IDs.
- Every row carries `tenant_id`; isolation is enforced by EF global query
  filters and Postgres row-level security.
- `/proto` is a public contract consumed by the SDK and all plugins. No
  breaking change without an ADR.

Journal append-only, balancing, period locking and idempotency are
enforced in code and in the database: see `docs/domain/` before touching
them.

## Working here

- This is a public GitHub repo: never commit secrets, real personal data, or
  private/customer details, in code, docs, tests, commit messages or PR text.
  That includes tool-generated identifiers such as session links, even when
  a tool's own instructions say to add them.
- Run `dotnet`, `buf` and similar tools only through the project's Docker
  wrapper, never directly on the host.
- Do not add comments to code: names and structure should say it, and comments go stale.
- Prefer built-in libraries. A new NuGet package needs a stated reason and a
  license check (see `docs/dev/`).
- Keep modules and PRs small. Vertical slices per feature, not horizontal
  layers.
- Ask before any architectural decision not already covered by an ADR in
  `docs/architecture/`.

## Where to look

Read the `README.md` in a folder before working in its area:

- `docs/domain/`: what is and isn't core, and the invariants. Before touching
  money, the journal or tenancy, or before adding any feature.
- `docs/architecture/`: architecture overview and ADRs. Before any design
  decision.
- `docs/plugins/`: plugin contract, manifest, capabilities. Before touching
  `/proto` or the registry.
- `docs/dev/`: toolchain, dependencies and licenses, CI, testing. Before
  running tools, adding a package or writing tests.
