# Development tooling

Tools run in containers, never directly on the host. Use `./dev`:

    ./dev dotnet restore --locked-mode
    ./dev dotnet build --no-restore
    ./dev dotnet-db test --solution Magntre.Core.slnx --no-restore
    ./dev buf lint
    ./dev dotnet tool restore
    ./dev dotnet ef migrations add <Name> --project src/Magntre.Core.Persistence --output-dir Migrations

The tests run in Microsoft.Testing.Platform mode (set in `global.json`, see
ADR 0002). `--locked-mode` makes restore fail when `packages.lock.json` is out
of date. A test run that finds no tests fails. Package licenses are recorded in
[licenses.md](licenses.md).

`./dev <tool> [args...]` runs the `dotnet`, `dotnet-db` or `buf` service from
`compose.yaml` with `docker compose run --rm`. Arguments and the exit code pass through
unchanged. Requirements: Docker with the Compose plugin.

`./dev buf lint` fails while the repository has no `.proto` files, so it is not
part of CI yet.

## CI

`.github/workflows/ci.yml` runs on every pull request and on every push to
`main`: locked restore, build and test, all through `./dev`, so CI uses the
same container image tags as a local run. The tags are not pinned by digest, so
a new upstream build can make CI and a local run differ. The workflow has
read-only permissions and no secrets, and `actions/checkout` is pinned to a
commit in `ci.yml`. Change that pin deliberately.

The job is named `build`. Requiring it before a pull request can merge is a
branch protection setting in GitHub, not part of this repository. Every run
downloads the NuGet packages and the container images again, so runs are slower
than local ones.

## Database tests

Tests are unit tests wherever that is possible. A test that connects to Postgres
is the last resort, for what no other test can show: row-level security,
triggers, grants, constraints and the catalog. Logic that can be reached without
a connection gets a unit test, even when the database also enforces it.

Tests that need Postgres run with `./dev dotnet-db`, which is the `dotnet`
service plus a `postgres` service (Postgres 19) from `compose.yaml`. The tool
waits until Postgres is healthy, so the first run is slower and later runs are
not. Restore, build and the other commands use plain `./dev dotnet` and never
start Postgres.

- The test database is for development only. It has no password (`trust`
  authentication), no published port and no persistent data: the data directory
  is in memory, so stopping it throws everything away. Only `postgres` and
  `dotnet-db` are on its network (`db`), which has no route to the internet, and
  a service added later must not join it unless it is a test tool.
- `docker compose run` leaves Postgres running when the command ends. Stop it
  with `docker compose -f compose.yaml down`.
- The connection string reaches the tests in `MAGNTRE_TEST_DATABASE`, set by
  the `dotnet-db` service. A database test fails, never skips, when it is
  missing, so a run without a database cannot pass.
- The image creates `postgres` as a superuser, and a superuser ignores
  row-level security. A test of tenant isolation or of a role's rights connects
  as the server role and never as `postgres`, except the one test that shows the
  query filter alone (ADR 0005), which needs a connection that row-level
  security does not apply to and asserts that the connection is a superuser.
- Test classes run in parallel (ADR 0002), so a class that writes uses its own
  throwaway database, with a unique name, and never shares one. `TestCluster`
  (an assembly fixture) creates the roles `magntre_migrator` and
  `magntre_server` if they are missing, makes one template database owned by
  the migration role, and builds the schema in it once with EF's `Migrate`,
  connected as that role. Each test class then clones the template
  (`ClonedDatabase`), which takes milliseconds, and drops its clone at the end.
  The two roles are what ADR 0007 names, but these test roles are created here
  and are not the operator's setup. A test never changes them; a test that needs
  a role the shared ones are not creates its own throwaway role.
- The whole CI run is meant to finish within two minutes, so a database test
  must be cheap to set up.

## Migrations

Each pull request that changes the model adds a migration (ADR 0007, still proposed until the schema lock lands). They are
scaffolded with the `dotnet-ef` tool pinned in `.config/dotnet-tools.json`,
which runs only through `./dev`: run `./dev dotnet tool restore` once (each `./dev` run is a fresh container, so
the `dotnet-home` volume keeps the tool restore between runs), then `ef migrations add`. The tool's
version matches the `Microsoft.EntityFrameworkCore.Design` package, which is
design-time only and never reaches the server.

- The `dotnet-ef` tool is a development tool. Its own packages are outside the
  lock files and NuGet audit, and it never runs in CI or in the server.
- Edit the scaffolded migration by hand to add what EF cannot model (policies,
  functions, grants), and remove its `Down` method: there is no schema downgrade
  (ADR 0007).
- Generated migration class names contain underscores, so `CA1707` is off for
  files under `Migrations/` only, in `.editorconfig`. Everything else in them is
  still analysed.
- `ModelTests` fails when the model has a change that no migration covers, and
  `SchemaCatalogTests` checks the database the migrations build: forced
  row-level security and a tenant policy on every table, no `SECURITY DEFINER`
  function, the server role's exact privileges, and that it owns nothing and is a
  member of no other role. A new table is covered by these without a new test; a
  new privilege for the server role is a deliberate change to the allow-list in
  `ServerRole_HasExactlyTheAllowedTablePrivileges`.
- EF skips the transaction for a `SaveChanges` that runs a single statement, and
  then no tenant is set and the database raises. Persistence code always opens
  its own transaction, as `LedgerStore` does.

## Build policy

Set in `Directory.Build.props` and `.editorconfig`, for every project:

- Warnings are errors, including the .NET analyzers at `latest-recommended` and
  the code style rules in `.editorconfig` (`EnforceCodeStyleInBuild`).
- Integer arithmetic in this repository's own code is checked: overflow throws
  instead of wrapping. This matters for money kept as `long` minor units.
  Framework code keeps its own behaviour.
- NuGet audit checks every package, transitive ones included, against the known
  vulnerability list at restore, so a vulnerable version fails the build. It
  needs network access to nuget.org.
- Test projects may use underscores in test names (CA1707 is off under `tests/`).
- Calls to `CurrencyCode.Parse(string)` and `CurrencyCode.TryParse(string, out
  CurrencyCode)` are exempt from CA1305, because the type ignores the culture.
  Both are named in `.editorconfig`; no other member is exempt.
- `BuildPolicyTests` fails if the shared overflow setting in
  `Directory.Build.props` is removed or turned off. A project can still override
  it for itself, so `MoneyTests` checks that adding past the largest amount
  throws.
- `DomainDependencyTests` fails if `Magntre.Core` depends on any NuGet package
  or any other project, read from its lock file so that an unused reference is
  caught too (ADR 0005: the domain stays free of database libraries). A
  legitimate exception means changing the test, in review.
- `NoFloatingPointTests` fails if any type in `Magntre.Core` or
  `Magntre.Core.Persistence`, public or not, has
  `float`, `double`, `decimal`, `Half` or `NFloat` in a field, property, method
  return or parameter, in a base type or in an implemented interface, including
  inside generic, array and by-reference types. It does not see method bodies,
  so review still covers those. A legitimate exception means changing the
  test, in review.

## Things to know

- **Paths are relative to the repository root.** The container always starts in
  `/work`, which is the repo root, whatever directory `./dev` is run from.
- **`./dev`, `compose.yaml`, `.git`, `.claude` and `.review` are read-only
  inside the containers** (`./dev` creates the last two if they are missing).
  The host runs or trusts them, so code that runs in a container should not be
  able to change them. `./dev` also names the compose file explicitly, so a
  `compose.override.yaml` is never loaded, and it rejects a first argument that
  starts with `-`, so options of `docker compose run` cannot be passed in. This
  is hardening, not a sandbox:
  build code can still write other files that the host later runs, such as
  `Directory.Build.props`, `NuGet.config` or IDE task files. Only build code
  you trust.
- **The containers run as root.** On macOS, files they create in the repo still
  belong to your user. On Linux they would belong to root; mapping the user is
  deferred until that is a real problem. If root-owned `bin/` or `obj/` folders
  get in the way, remove them with `sudo`, and that is the signal to add the
  mapping.
- **Concurrent runs share `obj/`, `bin/` and the NuGet cache**, exactly as two
  `dotnet` commands on the host would. Do not run two builds of the same
  project at once.
- **The NuGet cache** lives in the `nuget-cache` volume. Reset it with
  `docker compose -f compose.yaml down --volumes`.
- **Image tags are not pinned by digest** (`sdk:11.0`, `buf:1.75`,
  `postgres:19.0`).
