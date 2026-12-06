# Development tooling

Tools run in containers, never directly on the host. Use `./dev`:

    ./dev dotnet restore --locked-mode
    ./dev dotnet build --no-restore
    ./dev dotnet test --solution Magntre.Core.slnx --no-restore
    ./dev buf lint

The tests run in Microsoft.Testing.Platform mode (set in `global.json`, see
ADR 0002). `--locked-mode` makes restore fail when `packages.lock.json` is out
of date. A test run that finds no tests fails. Package licenses are recorded in
[licenses.md](licenses.md).

`./dev <tool> [args...]` runs the `dotnet` or `buf` service from `compose.yaml`
with `docker compose run --rm`. Arguments and the exit code pass through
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
- `NoFloatingPointTests` fails if any type in `Magntre.Core`, public or not, has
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
- **Image tags are not pinned by digest** (`sdk:11.0`, `buf:1.75`).
