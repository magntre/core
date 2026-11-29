# Development tooling

Tools run in containers, never directly on the host. Use `./dev`:

    ./dev dotnet build
    ./dev dotnet test
    ./dev buf lint

`./dev <tool> [args...]` runs the `dotnet` or `buf` service from `compose.yaml`
with `docker compose run --rm`. Arguments and the exit code pass through
unchanged. Requirements: Docker with the Compose plugin.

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
