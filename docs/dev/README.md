# Development tooling

Tools run in containers, never directly on the host. Requirements: Docker with
the Compose plugin.

    ./dev check            format, proto files, generated code, modules, vet, build and tests
    ./dev go test ./...    any go command
    ./dev buf generate     any buf command

`./dev <tool> [args...]` runs the `go`, `check` or `buf` service from
`compose.yaml`, building its image first when a pin has changed. The repository
is mounted read-write at `/work`, except `.git`, `.github`, `compose.yaml`,
`dev`, `Dockerfile`, `.dockerignore`, `scripts/image.sh`, `.claude` and
`.review`, which are read-only because the host runs or trusts them. `./dev` reads no `.env` file, so that code in a container
cannot write one that chooses what the next run mounts.

## Generated code

The API is in `proto/`, and the Go code made from it is committed in `gen/`, so
that a Go plugin can import it and `go build` needs no `buf`. Nothing in `gen/`
is edited by hand. After a change to a `.proto` file:

    ./dev buf format -w
    ./dev buf generate

`./dev check` fails on a lint or format finding, and when `gen/` differs from
what the proto files make. The generators are `tool` lines of `go.mod`.

## Breaking changes

`./dev check` compares the proto files with those of `origin/main` and fails on
a change that would break code already built from them. It reads `origin/main`
as your clone last fetched it, so run `git fetch` when a finding looks wrong,
and rebase if `main` has moved. It needs a clone, not a linked worktree.

A break needs an ADR (see [the specifications](../spec/README.md)). The pull
request that brings the ADR also names the rule and the file under
`breaking.ignore_only` in `buf.yaml`, and the next one removes them.

## Pins

`Dockerfile` is the only source of the Go toolchain and of `buf`: each image is
on a `FROM` line, pinned by tag and digest, and `GOTOOLCHAIN=local` stops Go
from downloading another toolchain. To move to a new Go release, change the tag,
the digest and the `go` line of `go.mod` in one pull request. `./dev check`
fails when the `go` line, the image tag and the image's Go name different
releases, or when `Dockerfile` differs from what `scripts/check.sh` expects in
more than a tag and a digest, so that a change to what a stage holds is made in
both. It cannot tell whether a digest is the right one for its tag, so a
reviewer checks that. A Go security release is taken up promptly. At every move, look at whether the release lets
[ADR 0006](../architecture/adr/0006-the-core-does-not-run-in-fips-140-3-mode.md)
be replaced. The containers ignore any `go.work` file, so the modules that are
built are those of `go.mod`.

## Image

The same `Dockerfile` builds an image of the core
([ADR 0007](../architecture/adr/0007-the-core-is-shipped-as-source.md)): its
last stage holds the binary and the license and nothing from another image.

    sh scripts/image.sh

builds it, runs it with keys made for the run, completes one TLS handshake with
ML-KEM-1024 and AES-256, runs `reload` in it and waits for the core to apply the
file, and stops it. It runs on the host, as `./dev` does, because it drives
Docker.

## Published pages

The documentation site publishes `docs/operator`, under the rules in
`docs/page-contract.md` of `magntre/magntre.github.io`, and builds nothing while
a page breaks them. A test in `internal/operatordocs` checks the folder against
those rules, but not all of them: it lets a link lead to a directory or to an
image outside the folder, and does not look for email addresses or home
directory paths.

## Dependency updates

Dependabot proposes new versions of modules, images and CI actions
(`.github/dependabot.yml`). Some of its pull requests fail `./dev check` until
they are completed by hand: a module update until its row in
[licenses.md](licenses.md) is edited, after reading the license at the new
version, an update of a generator until `gen/` is made again, and a Go image
update until the `go` line of `go.mod` is edited.

## Vulnerability scan

    ./dev go tool govulncheck -show verbose -test ./...

The scanner looks up the modules and the standard library in the Go team's
database of advisories, which it reads from vuln.go.dev. A workflow of its own,
`.github/workflows/vuln.yml`, runs it on every pull request and once a day on
`main`. It is not a required check, so a new advisory blocks no merge.

It exits with 3 when the code reaches a vulnerable symbol: update the module, or
the Go release (see Pins). `-show verbose` also lists advisories that are not
reached. Any other failure means the scan did not run, so run it again. While
there is no fix, the maintainer opens an issue that names the advisory, and the
run stays red.

GitHub switches a schedule off after 60 days without activity in a public
repository. It is switched on again in the Actions tab.

## CI

CI has three jobs. `build` is required: it fetches `main` for the comparison
above and runs `./dev check`. `image` is required too: it runs
`scripts/image.sh`, with no cache. `scan` is the vulnerability scan, which runs
beside them. A run stays within two minutes. A change that adds noticeable
time says why in its pull request.

`build` keeps the downloaded modules and compiled packages between runs.
`MAGNTRE_GO_MOD_DIR` and `MAGNTRE_GO_BUILD_DIR` name the directories on the
runner; unset, as on your machine, Docker volumes are used. The cache key is
made from `go.sum` and `Dockerfile`. Only a run on `main` saves a cache,
so a pull request that changes either file starts without one, and a run passes
without one. A restored cache is trusted as it is. To throw one away, change
`v1` in the key in `.github/workflows/ci.yml`, or delete it with
`gh cache delete`.

## Testing

Unit tests first. A test that starts a process or opens a socket is only for
what nothing else can show. `./dev check` runs every test each time and reuses
no earlier result, because a test can depend on the clock or on random input.
