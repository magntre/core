# Development tooling

Tools run in containers, never directly on the host. Requirements: Docker with
the Compose plugin.

    ./dev check            format, module tidiness, vet, build and tests
    ./dev go test ./...    any go command
    ./dev buf --version    any buf command

`./dev <tool> [args...]` runs the `go`, `check` or `buf` service from
`compose.yaml`, building its image first when a pin has changed. The repository
is mounted read-write at `/work`, except `.git`, `.github`, `compose.yaml`,
`dev`, `tools`, `.claude` and `.review`, which are read-only because the host
runs or trusts them.

## Pins

`tools/Dockerfile` is the only source of the Go toolchain and of `buf`: each
image is on a `FROM` line, pinned by tag and digest, and `GOTOOLCHAIN=local`
stops Go from downloading another toolchain. To move to a new Go release,
change the tag, the digest and the `go` line of `go.mod` in one pull request.
`./dev check` fails when the `go` line, the image tag and the image's Go name
different releases, or when `tools/Dockerfile` holds anything but pinned `FROM`
lines and the copy of `buf`. It cannot tell whether a digest is the right one
for its tag, so a reviewer checks that. A Go security release is taken up
promptly. The containers ignore any `go.work` file, so the modules that are
built are those of `go.mod`.

## Dependency updates

Dependabot proposes new versions of modules, images and CI actions
(`.github/dependabot.yml`). Two of its pull requests fail `./dev check` until
they are completed by hand: a module update until its row in
[licenses.md](licenses.md) is edited, after reading the license at the new
version, and a Go image update until the `go` line of `go.mod` is edited.

## CI

CI has one job, `build`, which runs `./dev check`. A run stays within two
minutes. A change that adds noticeable time says why in its pull request.

## Testing

Unit tests first. A test that starts a process or opens a socket is only for
what nothing else can show.
