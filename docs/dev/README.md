# Development tooling

Tools run in containers, never directly on the host. Requirements: Docker with
the Compose plugin.

    ./dev check            format, module tidiness, vet, build and tests
    ./dev go test ./...    any go command

`./dev <tool> [args...]` runs the `go` or `check` service from `compose.yaml`.
The repository is mounted read-write at `/work`, except `.git`, `.github`,
`compose.yaml`, `dev`, `.claude` and `.review`, which are read-only because the
host runs or trusts them.

## Pins

The image in `compose.yaml` is the only source of the Go toolchain: it is
pinned by tag and digest, and `GOTOOLCHAIN=local` stops Go from downloading
another. To move to a new release, change the tag, the digest and the `go` line
of `go.mod` in one pull request. `./dev check` fails when the `go` line, the
image tag and the image's Go name different releases. It cannot tell whether
the digest is the right one for the tag, so a reviewer checks that. A Go security release is taken up promptly.

## CI

CI has one job, `build`, which runs `./dev check`. A run stays within two
minutes. A change that adds noticeable time says why in its pull request.

## Testing

Unit tests first. A test that starts a process or opens a socket is only for
what nothing else can show.
