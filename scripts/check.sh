set -eu

release=$(sed -n 's/^go //p' go.mod)
if [ "$(go env GOVERSION)" != "go$release" ] || ! grep -qF "FROM golang:$release-" tools/Dockerfile; then
  echo "the go line of go.mod, the image tag and the image's Go must name one release" >&2
  exit 1
fi

allowed='^$|^FROM [^ ]+:[^ @]+@sha256:[0-9a-f]{64}( AS buf)?$|^COPY --from=buf /usr/local/bin/buf /usr/local/bin/buf$'
if grep -qvE "$allowed" tools/Dockerfile; then
  echo "tools/Dockerfile may hold only FROM lines with a tag and a digest, and the copy of buf" >&2
  exit 1
fi

unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then
  printf 'gofmt needed:\n%s\n' "$unformatted" >&2
  exit 1
fi

buf lint
buf format -d --exit-code

baseline=$(mktemp -d)
if ! git -c safe.directory="$PWD" archive -o "$baseline/main.tar" origin/main buf.yaml proto; then
  echo "cannot read the proto files of origin/main to compare with: git fetch origin main" >&2
  exit 1
fi
tar -xf "$baseline/main.tar" -C "$baseline"
buf breaking --against "$baseline"

generated=$(mktemp -d)
buf generate -o "$generated"
if ! diff -r gen "$generated/gen"; then
  echo "gen/ is not what buf makes of proto/: run ./dev buf generate" >&2
  exit 1
fi

go mod tidy -diff
go vet ./...
go build -o /tmp/ ./...
go test -race -count=1 -timeout 1m ./...
