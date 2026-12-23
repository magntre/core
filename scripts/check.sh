set -eu

release=$(sed -n 's/^go //p' go.mod)
if [ "$(go env GOVERSION)" != "go$release" ] || ! grep -qF "FROM golang:$release-" Dockerfile; then
  echo "the go line of go.mod, the image tag and the image's Go must name one release" >&2
  exit 1
fi

expected=$(cat <<'DOCKERFILE'
FROM bufbuild/buf:PINNED AS buf

FROM golang:PINNED AS go

FROM go AS tools
COPY --from=buf /usr/local/bin/buf /usr/local/bin/buf

FROM go AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -buildvcs=false -o /magntre-core ./cmd/magntre-core

FROM scratch
COPY --from=build /magntre-core /src/LICENSE /
USER 65532:65532
ENTRYPOINT ["/magntre-core"]
CMD ["serve", "/etc/magntre-core/config.json"]
DOCKERFILE
)
found=$(sed -E 's#^(FROM (bufbuild/buf|golang)):[^ @]+@sha256:[0-9a-f]{64} #\1:PINNED #' Dockerfile)
if [ "$found" != "$expected" ]; then
  echo "Dockerfile may differ from what scripts/check.sh expects only in the tag and digest of a pin" >&2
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
