FROM bufbuild/buf:1.76.0@sha256:d81ef436d89faaffda2f5241ebccc9e4a5a9c3aed626a2dab1a54086b01487ed AS buf

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS go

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
