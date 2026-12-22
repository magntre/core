# 0001: The core is written in Go

Status: accepted (2026-12-22)

## Context

ADR 0024 of `magntre/ledger` makes the platform core a repository of its own.
It needs a language, a toolchain that everyone builds with in the same way, and
a place for the packages that Go plugins import. The core will sign the tokens
that every plugin trusts, so what builds it matters.

## Decision

- The core is written in Go, chosen for its ecosystem.
- The module is `github.com/magntre/core`.
- The toolchain is one container image, pinned by tag and digest. Go tools run
  only in it and never download another toolchain. The first is Go 1.27.5.
- The `go` line of `go.mod` names the same release. Go plugins that import the
  core need at least that release, so it is part of the contract with them.
- A Go security release is taken up promptly, by a reviewed pull request that
  moves the image and the `go` line together.
- The standard library comes first. A module needs a reason and a license check.
- Packages that plugins import live outside `internal/`.

## Consequences

- Contributors need Docker and no local Go.
- Updating the toolchain is a change in the repository, never a silent one.
- Nobody is told automatically that a new release exists.
- Moving the module path later would break every importer.

## Alternatives considered

- Another language: Go's ecosystem decided it.
- Tools installed on the host: versions drift between contributors and CI.
- An image pinned by tag only: the same commit could be built by a different
  image later.
