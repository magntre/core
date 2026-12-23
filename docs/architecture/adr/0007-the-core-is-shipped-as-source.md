# 0007: The core is shipped as source, and whoever runs it builds its image

Status: accepted (2026-12-23)

## Context

A plugin in another repository needs a core that it can run, to be built and
tested against. A published image would need versions, a way to verify what was
published that fits ADR 0002, the license notices of the modules in the binary
and a workflow that may write packages. None of these is decided.

## Decision

- The repository's `Dockerfile` builds an image of the core from a commit. It
  holds the core and its license, and nothing from another image.
- No image and no binary is published.

## Consequences

- Whoever runs the core builds it, and pins a commit.
- A build needs the pinned Go image and the modules to be downloadable.
- Going back to an earlier core means building an earlier commit, or having
  kept its image.
- Publishing needs a later ADR that replaces this one and settles versions,
  verification and license notices.

## Alternatives considered

- Publishing to a registry now: see Context.
- Building only with the repository's tooling: a plugin in another repository
  cannot easily run the core in its tests.
