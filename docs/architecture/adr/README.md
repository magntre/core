# Architecture Decision Records

One ADR per architectural decision, so decisions are not relitigated. An
ADR is immutable once accepted: to change a decision, write a new ADR that
supersedes it and update the old one's status line.

ADR numbers are per repository. A reference to another repository's ADR names
the repository, for example `ledger ADR 0024`.

## Format

File name: `NNNN-short-title.md`, numbered in order.

```
# NNNN: Title

Status: proposed | accepted (date) | accepted (date), partly superseded by NNNN (what), repeated for each | superseded by NNNN

## Context
## Decision
## Consequences
## Alternatives considered
```

## Index

None yet. The first records the choice of Go.
