# Architecture Decision Records

One ADR per architectural decision, so decisions are not relitigated. An
ADR is immutable once accepted: to change a decision, write a new ADR that
supersedes it and update the old one's status line.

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

- [0001](0001-target-dotnet-11.md): Target .NET 11
- [0002](0002-xunit-v3-testing-platform.md): xUnit v3 in Microsoft.Testing.Platform mode
- [0003](0003-amounts-are-never-negative.md): Amounts are never negative; direction is a debit or credit side
- [0004](0004-journal-entries-balance-per-currency.md): A journal entry balances in each currency and is rejected with a reason
- [0005](0005-postgres-persistence-with-two-layers-of-tenant-isolation.md): Postgres persistence, tenant isolation in two layers, entry identity
- [0006](0006-additive-within-a-major-for-the-schema-and-proto.md): Within a major version, the schema and `/proto` only grow
- [0007](0007-migrations-run-as-a-one-off-command-with-a-strict-schema-lock.md): Migrations run as a one-off command, and the server refuses a schema that does not match
- [0008](0008-the-database-raises-when-the-tenant-setting-is-missing.md): The database raises when the tenant setting is missing
