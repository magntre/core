# 0008: The database raises when the tenant setting is missing

Status: accepted (2026-12-19)

## Context

ADR 0005 says that when the tenant setting is missing, the row-level security
policy matches nothing, and that the server raises an error before the query runs.
The check in code covers only the statements the code sends. A statement that
reaches a tenant table some other way, such as a hand-written fix or a job, and has
no setting, reads zero rows, which looks like an empty ledger, and updates or
deletes zero rows without a word.

## Decision

- One function, `current_tenant_id()`, returns the tenant from the transaction
  setting `app.tenant_id` and raises an error when the setting is missing or empty.
  It runs with the rights of the caller. There is no `SECURITY DEFINER` function
  (ADR 0005), and only the server role may execute it besides its owner.
- Every policy calls it as `(SELECT current_tenant_id())`, in both its `USING` and
  its `WITH CHECK` expression, so Postgres evaluates it once per statement. The
  policy compares a row's `tenant_id` with that value and nothing else.
- This holds for every role that is subject to row-level security, the table owner
  and the migration role included. A statement that tests a row of a tenant table
  without the tenant set fails. Postgres evaluates the function when it first needs
  it, so a read or an update of an empty table finds no row to test and returns or
  changes nothing, which is the right answer for that table; an insert always
  fails. A migration that has to touch tenant rows sets the
  tenant first (ADR 0007, still proposed, keeps migrations schema-only for now).
- The check in code stays: a context built without a tenant throws before it sends
  anything.
- Every statement on a tenant table runs in a transaction that sets the tenant. EF
  Core runs a `SaveChanges` of one statement without a transaction, so persistence
  code opens its own and never relies on EF's.

## Consequences

- A forgotten setting is an error and never an empty result for a table that holds
  rows. A superuser or a role
  that bypasses row-level security never reaches the function, which is one more
  reason the server runs as neither (ADR 0005).
- Tests show that a missing setting raises for the server role and for the owner,
  that a pooled connection does not carry the setting to its next user, and that
  every table's policy has exactly the shape above.
- The function is part of the schema, so ADR 0006 applies to it.

## Alternatives considered

- The policy matches nothing when the setting is missing (ADR 0005): the failure is
  silent, and an empty result is a valid answer for a ledger with no rows.
- Raising only in code: raw statements and jobs are not covered.
