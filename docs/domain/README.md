# Domain

What the core is and the rules it enforces. Only decided rules are written
here. `AGENTS.md` has the short version of what is and is not core.

## Money

Money is a `long` amount of minor units plus a currency code. Never `float`,
`double` or `decimal`.

- An amount is never negative. Direction is a debit or credit side (ADR 0003,
  ADR 0004).
- Money always has a currency: the constructor rejects a null one. Money is a
  class, so a missing Money is a null, which nullable checks flag, never a
  Money without a currency.
- Adding amounts in different currencies fails, and so does a sum that does not
  fit in a `long`. Nothing converts or wraps.
- `Add` is the only operation for now. The others are added when something
  needs them.

## Journal entry

The rules below are enforced in code only. The database enforces nothing about
entries yet.

- An entry is a list of lines. A line has an account, a `Money` and a side, debit
  or credit. A line has no text.
- An entry is rejected if it has no lines, has more lines than
  `EntrySettings.MaxLines` (default 1,000), has a line with a zero amount, does
  not balance, or has a total that does not fit in a `long`.
- It balances when, in every currency separately, the debits equal the credits.
  One entry may use several currencies, but amounts are never compared or
  converted across currencies.
- A side other than debit or credit, including the unset value, is rejected. An
  account ID is never the empty UUID.
- The entry keeps its own copy of the lines and cannot be changed after it is
  built.
- A rejection carries a reason from a fixed list, and the currency where one
  applies. It never carries an amount or an account. See ADR 0004.

## Tenant and ledger

- A tenant ID and a ledger ID are never the empty UUID. A ledger has an ID, its
  tenant and the time it was created, and nothing else yet: no name, since the
  core holds no personal data. The core does not store tenants; it only sees the
  tenant ID that the caller's verified credential carries; how a credential is
  verified and looked up is not decided (ADR 0005).
- The ledger table is keyed by tenant and ledger together, and its rows are
  visible to a transaction only when the tenant setting names their tenant. The
  database raises when the setting is missing, so a forgotten setting is an
  error and never an empty result for a table that holds rows (ADR 0008).

## Stored journal data

From the 0.1 release (ADR 0006):

- Stored journal data is not edited. A retype, a rewrite or a drop needs its own
  ADR and is allowed only in a major version (from 1.0 the first version number
  changes, before 1.0 the second). It may change how a value is stored, never
  change or lose the value.
- A booked fact is a stored value that an entry or a line records, or that the
  comparison between a repeat and a conflict reads. A corrected value is posted as
  new entries that reverse the old ones, and how the core identifies such an entry
  is not decided (ADR 0006). A drop is allowed only for something that is not a
  booked fact.

## Currency code

- A currency code is exactly three uppercase ASCII letters (`USD`, `NZD`). The
  `CurrencyCode` type checks only this shape. Parsing is strict: lowercase is
  rejected and nothing is trimmed.
- Which codes a ledger accepts is a rule of the ledger, to be decided and
  enforced there. The type does not check a list of currencies, so a ledger can
  be tightened later without changing what callers send.
- The core stores minor units and does not know how many decimal places a
  currency has. Turning an amount into minor units is the caller's job.
