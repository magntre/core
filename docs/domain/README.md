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

## Currency code

- A currency code is exactly three uppercase ASCII letters (`USD`, `NZD`). The
  `CurrencyCode` type checks only this shape. Parsing is strict: lowercase is
  rejected and nothing is trimmed.
- Which codes a ledger accepts is a rule of the ledger, to be decided and
  enforced there. The type does not check a list of currencies, so a ledger can
  be tightened later without changing what callers send.
- The core stores minor units and does not know how many decimal places a
  currency has. Turning an amount into minor units is the caller's job.
