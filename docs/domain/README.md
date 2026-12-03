# Domain

What the core is and the rules it enforces. Only decided rules are written
here. `AGENTS.md` has the short version of what is and is not core.

## Money

Money is a `long` amount of minor units plus a currency code. Never `float`,
`double` or `decimal`.

- An amount is never negative. Direction is a debit or credit side, which the
  journal will define (ADR 0003).
- Money always has a currency: the constructor rejects a null one. Money is a
  class, so a missing Money is a null, which nullable checks flag, never a
  Money without a currency.
- Adding amounts in different currencies fails, and so does a sum that does not
  fit in a `long`. Nothing converts or wraps.
- `Add` is the only operation for now. The others are added when something
  needs them.

## Currency code

- A currency code is exactly three uppercase ASCII letters (`USD`, `NZD`). The
  `CurrencyCode` type checks only this shape. Parsing is strict: lowercase is
  rejected and nothing is trimmed.
- Which codes a ledger accepts is a rule of the ledger, to be decided and
  enforced there. The type does not check a list of currencies, so a ledger can
  be tightened later without changing what callers send.
- The core stores minor units and does not know how many decimal places a
  currency has. Turning an amount into minor units is the caller's job.
