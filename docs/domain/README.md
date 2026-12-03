# Domain

What the core is and the rules it enforces. Only decided rules are written
here. `AGENTS.md` has the short version of what is and is not core.

## Money

Money is a `long` amount of minor units plus a currency code. Never `float`,
`double` or `decimal`.

## Currency code

- A currency code is exactly three uppercase ASCII letters (`USD`, `NZD`). The
  `CurrencyCode` type checks only this shape. Parsing is strict: lowercase is
  rejected and nothing is trimmed.
- Which codes a ledger accepts is a rule of the ledger, to be decided and
  enforced there. The type does not check a list of currencies, so a ledger can
  be tightened later without changing what callers send.
- The core stores minor units and does not know how many decimal places a
  currency has. Turning an amount into minor units is the caller's job.
