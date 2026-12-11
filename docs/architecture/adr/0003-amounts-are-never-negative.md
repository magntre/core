# 0003: Amounts are never negative; direction is a debit or credit side

Status: accepted (2026-12-03)

## Context

Money is a `long` amount of minor units plus a currency code (`AGENTS.md`).
A `long` holds one more negative value than positive: `long.MinValue` has no
positive twin, so negating it, or taking its absolute value, overflows. A signed
money type either has that edge or must reject `long.MinValue`.

The journal has to reverse entries, and balances have to be summed and compared.
Whether an amount carries its own sign decides the shape of both, and of the
amount field that will be published in `/proto`.

## Decision

- `Money` rejects a negative amount. Zero is allowed.
- Direction is a separate debit or credit side. Its type is defined with the
  journal, not here.
- A balance is a pair of non-negative totals, debits and credits. A net figure is
  derived from the two totals and reported with a side.
- A reversal is a new entry with the sides swapped, never a negative amount.

## Consequences

- No value of `Money` needs negation, so `long.MinValue` never comes up.
- A negative amount cannot be built in code, and the database can enforce
  `amount >= 0`.
- The published amount field needs no sign: it is never negative.
- `Money` has no `Subtract` that can go below zero. The net of two totals needs a
  comparison and a difference, designed when balances are built.
- Display code that wants a signed net must derive the sign from the side.
- Each total is bounded by `long.MaxValue` (9.2e18 minor units). Overflow throws
  and never wraps.
- Open for the journal PR: the side type, zero-amount lines, and the rules for
  reversals (at most once per entry, idempotency key, the period they post into).

## Alternatives considered

- A signed `Money` that rejects `long.MinValue`: every amount has a negation, and
  balances fit the same type. Not chosen because a line could then carry a sign
  and a side that disagree, and the sign would be part of the published contract.
- A signed `Money` that allows `long.MinValue`: negation and absolute value can
  throw on a value a caller can send.
- A wider unsigned integer: a larger range, but `AGENTS.md` fixes money as
  `long`, and no currency here needs the range.
