# 0004: A journal entry balances in each currency and is rejected with a reason

Status: accepted (2026-12-11)

## Context

ADR 0003 left the side type, zero-amount lines and the rules for an entry to the
journal. An entry is the unit that must balance, plugins submit it over the
network, and a plugin author needs to tell a request they must fix from a
failure they can retry. A single request must also have a bounded cost.

## Decision

- A side is `Debit = 1` or `Credit = 2`. Zero is deliberately not a side: an unset
  value is rejected, never read as a debit or a credit.
- A line is an account ID, a `Money` and a side. A line carries no text, so the
  core holds no free-form data that could contain personal data.
- An account ID is a typed UUID. The core generates it as a random (v4) UUID, so
  it reveals nothing if a plugin shows it to its users. The empty UUID is
  rejected.
- An entry is immutable. It takes its own copy of the lines, so nothing a caller
  does to its list afterwards can change a checked entry.
- An entry is rejected when:
  - it has no lines, or more lines than the limit;
  - a line has a zero amount;
  - within any one currency, total debits differ from total credits;
  - a total in one currency does not fit in a `long`.
- Several currencies may appear in one entry. Each currency balances on its own,
  and the core never compares or converts between currencies.
- A rejection is one exception type carrying a reason from a closed set
  (`NoLines`, `TooManyLines`, `ZeroAmountLine`, `UndefinedSide`, `Unbalanced`,
  `AmountOverflow`) and, where it applies, the currency. The message is fixed and
  names no amount or account. Each reason is a request fault, so the API will
  map all of them to an invalid-request status, never to a retryable one.
- The line limit is `EntrySettings.MaxLines`: default 1,000, at least 1, and no
  upper bound. The operator owns the value. The domain only receives a settings
  object that has already been read. The server reads its configuration at
  startup and passes it in.

## Consequences

- A currency exchange is one atomic entry: a clearing account per currency, each
  balanced in its own currency. The exchange rate is not the core's business.
- Each total is bounded by `long.MaxValue` per currency and side (ADR 0003), and
  an entry that exceeds it is rejected.
- A caller omits zero-amount lines. Zero says nothing in the books.
- A batch larger than the limit has to be split into several entries, which are
  not atomic together. The server should report its current limit to plugins, so
  they can split without guessing.
- An entry has no ID, date, tenant or ledger yet. Those arrive with persistence
  and tenancy.

## Planned for the persistence change, to be recorded in its own ADR

- The core assigns the entry ID (a v7 UUID).
- One external ID per entry, supplied by the caller: 1 to 64 characters from
  letters, digits and `- _ . : /`. It doubles as the idempotency key: unique per
  tenant, mandatory on every append, and kept for the life of the entry. A repeat
  with the same content returns the original result, and a repeat with different
  content is a conflict.
- No free-text description in the core for now. Adding one later is easy, and
  removing text from an append-only journal is not.

## Alternatives considered

- One currency per entry: a simpler check, but a currency exchange becomes two
  entries that can post one without the other.
- A posting model, where each posting moves an amount from one account to
  another and there are no sides: it removes the side type and the unset-side
  case, but a balance no longer comes from debit and credit totals, so statements
  for accountants are less direct.
- A result type instead of an exception: it avoids exception cost for bad input,
  and adds a second way to build an entry. It can be added later, because the
  reasons already exist.
- Totals in a wider integer, so that a larger balanced entry is accepted:
  balances are pairs of `long` totals (ADR 0003), so it could not be stored.
- A hard ceiling on the line limit: an operator who sets a value their system
  cannot handle owns the result, and a ceiling would block people with larger
  needs.
