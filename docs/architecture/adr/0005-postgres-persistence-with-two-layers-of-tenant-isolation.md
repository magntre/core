# 0005: Postgres persistence, tenant isolation in two layers, entry identity

Status: accepted (2026-12-19), partly superseded by 0006 (the remark that loosening
the repeat comparison breaks no plugin) and by 0008 (the policy matches nothing when the
tenant setting is missing)

## Context

Until now the journal exists only in memory. Persistence has to keep the rules
the code enforces (ADR 0003 and 0004) true in the database as well, so that a
bug, a migration or a hand-written statement cannot break the books. It also has
to keep one tenant's rows from ever reaching another tenant, and give a plugin
that retries a request after a lost response a safe way to do so. ADR 0004
deferred the entry ID, the external ID and the idempotency rules to this ADR.

## Decision

### Store and layout

- Postgres is the only store. Access goes through EF Core with the Npgsql
  provider. Each package needs the licence check in `docs/dev/`, done in the pull
  request that adds it.
- The domain project stays free of EF Core and of any database type. A separate
  persistence project maps between the domain types and the tables, and the
  server project uses it. The persistence project grows one feature at a time and
  never ahead of the feature that needs it.
- The domain, persistence and server projects are one application: the server
  project is the only executable, and the others are compiled into the same
  deployable and run in the same process. The core is never split into services.
  Postgres and the plugins are the only other processes.

### Tenant isolation

- Every table has a `tenant_id` column, and every key and every lookup includes
  it. Every foreign key includes it too, so a row can never point at another
  tenant's account or ledger.
- Layer one, in code: an EF Core global query filter on `tenant_id`.
- Layer two, in the database: row-level security on every table, forced, so that
  even the table owner is subject to it. One policy per table covers every
  command, reads and writes, and compares each row's `tenant_id` with a setting
  that the server sets for the current transaction only. Every query runs inside
  a transaction that sets it. When the setting is missing, the policy matches
  nothing.
- The server takes the tenant from the verified credential of the caller, never
  from a field of the request. A missing setting is a server error raised before
  the query runs, so a forgotten setting is never mistaken for an empty ledger.
- The server connects as a role that does not own the tables, is not a superuser,
  has no permission to bypass row-level security and cannot change the schema.
  It is a member of no role that does. The server refuses to start if its role
  breaks any of this. Migrations run as a different role.
- Neither layer is trusted to cover for the other: a test must show that each
  one alone stops a read across tenants, the query filter with row-level security
  off for the test role, and row-level security with the query filter ignored.

### Entry identity

- The core assigns the entry ID, as a v7 UUID, when the entry is appended and
  after the idempotency check. A request that turns out to be a repeat mints
  nothing.
- The entry ID is an opaque key. It is time-ordered to the millisecond, and not
  monotonic inside one, so nothing may use it as a business order. Its embedded
  time is the time the core appended the entry, which is not the accounting date
  and is visible to anyone who sees the ID.
- Account IDs stay v4 (ADR 0004) and entry IDs are v7. An entry ID goes back to
  the plugin that posted the entry, which already knows when it posted it. An
  account's creation time would reveal when a relationship began.
  The v7 order keeps the entries table append-friendly in its index, which a
  random ID would not.

### External ID and idempotency

- An entry has one external ID, supplied by the caller: 1 to 64 characters from
  ASCII letters, digits and `- _ . : /`. Letters are case-sensitive, and two IDs
  are the same only if they match exactly as sent, so the column uses a collation
  that compares bytes exactly.
- It is mandatory on every append and kept for the life of the entry.
- It is unique per ledger. A ledger is one set of books, so the same invoice
  number in two ledgers of one tenant is two different entries. The ledger is
  part of the key, so the same external ID sent to another ledger is a new entry
  there. The key does not name the posting plugin, so plugins that share a ledger
  share its external ID space. This replaces "unique per tenant" in the list of
  planned decisions in ADR 0004.
- An append is one transaction. A repeat with the same external ID and the same
  content returns the original entry and its ID, and appends nothing. A repeat
  with the same external ID and different content is a named conflict, never a
  second entry. A repeat is judged against the stored entry, before the current
  line limit is applied to the request, so a retry of an entry stored under an
  older limit still gets its original answer.
- The same content means the same lines, each with its account, amount, currency
  and side, in the order the caller sent them, which the core keeps, and each
  line stores its position. Any field added to the entry later joins the
  comparison when it is added, and an absent field compares as its default.
  Comparing strictly is the safe side: a retry that was built differently gets a
  conflict, and loosening the rule later breaks no plugin.
- The database enforces the uniqueness, not only the code. When two requests race
  with the same external ID, the second waits for the first to finish and is then
  answered as a repeat of it: the original entry, or a conflict if its content
  differs. If the first one rolls back, the second one appends.

### What the database enforces

- An amount is never negative, a line's amount is never zero, a side is one of
  the two defined values, and a currency code is three uppercase ASCII letters.
- An external ID has the format above.
- A line's account belongs to the same tenant and the same ledger as its entry.
- An entry has at least one line, and within one entry and one currency, debits
  equal credits, and each total fits in a `long`, as in ADR 0004. A deferred
  trigger on the entry row reads the entry's lines and checks this once per entry
  when the transaction commits. It hangs on the entry, so that an entry with no
  lines is caught too, and it is not per row, so that an entry's lines can be
  inserted one at a time.
- The journal is append-only. The server's role has no permission to update,
  delete or truncate entry or line rows, and triggers reject every update, delete
  and truncate on them for any role (truncate needs its own statement-level
  trigger). A migration that must change them removes the trigger on purpose,
  and re-creates it in the same transaction.
- Lines are inserted only in the transaction that creates their entry. A trigger
  on line inserts rejects a line whose entry was created in an earlier
  transaction, so a balanced entry cannot be unbalanced later.

### Loading

- Loading a stored entry is internal to the persistence project and is not a
  public way to build an entry with a chosen ID. It does not re-check the line
  limit, so lowering `EntrySettings.MaxLines` never makes a stored entry
  unreadable. It still checks balance, zero amounts and sides.

### Not decided here

- The posting date, period locking and how a statement orders entries.
- Balances and how they are read.
- The name and status of the conflict, how a response says it is a repeat and
  whether a lookup of an entry by external ID is needed besides repeating the
  append: the plugin contract, decided with `/proto`.
- How migrations run, and how backups are taken.
- Which tenants and ledgers a credential may act on, whether the posting plugin
  belongs in the external ID key, and how a credential is looked up before the
  tenant is known.

## Consequences

- A caller cannot append without choosing an external ID. A plugin with no
  natural key makes one up and keeps it for retries. The external ID is an opaque
  reference and stays in the journal for good, and the core cannot tell whether it
  holds personal data, so a plugin must not put any in it. Plugins that share a
  ledger share its external ID space, so each should prefix its own.
- A plugin that lost a response retries with the same external ID and gets the
  original entry ID back.
- Row-level security needs the tenant setting on every transaction, and the
  connection pool must never carry it from one request to the next.
- Forced row-level security applies to the table owner as well, so backups and
  data changes made by a migration need a role that may bypass it or sets the
  tenant, and that role is never the server's.
- Two rule sets, in code and in the database, must agree. A change to one is a
  change to the other, in the same pull request. Each database rule gets a test
  that breaks it directly with SQL against a real Postgres, and these tests
  fail, never skip, when no Postgres is reachable. Further tests cover a repeat,
  a conflict and two racing requests with one external ID, the same external ID
  in two ledgers, the same lines in another order, two IDs that differ only in
  case, the length boundaries of the external ID, a total that overflows a
  `long`, an account of another tenant or ledger, the server role's missing
  rights, the truncate trigger, the server refusing to start with a role that
  breaks the rules above, a query without the tenant setting, an entry with no
  lines, a stored entry above the current line limit, one pooled connection
  reused for two tenants, and one that fails when an entry field is left out of
  the same-content comparison. CI therefore needs a Postgres service when the
  first table arrives.
- Entries have no business order of their own from the ID. A statement orders by
  something else, decided with the posting date.

## Alternatives considered

- A random (v4) entry ID: it leaks nothing, and scatters inserts across the whole
  primary key index.
- A database-generated ID: the core would not know the ID until after the
  insert.
- Assigning the entry ID when the entry object is constructed: a retried request
  would mint an ID for an entry that is then discarded, and the object would need
  a second way to be built with a known ID.
- Hand-written SQL through Npgsql, or a light mapper: more control and fewer
  packages, and it gives up the automatic tenant filter, which is one of the two
  isolation layers, and the generated migrations.
- Isolation in the application only: one missing filter leaks a tenant's books.
  A separate database or schema per tenant gives stronger isolation, and costs a
  migration run and a connection pool per tenant, which a small operator cannot
  carry.
- An external ID unique per tenant: it catches the same event posted to two
  ledgers by mistake, and blocks a tenant with several ledgers from using the
  same document number in each.
- No external ID, only the entry ID: a retry cannot be told from a new request.
- Checking balance only in code: a migration or a manual fix could unbalance the
  books without anything noticing.
