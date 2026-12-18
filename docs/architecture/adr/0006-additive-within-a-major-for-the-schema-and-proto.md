# 0006: Within a major version, the schema and `/proto` only grow

Status: accepted (2026-12-19)

## Context

Two things outlive a release: the database an operator keeps, and the contract
plugins are built against. Operators upgrade on their own schedule with their own
tooling, and plugin authors update when they choose. Both need to know what a
release can break before they upgrade. Until now the only rule was in `AGENTS.md`:
a breaking change to `/proto` needs an ADR. That gate says nothing about whether
a change is compatible, and the database schema had no rule at all. Nothing has
been released yet.

## Decision

### One rule for the schema and `/proto`

- Within a major version, a release only adds. In the schema: tables, columns,
  indexes and functions. In `/proto`: messages, RPCs and fields with new numbers,
  and a number is never reused. A release removes, renames, retypes or changes the
  meaning of something only in a major version.
- What a plugin can observe is part of compatibility, not only the shape of the
  data: which rejections happen and their reasons, how a repeat is told from a
  conflict (ADR 0005), defaults and ordering. A change that makes a request that
  worked fail, or that gives a plugin a new reason it has to handle, is not an
  addition.
- Changing the comparison that decides between a repeat and a conflict is a
  breaking change, except for one addition: a new field joins the comparison, an
  absent field comparing as its default, as ADR 0005 already provides. Loosening or
  tightening the comparison in any other way is breaking. ADR 0005 calls strict
  comparison the safe side and says loosening it later breaks no plugin. That is not
  so: a looser rule can answer a retry that carries different content as a repeat of
  the original entry, and the plugin then believes content was posted that never
  was.
- Plugins are expected to update for the next major version.

### Before 1.0

- Versions are numbered major, minor, patch. From 1.0 the major version is the
  first number. Before 1.0 the second number takes its place: 0.1, 0.2 and 0.3 are
  each a major version and may break what the one before did, and 0.1.1 is a patch
  release of 0.1.
- The rule starts with the 0.1 release. Before then the schema and `/proto` change
  freely, and migrations may be rewritten.
- Until the release notes template and the machine checks of this rule (a
  breaking-change check on `/proto` and a test over migrations, both listed under
  "Not decided here") exist, the `AGENTS.md` rule that a breaking `/proto` change
  needs an ADR stays in force, and the 0.1 release waits for them.

### Journal data

- Booked facts are not edited. A booked fact is a stored value that an entry or a
  line records, or that the comparison between a repeat and a conflict reads. Any
  change to stored journal data, whether a retype, a rewrite or a drop, needs its
  own ADR when it arises. It is allowed only in a major version: from 1.0 the first
  number changes, and before 1.0 the second one does. It is never allowed in a
  minor or patch release.
- Such a change may alter how a value is stored. It never changes or loses a value:
  a corrected value is posted as new entries that reverse the old ones, and a drop
  is allowed only for something that is not a booked fact, which that ADR must show.
- That ADR must say how it proves nothing was lost, with a method that sees every
  row despite row-level security. ADR 0005 already requires that a migration that
  must change journal rows removes the append-only trigger on purpose and
  restores it in the same transaction.

### How a release says what it did

- A breaking change in a major version is listed in the release notes with what a
  plugin or an operator has to do. An ADR is for a design decision, not for
  announcing a change.

### Not decided here

- The contents and template of release notes, and the release policy document that
  holds them.
- How the rule is checked by machine (a breaking-change check on `/proto`, a test
  over migrations), and a baseline per release.
- Whether a new constraint or a tighter policy counts as a removal, and whether
  zero-downtime upgrades are supported and how a release declares itself
  compatible with them.
- The plugin-facing details in `/proto`: the major version in the package name, a
  version exchange, how plugins treat enum values they do not know, an error table
  with retry guidance, what a plugin built for one major version sees from a core
  of another, and how a `0.x` release identifies itself on the wire.
- How an entry that the core posts itself, such as a reversal, is identified,
  given that ADR 0005 requires an external ID on every append.
- When and how the strict schema lock (ADR 0007) may relax.
- Backups.

## Consequences

- A plugin updated for a major version keeps working until the next one. A plugin
  author reads one rule for the contract and the behaviour behind it.
- An operator can tell from the version alone whether an upgrade can change what
  plugins see. A release's schema is meant to keep working with the previous
  release's code throughout a major version, which depends on what the release
  policy counts as an addition. The strict lock of ADR 0007 does not rely on it.
- Until 1.0 the project promises nothing across releases, and says so.
- Until the checks exist the rule is kept by review. Each release that changes
  `/proto` or the schema is read against it.
- Changing how the core compares a repeat is a release decision, not a bug fix.

## Alternatives considered

- An ADR for each breaking `/proto` change, as `AGENTS.md` required: a person has
  to notice the change, and the gate does not say whether a change is compatible.
  It stays until a mechanical check replaces it.
- A separate rule for the schema and for `/proto`: the two would drift, and an
  operator or a plugin author would need both.
- Journal data never retyped: a major version may need to change how a value is
  stored, and a rule that forbids it would be broken the first time it mattered.
- Breaking changes allowed in minor releases before 1.0 without counting them as
  majors: plugin authors could not tell which release broke them. Counting every
  `0.x` as a major gives the freedom with a clear marker.
- Applying the rule from the first commit: nothing is deployed, and the cost of
  compatibility would buy nobody anything.
