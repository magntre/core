# 0010: Grants can hold a caller to some values

Status: accepted (2026-12-24)

## Context

A grant says which methods a caller may call, per target and tenant. Plugins
need to hold a caller to less than that: to some of their objects by name or by
the start of a name, to some value of a property, to some fields. A plugin can
keep such rules itself, keyed by the token's `sub` and `tenant`, but then each
plugin has its own format and a grant does not mean the same with another
provider of the same contract.

The core is not in the call path, sees no request and knows nothing about what
plugins do. It can state a restriction. Only the plugin can enforce it.

## Decision

### Restrictions

- A grant may carry `only`: for each of one or more dimensions, the values a
  caller is held to, as `equals`, `prefix` or both. A value passes a dimension
  when it matches one entry, and an object passes when all dimensions of the
  `only` do. Values are compared byte for byte.
- An `only` names at least one dimension, a dimension has at least one value
  and no value is empty, or the file is refused. Two `only` are the same when
  they hold the same dimensions and, for each, the same values in `equals` and
  the same in `prefix`, in whatever order and however often listed.
- A dimension is a name, of the same form as the name of a scope, that means
  nothing to the core. The contract of a plugin says what it is checked
  against.
- There is no negation, wildcard or expression. A prefix matches many values,
  but it only narrows what a grant gives, so it is not the wildcard that
  ADR 0003 refuses.
- All `only` of one caller for one target and tenant, written as one claim
  `only` in compact JSON, are at most 512 bytes, or the file is refused.

### Targets

- A target says with `Register` which methods enforce which dimensions, beside
  what its scopes hold. The configuration lists no dimensions.
- The core mints a restricted token for a method only when the target has said
  that the method enforces every dimension that any `only` of the restriction
  names.
- The core logs what a registration changes in this, as it does for scopes.

### Minting

- Grants add up, for each method and tenant: of the caller's grants whose scopes
  hold the method, one without `only` leaves it unrestricted, and otherwise an
  object passes when it passes the `only` of any of them.
- The methods of one `Mint` end with the same restriction, or all with none, or
  the request is refused and the caller asks for them apart. So a token holds
  one restriction, and a wide grant for one method never widens another.
- A caller does not choose among its grants and cannot ask for less than they
  give.

### Token and verifier

- A restricted token has the `typ` `magntre-restricted+jwt` and a claim `only`,
  which lists the distinct `only` that its methods are restricted to: an object
  passes when it passes one of them. A verifier built to the specification
  before this refuses the token for its `typ`.
- A token of that `typ` without them is refused, and so is `only` in a token of
  the other `typ`.
- A verifier refuses a restricted token that holds in `only` anything it does
  not know, so that a later kind of match is not ignored.
- A verifier is told which of its methods enforce which dimensions and refuses a
  restricted token for a method that does not enforce all of them.
- The handler asks the verifier about each object with all of its values at
  once. A value that is missing matches nothing. Where a request names several
  objects, or several values of one dimension, each is asked about and one that
  does not pass refuses the call.

### What a consumer sees

`List` gives each grant's `only`.

## Consequences

- A restriction means the same with every provider only as far as the contract
  says which value is checked for each method and which spelling of it is the
  one compared, and its tests check both. A plugin refuses another spelling and
  does not rewrite it.
- A method that names no object, one that lists them for example, would pass by
  asking about none. The contract says whether it returns only what passes or
  refuses a restricted caller.
- A plugin that says it enforces a dimension and forgets to is not caught by the
  core. Only the tests of its contract catch it.
- A restriction covers what a grant's scopes hold, as a mark does (ADR 0008). A
  target that puts a method into a scope granted without `only` leaves it
  unrestricted.
- Grants that restrict different dimensions allow what passes either. To require
  both, they are written in one `only`.
- A restricted grant added beside one that is not narrows nothing.
- A prefix takes in every value that starts with it, so whoever writes one ends
  it with a separator where the names have one.
- `check` cannot tell that no target enforces a dimension. The core refuses at
  `Mint` and logs it.
- A restricted token takes fewer methods than another before it is too large.
- A grant that is narrowed takes effect as tokens minted before it expire.
- A caller that holds methods restricted differently asks for more than one
  token.
- A long list of names does not fit. A plugin that needs one keeps it itself.
- Limits over time, the end user a plugin acts for, relationships between
  objects and approvals stay with plugins: they need state, or a fact the core
  cannot check.

This adds to ADR 0003 and ADR 0008 and supersedes neither. OAuth 2.1 does not
say how a resource is restricted beyond scopes. RFC 9396 has a client ask for
such details and be told them; here the operator sets them and nothing is asked
for, so its claim is not used.

## Alternatives considered

- Each plugin keeping its own rules: no shared meaning, and the operator keeps
  two places in step. It remains right for what needs state.
- A new claim in the ordinary token: a verifier ignores a claim it does not
  know and would serve the token as unrestricted.
- A restriction for each method in one token: each verifier has to find the
  right one, and a mistake there allows. Asking apart puts the work on the
  caller, where a mistake refuses.
- A language of expressions in a grant: an engine in every verifier.
- Dimensions listed for each target in the configuration: a second list that
  nothing compares with what the target enforces.
- A verifier asking the core: the core would be near the call path.
- A limit on a number in one call: nothing asks for it, and it can be added as
  a kind of match.
