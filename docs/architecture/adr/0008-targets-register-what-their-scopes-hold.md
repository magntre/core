# 0008: Targets register what their scopes hold

Status: accepted (2026-12-23)

## Context

ADR 0003 has the operator list the methods of each target and grant them to
callers by full path. The lists grow long and are repeated from caller to
caller, and the operator copies what only the authors of a target know: which of
its methods read and which change something.

## Decision

- The configuration lists for each target the names of the scopes it may have,
  and the one caller that may register it. A grant names scopes. The
  configuration holds no methods.
- A target registers which methods each of its scopes holds, authenticating as
  any caller does. The core keeps this in memory only.
- A target decides what its own scopes hold, without the operator. The operator
  decides which caller holds which scope of which target, for which tenants.
- The core logs what each change of a registration added and removed, the scope
  names that it ignores, and each registration that it refuses.
- The marks of ADR 0003 name scopes and count within their target. A method of a
  scope that a mark names is in no other scope, so that it is not granted past
  the mark through another.
- `Mint` and the token hold method paths as before. While a target has not
  registered, a caller with a grant for it is told to try again.

OAuth 2.1 has scopes that a client asks for and is told it was given. These are
neither asked for nor returned, so that tokens and verifiers do not change.

## Consequences

- A target can change at any time what a granted scope allows. The operator
  learns it from the core's log. This departs from ADR 0003, where nothing was
  allowed that the file did not list.
- A mark covers what a target puts in the marked scope. A target that moves a
  method out of that scope moves it out of the mark.
- After the core restarts, nothing is minted for a target until it registers
  again.
- A target needs a client of the core's API and registers repeatedly.
- A check of the configuration cannot say which methods a grant holds.
- One caller may hold both sides of a mark on two targets that share methods,
  which the count by method path of ADR 0003 refused.

## Alternatives considered

- Methods in the configuration, one by one or in scopes defined there: the
  operator keeps lists that only the target knows.
- The operator approving each registration: the decision is the target's.
- The core asking each target: the core would connect out to its targets.
- Keeping registrations on disk: state to back up and to go stale.
- Scope names in the token: every verifier would need to know what they hold.
