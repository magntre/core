# 0011: What a verifier reads as JSON

Status: accepted (2026-12-25)

## Context

The token specification asked for JSON objects in UTF-8 with no repeated member
name, and for integer claims. The core's verifier also refuses a byte order
mark, a lone surrogate and an integer that does not fit in 64 bits, and holds a
key set document to the same rules. JSON libraries differ on each of these, so a
verifier in another language could accept what the core's refuses.

## Decision

The specification says what the core's verifier does, for the header, the claims
and the key set document, and the test vectors have a case for each rule. What
it says of names and strings holds in a claim or a member that a verifier
ignores too. The integer range holds for the integer claims only.

## Consequences

- A verifier that relies on the defaults of its JSON library may stop
  conforming. It has to check the text, not only the values it reads.
- The vectors gain the member `keySetTexts` and a new `version`, so a runner
  written for an older version fails them until it is brought up to date.
- The core mints no token that these rules refuse.

## Alternatives considered

- Leave it to each library: one token would pass at one target and fail at
  another, and two readers of one document could see two different values.
- Accept what the looser libraries accept: it weakens the core's verifier.
