# 0005: A key set with no usable key is a failed fetch

Status: accepted (2026-12-23)

## Context

The token specification says that a verifier keeps the last good set when a
fetch fails, and that a set with no key it can use is not usable. It did not say
that a fetch which returns such a set has failed. A verifier could replace a
good set with it and then refuse every call.

## Decision

A fetch that returns no key that the verifier uses has failed, like one that
returns a private key.

## Consequences

- The verifier keeps the last good set until 10 minutes after its fetch
  started, and tries again within 30 seconds.
- A verifier that replaces its set with such an answer no longer conforms.
- Such an answer does not end trust in a key early. A key that is no longer
  safe is replaced, as the specification's rotation says, and the core always
  publishes its signing key.
- A verifier that can use none of the published keys asks at least every 30
  seconds instead of every 5 minutes, for as long as that lasts.
- A test vector holds one document, so none can show that a set is kept.

## Alternatives considered

- Take the answer as the new set: trust would end at once, but one broken
  answer would stop every target, and the next fetch would be minutes away.
- Leave it to each verifier: verifiers in different languages would behave
  differently in the same failure.
