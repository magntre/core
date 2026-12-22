# Specifications

The contracts that plugins in any language are built against. Read the one you
are about to change; the reasons are in `docs/architecture/`.

- [Token](token.md): the token, the TLS rules, verification and the key set.
- [Core API](api.md): how a caller authenticates and calls the core.
- [Test vectors](vectors/README.md): the cases a verifier of the token must pass.

A specification can be ahead of the code. A change that breaks a conforming
implementation needs an ADR.
