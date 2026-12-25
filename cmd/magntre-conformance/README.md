# magntre-conformance

Plays the core for a running target, in any language, and checks that the
target keeps the rules of [the token specification](../../docs/spec/token.md).

It first checks that a good token is accepted and that a call without one is
refused as `MISSING_TOKEN`. Then it sends the tokens that a target must accept
or refuse, some of them on a connection with a caller certificate, and expects
the reason and status of the specification. Last it connects with caller
certificates that a target must refuse, expecting no answer and no HTTP/2
session, offers another key exchange group, and tries to resume a connection. The end of the output says what is
not checked.

## Running it

```sh
magntre-conformance -dir DIR -core-host HOST -target HOST:PORT \
  -target-ca FILE -audience NAME -method /package.Service/Method
```

| Flag | Meaning |
|---|---|
| `-dir` | folder that receives `core-ca.pem` and `caller-ca.pem` |
| `-core-host` | name or address under which the target reaches the kit |
| `-listen` | address on which the kit plays the core, `:8443` if not given |
| `-target` | host and port of the target |
| `-target-ca` | CA of the target's certificate |
| `-audience` | the target's name, the audience of its tokens |
| `-method` | a unary method that accepts an empty message |
| `-tenant` | tenant of the tokens |
| `-wait` | how long to wait for the target to fetch the keys |
| `-v` | list the checks that were kept too |

The kit makes new CA certificates on every run, so start the target after the
kit has written them. Set the target up with:

- the core's address `HOST` and the port of `-listen`, verified against
  `core-ca.pem`;
- the issuer `conformance` and the audience given to `-audience`;
- `caller-ca.pem` as the CA of its callers.

The method counts as accepting a token when it answers `OK`,
`INVALID_ARGUMENT`, `NOT_FOUND`, `ALREADY_EXISTS`, `FAILED_PRECONDITION` or
`OUT_OF_RANGE` without a token reason.

It ends with 0 when the target kept the checks, 1 when it broke one, and 2
when the check could not be made, which includes a call that the target did not
answer.
