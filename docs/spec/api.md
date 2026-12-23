# Core API

How a caller calls the core. The messages are in the proto files of the package
[`magntre.platform.v1`](../../proto/magntre/platform/v1/), and the reasons are
in ADR 0003 and ADR 0008. The words MUST, MUST NOT, SHOULD and MAY have the meaning of RFC 2119.

The API is gRPC, over the [TLS rules of the token specification](token.md#tls).

| Method | Authentication | Purpose |
|---|---|---|
| `/magntre.platform.v1.TokenService/Mint` | required | a token for one target |
| `/magntre.platform.v1.KeyService/GetKeys` | none | the key set |
| `/magntre.platform.v1.RegistryService/List` | required | what the caller may call |
| `/magntre.platform.v1.RegistryService/Register` | required | what a target's scopes hold, not served yet |

## Authentication

A caller authenticates with a certificate or with a secret, whichever the
operator configured for it, and never both.

- A certificate caller presents its certificate, which chains to the CA of
  caller certificates, in the TLS handshake, and sends no `authorization`
  entry. The core checks the validity dates of the certificate and of its chain
  on every request, with no allowance for a difference between clocks, so a
  connection that outlives one of them is refused too. After renewing its
  certificate a caller opens a new connection.
- A secret caller sends one gRPC metadata entry `authorization` with each
  request. Its value is the word `Secret`, spelled with that capital, one space
  and the 43 characters of the secret. It MUST send the secret only to the core,
  never to a target.

On a call that requires authentication the core refuses, with
`UNAUTHENTICATED`, a request that presents neither a certificate nor a secret,
one with a certificate and any `authorization` entry, one with a certificate
that breaks the [TLS rules](token.md#tls), is outside its dates or is not
listed, and one with a secret that is not sent as above or is not listed.

Until the core moves to a Go release that completes every handshake (ADR 0004),
some TLS libraries send it no certificate. A certificate caller built on one is
refused as a caller that presents no credential. Until then it can authenticate
only with a secret, which the operator configures in place of its certificates:
its tokens live at most 60 seconds, and it cannot hold a method marked for
certificate callers.

## Mint

`Mint` returns a [token](token.md) for one target and one tenant. The caller's
name is taken from its authentication.

| Field of the request | Value |
|---|---|
| `target` | the name of the target, which becomes `aud` |
| `tenant` | the tenant, which becomes `tenant` |
| `methods` | 1 to 16 full gRPC method paths |

`target` and `tenant` are 1 to 128 ASCII characters from 0x21 to 0x7E, and a
method path is as the token specification says. A request that breaks a rule of
this table is `INVALID_ARGUMENT`. A well formed target, tenant or method that
is not granted, one that does not exist included, is `PERMISSION_DENIED`.

The token lists exactly the methods asked for, repeats included. All of them
are granted or the request is refused: the core never returns a token with
fewer.

| Field of the response | Value |
|---|---|
| `token` | the token |
| `expires_in` | its lifetime in seconds from when it was minted |

A caller counts `expires_in` from when it sent the request, so that neither its
clock nor the time the response took lets it use an expired token. When to ask
for a new one is said in the token specification.

## GetKeys

`jwks` is the key set, as the [token specification](token.md#keys) describes it,
with the rules for fetching it.

## List

`List` returns the targets that the caller has a grant for, and nothing about
any other.

A `Target` has its `name`, its `address` and the caller's `grants` for it. The
address is `host:port`, with an IPv6 address in brackets, and whoever connects
to it verifies the server certificate against that host. A `Grant` gives each of
its `methods`, which are full gRPC method paths, for each of its `tenants`.
Grants add up, but a method is granted for a tenant only where one grant lists
both.

Grants may overlap and repeat. The order of targets, grants, tenants and
methods means nothing. A caller without a grant gets an answer with no target.

The answer changes only when the core restarts, or, once it serves
[`Register`](#register), when a target registers, and the core does not say that
it did. A caller that keeps the answer SHOULD ask again after
`PERMISSION_DENIED` from `Mint` and when it cannot connect to a target, waiting
between asks as after `UNAVAILABLE` ([Refusals](#refusals)).

One `Mint` takes at most 16 methods, so a caller that is granted more asks for
those it needs. The answer grows with the caller's grants: a caller with very
many may have to raise the limit of its library on a received message, which is
often 4 MiB.

## Register

The core does not serve `Register` yet and answers `UNIMPLEMENTED`. Until it
does, the configuration names the methods of each grant. What follows holds from
then on.

The configuration names the scopes that each target may have, the callers that
are granted them, and the one caller that may register the target. A target says
with `Register` which methods each of its scopes holds (ADR 0008).

| Field of the request | Value |
|---|---|
| `target` | the name of the target |
| `scopes` | each a `name` and its `methods`, which are full gRPC method paths |

A scope name is 1 to 128 ASCII characters from 0x21 to 0x7E, and a method path
is as the token specification says. The whole request is at most 16 KiB, as
every request is ([Limits](#limits)), which holds some 250 method paths of 60
characters. A target with more than fit cannot register them.

The operator can mark scopes of a target: as for certificate callers only, or as
not to be held together with other scopes of it. A method of a marked scope is
in no other scope of the target. A mark covers what the target puts in the
marked scope: a method moved out of it is no longer covered.

Only the caller that the configuration names for the target is accepted. Anyone
else is `PERMISSION_DENIED`, for a target that does not exist too.

A registration replaces, at once, all that the target registered before. A scope
that the configuration lists and the request leaves out holds nothing. A scope
name that the configuration does not list for the target is ignored and named in
`ignored_scopes` of the response.

A request is `INVALID_ARGUMENT` when it names a scope twice, holds a malformed
name or method path, or puts a method of a marked scope into another scope too.
Scopes that are ignored are checked like the others. The status message says
what is wrong and names the scope, and what the target registered before stays.

After `UNAVAILABLE`, `DEADLINE_EXCEEDED` or `INTERNAL` a target retries as
[Refusals](#refusals) says. Any other refusal is repeated until the request or
the configuration changes.

The core keeps registrations in memory only. A registration does not expire: it
holds until the target registers again or the core restarts. A target MUST
register when it starts, and then again about every 30 seconds, moved by a
random amount of up to 5 seconds, so that a restarted core learns it. All
instances of a target MUST register the same scopes and methods. While they
differ, as during a rolling upgrade, the last registration holds.

With registrations:

- `Mint` grants a method when a scope that the caller is granted, for that
  target and tenant, holds it.
- While the target has not registered since the core started, `Mint` answers a
  caller that has a grant for that target and tenant with `UNAVAILABLE`, and the
  caller retries as after any `UNAVAILABLE` ([Refusals](#refusals)). The status
  message says that the target has not registered.
- `List` gives the methods as registered. A grant whose scopes hold nothing is
  listed with no method.

## Refusals

| gRPC status | Meaning |
|---|---|
| `UNAUTHENTICATED` | the credential is refused |
| `PERMISSION_DENIED` | something asked for is not granted |
| `INVALID_ARGUMENT` | the request is malformed, or its token would be too large |
| `RESOURCE_EXHAUSTED` | the request is larger than the core accepts |
| `INTERNAL` | the core failed, and logs why |
| `UNAVAILABLE` | the core cannot be reached or is stopping, or, once it serves `Register`, the target of a `Mint` has not registered |

The core does not say which part of a request was not granted. After
`PERMISSION_DENIED` from `Mint` a caller MAY call `List` to see what it is
granted. Asking `Mint` for the same again helps only after the configuration has
changed, which takes a restart of the core, or, once it serves `Register`, after
the target has registered again.

After `UNAVAILABLE`, `DEADLINE_EXCEEDED` or `INTERNAL` a caller MAY retry after
at least 1 and at most 30 seconds, waiting longer after each failure, by a
random amount, and no longer than its own deadline allows. A `Mint` that is
asked again returns another token.

## Limits

| What | Limit |
|---|---|
| a request message | 16 KiB |
| the headers of a request | 8 KiB |
| calls at once on one connection | 100 |
| connections to the core, all callers together | 256 |
| setting up a connection | 10 seconds |
| a connection without a call | closed after 5 minutes |
| the age of a connection | closed after about 30 minutes, with 30 seconds for the calls on it |

A caller opens a new connection when the core closes one. A secret caller's
token lives 60 seconds, so it asks about every 30 seconds for each token that it
goes on using.

## Secrets and tokens in logs

The core and a caller MUST NOT log or trace a secret or a token, and MUST NOT
return one except as the answer of `Mint`. The generated code of many protobuf
libraries prints every field of a message, so this includes the whole
`MintResponse`. The `debug_redact` option on `token` is only a hint, which a
library may ignore.
