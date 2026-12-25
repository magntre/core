# Token specification

The contract between the core, callers and verifiers. A change that breaks a
conforming implementation needs an ADR. A format that an existing verifier
would misread takes a new `typ`. The reasons are in ADR 0002.

The words MUST, MUST NOT and MAY have the meaning of RFC 2119.

A *caller* obtains a token from the core and sends it with a call. A *target*
receives the call, and its *verifier* decides whether to accept it.

## TLS

These rules hold for every connection to the core and between plugins.

- TLS 1.3 only, without early data (0-RTT) or session resumption.
- MLKEM1024 (FIPS 203) is the only key exchange group and
  TLS_AES_256_GCM_SHA384 the only cipher suite. A connection MUST NOT use
  another of either.
- Every certificate in a chain, the leaf included, has an ML-DSA-87 key and an
  ML-DSA-87 signature (FIPS 204), and the handshake is signed with ML-DSA-87.
  Each side MUST check the whole chain itself before it uses anything else about
  the peer's certificate.
- There are three separate CAs: one for the core's server certificate, which
  issues nothing else, one for plugin server certificates and one for caller
  certificates. Server certificates are for server authentication only, caller
  certificates for client authentication only: a caller's own certificate is not
  marked as a CA by its basic constraints, and it has the extended key usage
  extension with client authentication and nothing else.
- Whoever connects to the core verifies its certificate and name.
- A target accepts only TLS connections. It asks for the caller's certificate
  and verifies one that is presented against the CA of caller certificates. It
  accepts a connection without one, on which only a token without `cnf` passes.
  It refuses the connection when the certificate presented does not verify
  against that CA, is outside its dates or breaks these rules, and never goes
  on as if none had been presented. It refuses in the handshake where its TLS
  library allows it. Otherwise it judges the certificate before it reads or
  acts on anything the caller sent, before a protocol session or a handler
  exists, and closes the connection, so the caller sees a closed connection
  instead of a TLS alert. Either way it counts the refusal and logs why, under
  the same limit as other refusals.
- Before a caller sends a token, it verifies the target's server certificate
  against the CA of plugin server certificates, and its name against the host it
  connected to.

Many TLS libraries accept classical groups or certificates unless configured
otherwise. An implementation MUST NOT rely on the defaults.

Until the core moves to a Go release that completes every handshake
([ADR 0004](../architecture/adr/0004-the-core-serves-before-every-handshake-completes.md)),
a program written in Go cannot connect to a target built on some TLS libraries.

## Format

A token is a JSON Web Token (RFC 7519) as a compact JSON Web Signature
(RFC 7515), signed with ML-DSA-87 as RFC 9964 defines it: pure ML-DSA with an
empty context string. No other algorithm is accepted.

- The three parts are base64url without padding (RFC 4648, section 5). A part
  that is not the canonical base64url of its bytes, one with a line break
  included, makes the token malformed.
- The whole token is at most 8192 bytes.
- The header and the claims are JSON objects in UTF-8 without a byte order mark.
  A repeated member name in any object makes the token malformed. So does a
  surrogate that is not part of a pair in any name or string, written as a `\u`
  escape or not. Both rules cover the claims that a verifier ignores. A verifier
  whose JSON reader drops or replaces any of these checks the text itself.

### Header

Exactly these three members:

| Member | Value |
|---|---|
| `alg` | `ML-DSA-87` |
| `kid` | the thumbprint of the signing key (see Keys) |
| `typ` | `magntre+jwt`, or `magntre-restricted+jwt` for a [restricted](#restrictions) token |

### Claims

| Claim | Value |
|---|---|
| `iss` | string, the issuer named in the core's configuration |
| `aud` | string, not an array: the name of the one target |
| `sub` | string, the name of the caller |
| `tenant` | string, the one tenant |
| `methods` | array of 1 to 16 full gRPC method paths, `/package.Service/Method` |
| `iat` | integer, seconds since the epoch, when the core minted the token |
| `exp` | integer, seconds since the epoch |
| `jti` | string, 128 random bits in base64url |
| `cnf` | object, present when the caller authenticated with a certificate |
| `only` | array of rules, present in a [restricted](#restrictions) token and in no other |

`iss`, `aud`, `sub`, `tenant` and `jti` are 1 to 128 ASCII characters from 0x21
to 0x7E. `cnf` is an object with exactly one member, the string `x5t#S384`: the
base64url SHA-384, 64 characters, of the DER encoding of the caller's leaf
certificate. It is the confirmation of RFC 8705 with SHA-384, and this document
defines the member. Another way to confirm a caller takes a new `typ`.

An integer claim is a JSON number written without a fraction or an exponent,
from -9223372036854775808 to 9223372036854775807, or the token is malformed. A
verifier holds it exactly.
Every claim but `cnf` and `only` is required, and a required claim that is null
is malformed. A verifier ignores a claim it does not know, whatever its value,
and never ignores `cnf` or `only`.

A method path is `/`, a service, `/` and a method. The service is one or more
identifiers joined by dots, the method is one identifier, and an identifier is
`[A-Za-z_][A-Za-z0-9_]*`. A token lists at most 16 methods, and with long names
the limit of 8192 bytes allows fewer.

### Restrictions

A restricted token holds its caller to some values on every method it lists (ADR
0010). It has the `typ` `magntre-restricted+jwt` and the claim `only`. A token
with one and not the other is malformed.

    "only": [
      {"example.name": {"prefix": ["a."], "equals": ["b"]}},
      {"example.name": {"equals": ["c"]}, "example.kind": {"equals": ["x"]}}
    ]

`only` is an array of one or more rules. A rule is an object with one member or
more: the name of a *dimension*, 1 to 128 ASCII characters from 0x21 to 0x7E,
and its matcher. A matcher is an object with `equals`, `prefix` or both, and no
other member, each an array of one or more strings that are not empty. Anything
else in `only` makes the token malformed, so that a verifier never passes over a
kind of match that it does not know.

A value matches a matcher when it is one of `equals` or starts with one of
`prefix`, compared byte for byte as UTF-8. A rule passes an object when the
object has, for every dimension of the rule, a value that matches. An object
passes a token when one rule passes it.

What a dimension is checked against, and in which spelling, is said by the
contract of the plugin and not by this document.

### Lifetime

The lifetime is `exp - iat`. It MUST be more than 0 and at most 300 seconds for
a token with `cnf`, and at most 60 seconds for a token without.

## Minting

The core:

- takes `sub` from the authenticated caller, never from the request;
- adds `cnf` whenever the caller authenticated with a certificate;
- mints a token without `cnf` only for a caller that its configuration lists
  without a certificate;
- mints only for a target, tenant and methods that the caller is granted;
- mints a restricted token when the caller's grants hold it to values, as the
  [core's API](api.md#mint) says, and only for methods that the target has said
  enforce every dimension in `only`;
- refuses to mint a token that would pass 8192 bytes.

How a caller authenticates, the call that mints and its refusals are defined
with the [core's API](api.md).

The core and every verifier keep their clocks synchronised.

## Sending a token

A call carries exactly one gRPC metadata entry `authorization`. Its value is
the word `Bearer`, spelled with that capital, one space and the token.

A caller MAY use a token for any number of calls that its `methods` list allows.
It asks for a new one when fewer than 30 seconds remain, and drops its tokens
when its certificate changes. A retried call may
reach the target more than once; the token does not prevent that.

## Verifying

A verifier is configured with the issuer it expects, its own name, the address
of the core, the CA of the core's server certificate, the CA of caller
certificates and which of its methods enforce which dimensions. None of these
comes from a request.

A verifier checks in this order and reports the first failure.

| Check | Reason |
|---|---|
| A usable key set is held | `KEY_SET_UNAVAILABLE` |
| An `authorization` entry is present | `MISSING_TOKEN` |
| One entry, the `Bearer` form, size, three parts, encoding | `MALFORMED` |
| The header, `alg` and `typ` included | `MALFORMED` |
| `kid` names a key of the set | `UNKNOWN_KEY` |
| The signature verifies | `BAD_SIGNATURE` |
| The claims have the types and limits above | `MALFORMED` |
| The lifetime is more than 0 and within its limit | `BAD_LIFETIME` |
| Now is not after `exp` + 30 s | `EXPIRED` |
| `iat` is not after now + 30 s | `NOT_YET_VALID` |
| `iss` is the expected issuer | `WRONG_ISSUER` |
| `aud` is the verifier's own name | `WRONG_AUDIENCE` |
| With `cnf`: the connection presents that certificate | `BINDING_MISMATCH` |
| The called method is in `methods` | `METHOD_NOT_LISTED` |
| With `only`: the called method enforces every dimension it names | `RESTRICTION_NOT_ENFORCED` |

The 30 seconds allow for clock difference and do not count in the lifetime
limit. Strings are compared byte for byte.

The verifier takes the tenant only from the token, never from a field of a
request, and the target serves the call only within that tenant. It never accepts a call it cannot verify.

### Asking about an object

A method that enforces a dimension asks its verifier about each object it acts
on or returns, with all of that object's values at once, and does so before it
acts. A dimension without a value, or with an empty one, matches nothing. Where
a request names several objects, or several values of one dimension, each is
asked about, and one that does not pass refuses the call. A token without `only`
passes every object.

| Check | Reason |
|---|---|
| A rule of `only` passes the object | `RESTRICTED` |

The contract of the plugin says what a method that names no object, one that
lists them for example, does with a restricted token: return only what passes,
or refuse.

### Refusals

The gRPC status is `UNAVAILABLE` for `KEY_SET_UNAVAILABLE`,
`PERMISSION_DENIED` for `METHOD_NOT_LISTED`, `RESTRICTION_NOT_ENFORCED` and
`RESTRICTED`, and `UNAUTHENTICATED` for every other reason. The reason is sent
in the trailer `magntre-token-reason`.

After `EXPIRED` or `UNKNOWN_KEY` a caller MAY ask for a new token and try once
more. After `KEY_SET_UNAVAILABLE` it MAY retry the call, waiting longer each
time. No other reason is fixed by a new token.

A verifier counts each refusal with its reason and logs it. So that refusals
cannot fill its log, it MAY limit the lines, for each reason on its own and to
no fewer than one a second, and it then says in its next line for that reason
how many it left out. It takes claims into a log only after the signature
verified, and the log of such a refusal then holds `sub` and `jti`, and `iat`
and `exp` for `BAD_LIFETIME`, `EXPIRED` and `NOT_YET_VALID`. For
`RESTRICTION_NOT_ENFORCED` and `RESTRICTED` it also holds the names of the
dimensions, and never a value of an object or of `only`. It MUST NOT log, trace
or return a token.

## Keys

The core publishes its public keys as a JSON Web Key Set (RFC 7517), returned as
a string by `magntre.platform.v1.KeyService/GetKeys`, whose messages are in the
proto file of that package. The call needs no caller authentication.

Each key has `kty` `AKP`, `alg` `ML-DSA-87`, `pub` and `kid`. `pub` is the
ML-DSA public key of FIPS 204, 2592 bytes, in base64url, as RFC 9964 defines it.
`kid` is the RFC 7638 thumbprint with SHA-384 over exactly the members `alg`,
`kty` and `pub`, in that order:

    {"alg":"ML-DSA-87","kty":"AKP","pub":"<pub>"}

A verifier ignores a key of another type or algorithm, a key whose `pub` is not
such a public key in canonical base64url, and a key whose `kid` is not its
thumbprint. A fetch has failed when it returns a key with a `priv` member, no
key that is not ignored, or a document that is not a JSON object in UTF-8 with
an array `keys`, without a byte order mark, a repeated member name or a lone
surrogate anywhere in it.
A set is usable when it holds a key that is not ignored and its fetch started at
most 10 minutes ago.

A verifier:

- fetches the set at start and then every 5 minutes, earlier by a random amount
  of up to 30 seconds;
- fetches again on an unknown `kid`, at most once in 30 seconds, and checks the
  token against the new set; when no fetch is allowed, the answer is
  `UNKNOWN_KEY`. Only a fetch made for an unknown `kid` counts toward this,
  whether or not it succeeds, from the time it starts. A scheduled fetch and one
  tried again after a failure do not count;
- has one fetch in progress at a time, with a timeout of at most 10 seconds,
  and a call that needs it waits no longer than its own deadline, starting none
  of its own;
- keeps the last good set when a fetch fails, and tries again after at least 1
  and at most 30 seconds, waiting longer after each failure, by a random amount;
- MUST NOT use a set that is no longer usable.

While it has no usable set it reports that it is not ready.

### Rotation

To change the signing key, the operator publishes the new public key, waits at
least 10 minutes, signs with the new key, and keeps the old public key published
for at least 6 minutes more. A key that is no longer safe is instead removed
and replaced at once: verifiers fetch the new key when a token names it, and
tokens signed with the removed one stop passing within 10 minutes. A verifier
that fetched for an unknown `kid` shortly before the replacement answers
`UNKNOWN_KEY` to tokens of the new key until it may fetch again, at most 30
seconds later, so a caller's one retry can be refused too.

## Conformance

A verifier conforms when it follows this document and passes every case of the
[published test vectors](vectors/README.md). A case names the expected reason, so a verifier that
refuses a token for another reason fails it. The vectors cannot exercise TLS or
key fetching against a live core; the conformance runner does. Among what has to
be checked against a running target:

- a call with two `authorization` entries is refused as `MALFORMED`, also where
  a gRPC library hands over only the first;
- a connection is refused when its certificate is from another CA, is a CA
  certificate or has another extended key usage;
- a request sent together with such a certificate reaches no handler and gets
  no answer;
- a second connection does not resume the first, nor a refused one.
