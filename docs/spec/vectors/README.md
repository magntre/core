# Token test vectors

Cases for the [token specification](../token.md). A verifier runs every case of
both files and must reach the stated result, with the stated reason.

- `token.json`: the cases per reason, limit and grammar rule, written by the Go
  code.
- `openssl.json`: tokens signed outside Go, with OpenSSL 3.5.

Everything here is test data. The private keys were discarded when the files were
made. Do not trust these keys or certificates for anything else.

## File

Both files have the same members, the optional one aside.

| Member | Type | Value |
|---|---|---|
| `version` | integer | the same in both files; goes up when a case is added, removed or changed |
| `issuer` | string | the issuer the verifier expects |
| `audience` | string | the verifier's own name |
| `now` | integer | the verifier's clock for every case, seconds since the epoch |
| `dimensions` | object | the name of a dimension to the array of methods that enforce it |
| `certificates` | object | name to the DER encoding of an X.509 certificate, base64url without padding |
| `keySets` | object | name to a JSON Web Key Set as the core publishes it, or `null` |
| `keySetTexts` | object, optional | name to the text of a key set document, exactly as a fetch returns it, for documents that a JSON object cannot show |
| `cases` | array | the cases |

Every other certificate is issued by the certificate `authority`.

## Case

| Member | Type | Value |
|---|---|---|
| `name` | string | unique across both files |
| `authorization` | array of strings | the values of the call's `authorization` metadata entries, in order |
| `method` | string | the full gRPC path of the called method |
| `object` | object, optional | dimension to value: the object that is asked about once the call is accepted |
| `certificate` | string, optional | a name in `certificates`: the leaf the caller presented and the target verified; absent when none was presented |
| `keySet` | string | a name in `keySets` or in `keySetTexts`, never in both |
| `keySetAge` | integer, optional | seconds between the start of the key set's fetch and `now`; absent means 0 |
| `reason` | string, optional | the expected refusal; absent when the token is accepted |
| `claims` | object | present when the case has no `reason`, and only then: the claims the verifier returns |

## Running a case

A runner fails a file whose `version` it was not written for, and a case whose
`keySet` names nothing.

1. Make a verifier for `issuer` and `audience`, with its clock at `now`, whose
   methods enforce the dimensions of `dimensions`.
2. Give it the key set `keySets[keySet]`, or the text `keySetTexts[keySet]`,
   fetched `keySetAge` seconds before `now`. When the value is `null`, or the fetch of that document would fail (the
   specification says when, for example a `priv` member or no key the verifier
   may use), the verifier holds no set. Every fetch the verifier makes returns
   that document with that age.
3. Verify a call with `authorization`, `method` and the connection. With
   `certificate`, the verified chain is that certificate followed by
   `authority`.
4. When the call is accepted and the case has `object`, ask the verifier about
   it; an empty object is asked about too.
5. Compare the reason, of the call or of the object.
6. For an accepted case, compare the claims. A verifier returns every claim
   that the specification's claims table lists and the token carries, and no
   other. `claims` holds them under the same names and JSON types: `iat` and
   `exp` are integers, `methods` is an array of strings in the token's order,
   `cnf`, when the token has one, is an object with the one member `x5t#S384`,
   and `only`, when the token has one, is as in the token. Write what your
   verifier returns in that form; the order of members does not matter.

The vectors do not cover TLS itself, so no case presents a certificate that
fails verification; the specification lists that under
[Conformance](../token.md#conformance).

## Changing them

`token.json` is written from the case table in `token/verifier_test.go` with
fresh keys, and CI only reads it:

    ./dev go test ./token -run TestUpdateVectors -update-vectors

A change to any case raises `vectorVersion` in `token/vectors_test.go` and
`version` in `openssl.json`. A test fails until `vectorDigest`, beside
`vectorVersion`, names the new cases of both files.

`openssl.json` was made with `openssl genpkey -algorithm ML-DSA-87` and
`openssl pkeyutl -sign -rawin` over the first two parts of the token joined by a
dot. It is replaced only by hand.
