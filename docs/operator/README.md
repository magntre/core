# Operating the core

The core reads one JSON file when it starts, which says who may get a token for
what (ADR 0003). [example.json](example.json) is a complete file. Its
thumbprint and digest are placeholders that match no credential.

The core does not serve requests yet: the commands below check the file and make
the values that go into it.

## The file

Nothing is allowed that the file does not list, and there are no wildcards. A
member that is unknown, repeated or spelled in another case makes the file
invalid. The file must not be writable by its group or others, because whoever
can write it can grant anything: `chmod 644` or stricter.

| Member | Meaning |
|---|---|
| `issuer` | the `iss` of every token |
| `targets[].name` | the `aud` of a token for this target |
| `targets[].address` | host and port, as listed to callers |
| `targets[].methods` | every full gRPC method path the target takes a token for |
| `targets[].certificateOnly` | optional: methods that only a certificate caller may hold |
| `targets[].separate` | optional: pairs of lists, `methods` and `from` |
| `callers[].name` | the `sub` of the caller's tokens |
| `callers[].certificates` | thumbprints of the caller's certificates |
| `callers[].secrets` | digests of the caller's secrets |
| `callers[].grants[]` | `target`, `tenants` and `methods`: each method for each tenant |

A thumbprint is the SHA-384 of a certificate in DER. A digest is the SHA-384 of
the 43 characters of a secret. Both are written in base64url without padding.

Names, the issuer and tenants are 1 to 128 ASCII characters from 0x21 to 0x7E.
A caller has certificates or secrets, not both. A thumbprint or digest is listed
once in the whole file. The grants of a caller add up.

`separate` means that no caller may hold a method of `methods` and also one of
`from`, counting all its grants, whichever target or tenant they are for. It
does not catch two callers whose credentials were given to one process.

## Commands

    magntre-core check <file>
    magntre-core thumbprint < certificate.pem
    magntre-core secret-digest < secret

`check` reads the file as the core does and prints every problem with its place,
without repeating a value. A file that does not decode (bad JSON, an unknown or
repeated member, a value of the wrong type) is the exception: only the first
such problem is reported, by its line. `check` exits with 1 when the file is
refused. It does not look at certificates, so it cannot tell that one has
expired.

`thumbprint` takes one caller certificate in PEM, not a chain and not a CA
certificate. It must have an ML-DSA-87 key and an ML-DSA-87 signature, and its
extended key usage must be client authentication and no other
(`extendedKeyUsage = clientAuth` in an OpenSSL extension file). A listed
certificate must also chain to the CA of caller certificates, which is
configured once the core serves requests.

## Credentials

A secret is 32 random bytes as 43 base64url characters. One way to make it:

    (umask 077; openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > secret)
    magntre-core secret-digest < secret

Give the secret to the caller, put only the digest in the file and delete your
copy. The caller sends it as `authorization: Secret <secret>`. A guessed secret
is not rate limited, so never choose one by hand.

To replace a certificate or a secret, add the new thumbprint or digest beside
the old one and restart, move the caller over, then remove the old one and
restart. To withdraw one, remove it and restart. Tokens already got with it work
until they expire.

A caller has one kind of credential. To move one from a secret to a certificate
without a gap, add a second caller with a new name and the same grants, move
over to it, then remove the first. Its tokens then carry the new name as `sub`.
