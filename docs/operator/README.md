# Operating the core

The core reads one JSON file when it starts, and again when told to
([Reloading](#reloading)), which says who may get a token for what (ADR 0003,
ADR 0009). [example.json](example.json) is a complete file. Its
thumbprint and digest are placeholders that match no credential, and the files
it names are yours to make.

`serve` answers the core API from it, and the other commands below check the
file and make the values that go into it.

## The file

Nothing is granted that the file does not list, and there are no wildcards. The
file names scopes, not methods: each target says itself which of its methods a
scope holds ([Registration](#registration)). A member that is unknown, repeated
or spelled in another case makes the file invalid. The file must not be writable
by its group or others, because whoever can write it can grant anything:
`chmod 644` or stricter.

| Member | Meaning |
|---|---|
| `issuer` | the `iss` of every token |
| `targets[].name` | the `aud` of a token for this target |
| `targets[].address` | host and port, as listed to callers |
| `targets[].registeredBy` | the name of the one caller that may register the target |
| `targets[].scopes` | the names of the scopes the target may have |
| `targets[].certificateOnly` | optional: scopes that only a certificate caller may hold |
| `targets[].separate` | optional: pairs of lists of scopes, `scopes` and `from` |
| `callers[].name` | the `sub` of the caller's tokens |
| `callers[].certificates` | thumbprints of the caller's certificates |
| `callers[].secrets` | digests of the caller's secrets |
| `callers[].grants[]` | `target`, `tenants` and `scopes`: each scope for each tenant |
| `callers[].grants[].only` | optional: the values the grant holds the caller to ([Restrictions](#restrictions)) |

A thumbprint is the SHA-384 of a certificate in DER. A digest is the SHA-384 of
the 43 characters of a secret. Both are written in base64url without padding.

Names, scope names, the issuer and tenants are 1 to 128 ASCII characters from
0x21 to 0x7E. A caller has certificates or secrets, not both. A thumbprint or
digest is listed once in the whole file. The grants of a caller add up.

`separate` means that no caller may hold a scope of `scopes` and also one of
`from`, counting all its grants for that target, whichever tenant they are for.
It does not reach across targets, and it does not catch two callers whose
credentials were given to one process.

A mark covers what the target puts in a marked scope. A method that the target
moves to another scope is no longer covered, and the log says that it moved.

## Restrictions

A grant with `only` holds the caller to some values on the methods its scopes
hold
([ADR 0010](../architecture/adr/0010-grants-can-hold-a-caller-to-some-values.md)):

```json
{
  "target": "records",
  "tenants": ["tenant-a"],
  "scopes": ["write"],
  "only": { "example.name": { "prefix": ["a."], "equals": ["b"] } }
}
```

`only` names one or more *dimensions*. The contract of the target says which
there are and what each is checked against. A dimension has `equals`, `prefix`
or both, and a value passes when it is one of `equals` or starts with one of
`prefix`, byte for byte. There are no wildcards or negation.

- Grant by prefix where you can rather than list values, and end a prefix with
  the separator of the names: `a` also takes in `ab`.
- To require two dimensions, put both in one `only`. Two grants that restrict
  different dimensions allow what passes either.
- Grants add up. A method that any grant of the caller gives without `only` for
  that tenant is not restricted, whatever another grant says.
- The `only` of all grants of one caller for one target and tenant, as the array
  a token carries in compact JSON, take at most 512 bytes.
- A token holds one restriction. A caller whose methods are restricted
  differently asks for them apart.
- The core mints a restricted token only for methods that the target has
  registered as enforcing every dimension, and logs a refusal that names the
  dimension. `check` cannot tell this.
- The target checks the values. The core sees no request.
- A grant that you narrow takes effect as tokens minted before expire.

## Registration

A target tells the running core which methods each of its scopes holds, and
which of its methods enforce which dimensions of a restriction
([`Register`](../spec/api.md#register)), authenticating as the caller that
`registeredBy` names. That caller needs no grant. The core keeps this in memory
only, so after a restart, or a [reload](#reloading) that drops a registration,
it mints nothing for a target until the target has registered again, which a
target does about every 30 seconds. A target changes
what its scopes hold without you: read the log to see it. Whoever holds the
credential of that caller decides what the scopes hold, marked ones included.

## The server

The member `server` says where the core listens and names the files it serves
with. `serve` needs it, and `check` reads the files too when it is there.

| Member | Meaning |
|---|---|
| `server.listen` | the host and port to listen on |
| `server.certificate` | the server certificate, then the certificates that issued it |
| `server.key` | the private key of the server certificate |
| `server.callerCAs` | the CA certificates that caller certificates chain to |
| `server.signingKey` | the private key that signs tokens |
| `server.publishedKeys` | optional: a list of public key files to publish as well as the public key of `server.signingKey`, which is always published |

Every path is absolute and every file is PEM. A private key is in PKCS#8, not
encrypted, ML-DSA-87 in the seed only form, and gives its group and others no
permission: `chmod 600` or stricter. No other file named here may be writable by
its group or others. Protect the directories too: whoever can replace one of
these files controls the core.

With OpenSSL 3.5 or later, a private key and its public key are made so:

```sh
(umask 077; openssl genpkey -algorithm ML-DSA-87 \
    -provparam ml-dsa.output_formats=seed-only -out signing.key)
openssl pkey -in signing.key -pubout -out signing.pub
```

Make each signing key new, use it for nothing else and destroy its private key
when it is retired. `check` refuses a signing or published key that is the key
of a certificate in `server.certificate` or `server.callerCAs`; it cannot see
other uses of a key.

The certificates have to keep these rules:

- Every certificate in `server.certificate` and `server.callerCAs` has an
  ML-DSA-87 key and an ML-DSA-87 signature.
- The server certificate is within its dates, is not a CA certificate, and its
  extended key usage is server authentication and no other. Callers check its
  name against the host they connect to.
- Its CA issues nothing else: `server.certificate` must not chain to a
  certificate in `server.callerCAs`.
- Every certificate in `server.callerCAs` is a CA certificate.

To renew the server certificate, replace the files, run `check` and restart.

### Making the certificates

There are three CAs, each of which issues nothing else: one for the certificate
of the core, one for those of targets and one for those of callers
([the token specification](../spec/token.md#tls)). The CA keys stay on a host
that runs neither the core, a target nor a caller. Every other private key is
made where it is used and never leaves: its host sends a request, and gets a
certificate back. All this takes OpenSSL 3.5 or later.

In each shell that makes a key, run first:

```sh
umask 077
key() {
    openssl genpkey -algorithm ML-DSA-87 \
        -provparam ml-dsa.output_formats=seed-only "$@"
}
```

On the CA host, where `-aes256` asks for a passphrase for each CA key:

```sh
for ca in server-ca plugin-ca caller-ca; do
    key -aes256 -out "$ca.key"
    openssl req -x509 -new -key "$ca.key" -days 3650 -subj "/CN=$ca" \
        -addext basicConstraints=critical,CA:TRUE \
        -addext keyUsage=critical,keyCertSign -out "$ca.crt"
done
```

On the core's host:

```sh
key -out server.key
openssl req -new -key server.key -subj /CN=core -out server.csr
```

On the CA host, with the name that callers and targets connect to in place of
`core.example.com` (`IP:` for an address):

```sh
printf '%s\n' basicConstraints=critical,CA:FALSE extendedKeyUsage=serverAuth \
    subjectAltName=DNS:core.example.com > server.ext
openssl x509 -req -in server.csr -CA server-ca.crt -CAkey server-ca.key \
    -days 397 -extfile server.ext -out server.crt
cat server.crt server-ca.crt > server-chain.crt
```

A target gets its certificate the same way, with its own name and signed by
`plugin-ca`. A caller, here one named `reports`, makes its key and request:

```sh
key -out reports.key
openssl req -new -key reports.key -subj /CN=reports -out reports.csr
```

On the CA host, sign the request and compute the thumbprint for the file:

```sh
printf '%s\n' basicConstraints=critical,CA:FALSE \
    extendedKeyUsage=clientAuth > caller.ext
openssl x509 -req -in reports.csr -CA caller-ca.crt -CAkey caller-ca.key \
    -days 397 -extfile caller.ext -out reports.crt
magntre-core thumbprint < reports.crt
```

| File | Where it goes |
|---|---|
| `server-chain.crt` | the core: `server.certificate` |
| `server-ca.crt` | every caller and target, to verify the core |
| `plugin-ca.crt` | every caller, to verify targets |
| `caller-ca.crt` | the core: `server.callerCAs`; every target, to verify callers |
| `reports.crt` | back to the caller |

The certificates hold nothing secret, so `chmod 644` lets the core read them
under another user. The names in `-subj` mean nothing to the core. Before a
certificate ends, make a new key and request and have it signed: the thumbprint
of a caller's new one is listed beside the old one
([Credentials](#credentials)).

### Replacing the signing key

Verifiers keep the published keys for a while, so a new key is published before
it signs. Run `check` before every restart, and count each wait from when the
core is up again.

1. Make the new key, add its public key to `server.publishedKeys`, restart and
   wait 10 minutes.
2. Name the new key in `server.signingKey`, put the old public key in
   `server.publishedKeys` in place of the new one, restart and wait 6 minutes.
3. Remove the old public key and restart.

A key that is no longer safe is instead replaced at once: name the new key in
`server.signingKey`, publish the old one nowhere and restart. Tokens signed with
it stop passing within 10 minutes. For up to 30 seconds a verifier may also
refuse tokens of the new key as `UNKNOWN_KEY`; that does not mean the
replacement failed.

## Running the server

```sh
magntre-core serve <file>
```

`serve` answers [the core API](../spec/api.md) until it gets SIGINT or SIGTERM,
and then gives the calls in progress 5 seconds. A change of callers, grants or
targets is applied by a [reload](#reloading), and any other change to the
configuration or to a file takes a restart. Keep the clock synchronised: tokens
and certificates are dated.

Whoever can reach the port can use up its 256 connections, so it must not be
reachable from untrusted hosts. There is no health service: to see that
the core is up, run `magntre-core status <file>` beside it (see
[Commands](#commands)).

It logs to standard error, one JSON object a line, apart from errors of the gRPC
library, which are plain text:

- at the start, the address, the ids of the published keys, the numbers of
  targets and callers and the SHA-384 of the configuration file;
- each reload, with the same numbers and SHA-384 and the targets whose
  registration it dropped, and each refused reload, with why;
- at the start and every day, when each certificate of `server` expires, as a
  warning when that is less than 30 days away;
- each token it mints: caller, target, tenant, `jti`, lifetime, the dimensions
  a restricted token is held to and, for a certificate caller, when its
  certificate expires;
- each answered `List`: the caller and the number of targets;
- the first registration of each target since the core started or a reload
  dropped its registration, each scope and each dimension that a registration
  changes, with the methods added and removed, and, at every registration that
  has any, the scope names that the file does not list;
- each refusal with its reason. Refused credentials and failed handshakes,
  which anyone can cause, are limited to 10 lines a second for each reason, and
  a later line of that reason says how many were left out.

No line holds a secret or a token.

`serve` does not start, and `check` fails, when `GRPC_BINARY_LOG_FILTER` is set,
when `GODEBUG` has `http2debug`, both of which would write what connections
carry, or in Go's FIPS 140-3 mode
([ADR 0006](../architecture/adr/0006-the-core-does-not-run-in-fips-140-3-mode.md)).
`check` sees only its own environment.

## Reloading

On `SIGHUP` the core reads the configuration file again and applies its callers,
grants and targets without stopping
([ADR 0009](../architecture/adr/0009-the-configuration-is-read-again-on-a-signal.md)).
One command sends it, and in a container so does the second line:

```sh
magntre-core reload [file]
docker exec <container> /magntre-core reload
```

`reload` looks for a running core: a process of the user that runs the command,
which runs this same program with `serve`. So run it as the user that runs the
core. It needs a file only to choose between several cores. It reads the file
that the core serves as a reload does, sends nothing if that is refused, and
prints the process id and the SHA-384 of the file. It exits with 0 when the
signal was sent, which does not mean that the core applied the file, and with 1
when nothing was sent.

It works on Linux, and does not find a core whose program was replaced since it
started. The signal can then be sent in another way:

```sh
kill -HUP <process id>
docker kill --signal=HUP <container>
```

The signal returns nothing, so read the log. `configuration reloaded` says that
the file was applied, and `configuration refused` that the core kept what it had,
and why. Both give the SHA-384 of the file that was read, which
`openssl dgst -sha384 <file>` prints for yours: if the two differ, the core read
something else. A file that the core could not read has none.

Run `check` first after changing a certificate or key file or `server`, because
neither a reload nor `reload` reads the files that `server` names. A reload also
refuses a file that changes `issuer` or anything in `server`, which neither
command can see, because they do not compare with what runs. Those changes take a
restart, and so does a replaced certificate or key file.

A credential that you remove is refused from the next request, on open
connections too. Tokens already got with it work until they expire. Withdraw a
leaked credential in an edit of its own, so that nothing else can get the file
refused, and if the reload is refused all the same, restart: the core then either
applies the file on disk or does not start.

A target keeps what it registered while its scope names, its marks and the caller
that may register it are the same and that caller has lost no credential.
Otherwise nothing is minted for it until it registers again, for up to about
35 seconds, and `configuration reloaded` names it in `droppedRegistrations`.

A reload closes no connection, so a caller learns of a new grant only by asking
again. A core run from a terminal reloads, and lives on, when the terminal
closes.

## Running in a container

The repository builds an image of the core. None is published, so build it from
a commit, named by its full 64-character hash:

```sh
docker build -t magntre-core https://github.com/magntre/core.git#<commit>
```

The image holds the core and its license, runs as the user 65532 and starts
`serve /etc/magntre-core/config.json`. Mount the configuration and the files it
names read-only under `/etc/magntre-core/`, as a directory: a configuration file
mounted alone stays the old one when an editor replaces it, and a reload reads
that.

```sh
docker run -v <directory>:/etc/magntre-core:ro -p 127.0.0.1:8443:8443 \
    --log-opt max-size=100m --log-opt max-file=5 magntre-core
```

The process has to be able to read the files, and a private key is readable by
its owner only: make 65532 the owner of the keys, or run the container with
`--user` set to their owner. The host in `server.listen` must be one the
container can be reached on, such as `0.0.0.0`, and the port there is the one to
publish. The limits on the log keep it from filling the disk.

The other commands run through the image too:

```sh
docker run --rm -v <directory>:/etc/magntre-core:ro magntre-core \
    check /etc/magntre-core/config.json
docker run --rm -i magntre-core secret-digest < secret
```

## Resource needs

Measured in a container, with the core held to one CPU of an Intel i7-10700K
(x86-64) and callers that use secrets: 256 connections and up to 2,048 tokens
asked for at once, for ten seconds at each step. One run had a file of one target
and three callers, another 50 targets and 1,000 callers. Their memory differed by
a few MiB. Take the figures as sizes, not as promises.

| | |
|---|---|
| Binary | about 13 MB |
| Memory, just started | under 20 MiB |
| Memory, 256 idle connections | about 40 MiB |
| Memory, minting without pause | at most 64 MiB |
| CPU for one token | 1 to 2 ms |
| Tokens a second | 550 to 850 |
| CPU for a new connection and one token | 3 to 5 ms |

A limit of 128 MiB of memory and one CPU leaves room for a small system.

The core writes no file. Its disk need is the log: each token is one line of
about 200 bytes in the same test, more with long names. So 10 tokens a second are
about 170 MB a day, and 850 a second about 15 GB, which the limits in
[Running in a container](#running-in-a-container) keep for under an hour. Send
the log elsewhere if you need it for longer.

## Upgrading and going back

There are no releases yet: a version of the core is a commit. Tag each image you
build with its commit, and keep the one that runs until the new one has proved
itself:

```sh
docker build -t magntre-core:<commit> https://github.com/magntre/core.git#<commit>
docker run --rm -v <directory>:/etc/magntre-core:ro magntre-core:<commit> \
    check /etc/magntre-core/config.json
```

Read what changed between the two commits, in this guide above all, and once
`check` accepts your files with the new image, stop the core and start that
image as before. There is one instance, so no token is minted between the two,
for a few seconds, and then none for a target until it has registered again,
which a running target does within about 35 seconds. Targets verify tokens
without the core, so tokens already minted keep working while the signing key is
the same.

To go back, start the old image the same way, after `check` with it on the files
as they are now. An older core refuses a member of the file that it does not
know. Do not just delete such a member to get the file accepted: removing a
restriction or a mark gives callers more than before. Remove the grant it
belongs to, or the scope, instead.

## Commands

```sh
magntre-core serve <file>
magntre-core check <file>
magntre-core status <file>
magntre-core reload [file]
magntre-core thumbprint < certificate.pem
magntre-core secret-digest < secret
```

`check` reads the file as the core does and prints every problem with its place,
without repeating a value. A file that does not decode (bad JSON, an unknown or
repeated member, a value of the wrong type) is the exception: only the first
such problem is reported, by its line. `check` exits with 1 when the file is
refused.

With a `server` member `check` also reads the files it names, and prints the
ids of the published keys and when each certificate of `server` expires. It
refuses a server certificate outside its dates, but only prints the date of a CA
of callers. It does not see the callers' certificates, so it cannot tell that one
of them has expired. Run it as the user that runs the core.

`status` asks the running core whether it serves the certificate that
`server.certificate` of the file names. It connects to `server.listen` (on the
loopback address where that is `0.0.0.0` or `::`), makes a TLS handshake as a
client without a certificate, and closes: no credential is used, and a check
that passes is not logged. It exits with 0 and prints when the certificate expires, or with 1
when nothing answers within five seconds, the certificate is expired, or the
core presents another one, as it does between replacing the files and
restarting. It reads only the file and the certificate, not the keys. It does not
show that a token can be minted. The image has no shell, so a health check of a
container runs it directly: `/magntre-core status /path/to/the/file`.

`thumbprint` takes one caller certificate in PEM, not a chain and not a CA
certificate. It must have an ML-DSA-87 key and an ML-DSA-87 signature, and its
extended key usage must be client authentication and no other
(`extendedKeyUsage = clientAuth` in an OpenSSL extension file). A listed
certificate must also chain to a CA in `server.callerCAs`.

## Credentials

A secret is 32 random bytes as 43 base64url characters. One way to make it:

```sh
(umask 077; openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' > secret)
magntre-core secret-digest < secret
```

Give the secret to the caller, put only the digest in the file and delete your
copy. The caller sends it as `authorization: Secret <secret>`. A guessed secret
is not rate limited, so never choose one by hand.

To replace a certificate or a secret, add the new thumbprint or digest beside
the old one and reload, move the caller over, then remove the old one and
reload. To withdraw one, remove it and reload. Tokens already got with it work
until they expire. Removing a credential of a caller that registers a target
also drops what the target registered ([Reloading](#reloading)).

Some TLS libraries send no certificate to the Go release the core is built
with ([the core API](../spec/api.md#authentication)). A caller built on one can
be given a secret in place of its certificates until that changes. Its tokens
are then not bound to a certificate, and it cannot hold a scope in
`certificateOnly`.

A caller has one kind of credential. To move one from a secret to a certificate
without a gap, add a second caller with a new name and the same grants, move
over to it, then remove the first. Its tokens then carry the new name as `sub`.
`registeredBy` names one caller, so change it just before the target moves over:
the reload drops what the target registered, and nothing is minted for it until
the new caller has registered.

## Backup and restore

The core has no database, and what targets register is held in memory only. All
there is to keep is files. Copy them after every change:

| Keep | Why |
|---|---|
| the configuration file | nothing else records who is granted what |
| the files of `server.certificate`, `server.callerCAs` and `server.publishedKeys` | they hold nothing secret |
| the private keys of the CAs, which the core does not read | kept apart from the rest: without them no certificate can be renewed, and new CAs have to be given to every caller and target |

`server.key` and `server.signingKey` need no backup, because both can be made
again: the CA issues a new server certificate, and a lost signing key is replaced
as [an unsafe one](#replacing-the-signing-key) is, after which tokens signed with
it stop passing. Each copy of a private key is one more place to steal it from,
so encrypt the copies you do keep, and destroy them too when the key is retired.
Secrets of callers are not the core's to keep, since the file holds their digests
only.

To restore:

1. Put the files back at the paths that the configuration names, with the owner
   and permissions that [The server](#the-server) asks for. Where you have no
   copy of `server.key`, make a new one and have the CA issue a new server
   certificate for it. Make a new signing key likewise.
2. Make every change to the configuration that came after the copy. An old copy
   gives back credentials and grants that were withdrawn and restrictions as
   wide as they were before you narrowed them, and lacks what was added.
3. A signing key that was replaced because it was no longer safe stays gone: do
   not sign with it, and take its public key out of `server.publishedKeys`, which
   an old copy of the configuration may still name it in.
4. Run `check`, then start the core.

Nothing is minted for a target until it has registered again, which a running
target does within about 35 seconds. A backup that has never been restored may
not work, so try one on another host, where no caller or target reaches it.
