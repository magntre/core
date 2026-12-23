# tlsprofile

The [TLS rules of the token specification](../docs/spec/token.md#tls) in Go, for
the core and for Go plugins (ADR 0002). `Server` makes the configuration of a
server that accepts callers with and without a certificate.

Importing this package changes the whole process. Go has no setting for the
cipher suites of TLS 1.3, so the package overwrites the lists of `crypto/tls`:
every TLS 1.3 connection that the process accepts or makes, also outside this
package, uses TLS_AES_256_GCM_SHA384 only, and a peer without it is refused.

Go's FIPS 140-3 mode takes its suites from another list, which the package does
not change. In that mode the clients of the process are not narrowed, and a
server made by `Server` refuses a connection that negotiates another suite.

There is nothing here for the connecting side yet. A Go client has to restrict
the key exchange group and check the server's chain itself: importing the
package narrows only the suites.
