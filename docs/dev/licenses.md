# Module licenses

Every module, direct or indirect, is recorded here before it lands, with its
pinned version, its license and, for a direct one, the reason for it.

## Approved licenses

Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC. Anything else needs a
decision first. Read the license file of the module at the pinned version.

## Record

One row for each module that `go.mod` requires. A test compares the two, and
fails on a module without a row, a row without a module, another version, a
license that is not approved, a direct module without a reason and any
`replace` line. It does not read license files.

| Module | Version | License | Reason |
|---|---|---|---|
