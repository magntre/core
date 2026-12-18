# Package licenses

Every NuGet package, direct or transitive, has a record here before it lands
in the repo (AGENTS.md: a new package needs a stated reason and a license
check). `packages.lock.json` pins the exact versions, so this list can be
checked against it.

## Approved licenses

Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC, PostgreSQL. Anything else,
including a commercial or source-available license, needs a decision first.

## How to check a package

Read the `<license>` element of the package's `.nuspec` in the NuGet cache
(an SPDX expression such as `MIT`). The `.nuspec` is the source of truth, not a
web page or a blog post.

## Record

Direct packages carry a reason. Transitive packages are listed with the direct
package that brings them in.

| Package | Version | License | Why |
|---|---|---|---|
| `xunit.v3` | 4.0.3 | Apache-2.0 | Test framework, see ADR 0002 |
| `Microsoft.EntityFrameworkCore` | 11.0.1 | MIT | Database access with a global query filter and migrations, see ADR 0005 |
| `Npgsql.EntityFrameworkCore.PostgreSQL` | 11.0.0 | PostgreSQL | The EF Core provider for Postgres, see ADR 0005 |

Transitive packages of `xunit.v3` (all checked in the `.nuspec`):

| Package | Version | License |
|---|---|---|
| `xunit.v3.assert`, `xunit.v3.common`, `xunit.v3.core.mtp-v2`, `xunit.v3.extensibility.core`, `xunit.v3.mtp-v2`, `xunit.v3.runner.common`, `xunit.v3.runner.inproc.console` | 4.0.3 | Apache-2.0 |
| `xunit.analyzers` | 2.3.0 | Apache-2.0 |
| `Microsoft.Testing.Platform`, `Microsoft.Testing.Platform.MSBuild`, `Microsoft.Testing.Extensions.Telemetry`, `Microsoft.Testing.Extensions.TrxReport.Abstractions` | 2.5.2 | MIT |
| `Microsoft.ApplicationInsights` | 2.23.0 | MIT |
| `Microsoft.Bcl.AsyncInterfaces` | 6.0.0 | MIT |
| `Microsoft.Win32.Registry`, `System.Security.AccessControl` | 5.0.0, 6.0.1 | MIT |

Transitive packages of the two database packages (all checked in the `.nuspec`):

| Package | Version | License |
|---|---|---|
| `Microsoft.EntityFrameworkCore.Abstractions`, `Microsoft.EntityFrameworkCore.Analyzers` | 11.0.1 | MIT |
| `Microsoft.EntityFrameworkCore.Relational` | 11.0.0 | MIT |
| `Microsoft.Extensions.Caching.Memory`, `Microsoft.Extensions.DependencyInjection`, `Microsoft.Extensions.Logging` | 11.0.1 | MIT |
| `Npgsql` | 11.0.0 | PostgreSQL |

## Telemetry

The test platform brings a telemetry extension. It is switched off in the tool
container by `DOTNET_CLI_TELEMETRY_OPTOUT` and `TESTINGPLATFORM_TELEMETRY_OPTOUT`
in `compose.yaml`. Outside the container, set the same variables.
