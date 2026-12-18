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
| `Microsoft.EntityFrameworkCore.Relational` | 11.0.1 | MIT | Named directly so that the persistence project and the projects that use it resolve the same version, which the Design package would otherwise raise for the first only |
| `Microsoft.EntityFrameworkCore.Design` | 11.0.1 | MIT | Design-time only (`PrivateAssets="all"`): `dotnet ef` builds migrations from the model, see ADR 0007 |
| `Npgsql.EntityFrameworkCore.PostgreSQL` | 11.0.0 | PostgreSQL | The EF Core provider for Postgres, see ADR 0005 |
| `dotnet-ef` (tool, `.config/dotnet-tools.json`) | 11.0.1 | MIT | Scaffolds migrations, run only through `./dev`; its version matches the Design package |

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
| `Microsoft.Extensions.Caching.Memory`, `Microsoft.Extensions.DependencyInjection`, `Microsoft.Extensions.Logging` | 11.0.1 | MIT |
| `Npgsql` | 11.0.0 | PostgreSQL |

Transitive packages of `Microsoft.EntityFrameworkCore.Design`, which never reach the server or the other projects (all checked in the `.nuspec`):

| Package | Version | License |
|---|---|---|
| `Humanizer.Core` | 3.0.10 | MIT |
| `Microsoft.Build.Framework`, `Microsoft.NET.StringTools` | 18.9.6 | MIT |
| `Microsoft.CodeAnalysis.Analyzers` | 5.9.0-1.26328.17 | MIT |
| `Microsoft.CodeAnalysis.Common`, `Microsoft.CodeAnalysis.CSharp`, `Microsoft.CodeAnalysis.CSharp.Workspaces`, `Microsoft.CodeAnalysis.Workspaces.Common`, `Microsoft.CodeAnalysis.Workspaces.MSBuild` | 5.9.0 | MIT |
| `Microsoft.Extensions.DependencyModel` | 11.0.1 | MIT |
| `Microsoft.VisualStudio.SolutionPersistence` | 1.0.52 | MIT |
| `Mono.TextTemplating` | 3.0.0 | MIT |
| `System.CodeDom` | 6.0.0 | MIT |
| `System.Composition`, `.AttributedModel`, `.Convention`, `.Hosting`, `.Runtime`, `.TypedParts` | 10.0.1 | MIT |

## Telemetry

The test platform brings a telemetry extension. It is switched off in the tool
container by `DOTNET_CLI_TELEMETRY_OPTOUT` and `TESTINGPLATFORM_TELEMETRY_OPTOUT`
in `compose.yaml`. Outside the container, set the same variables.
