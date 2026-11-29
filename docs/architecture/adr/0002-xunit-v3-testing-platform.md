# 0002: xUnit v3 in Microsoft.Testing.Platform mode

Status: accepted (2026-11-29)

## Context

The solution has no tests yet and needs a test framework, which is a NuGet
package. What matters: actively maintained, thousands of unit tests running
in seconds (including on GitHub Actions), and easy to learn.

Facts that shaped the choice:

- On the .NET 10 SDK and later, `dotnet test` has two modes: VSTest (the
  default) and Microsoft.Testing.Platform (MTP). MTP is selected by a `test`
  section in `global.json` and applies to every test project in the solution.
  xUnit, MSTest, NUnit and TUnit all support it. xUnit v3 runs only in MTP
  mode.
- A throwaway experiment in the .NET 11 SDK container (5,000 trivial tests, 12
  cores, Docker on macOS, tests on the container's own filesystem, packages
  cached, median of 5 runs) gave test-run times of 2.2 s for MSTest 4.2 in MTP
  mode, 2.8 s for xUnit v3 in MTP mode, and about 3.7 s for MSTest and xUnit
  v2 in the older VSTest mode. Build took about 4 s for each. It was not run on
  a GitHub Actions runner.
- Usage in the JetBrains State of Developer Ecosystem 2025 survey: xUnit 48%,
  NUnit 45%, MSTest 16%.
- xUnit is Apache-2.0 and NUnit 3 is MIT. FluentAssertions v8 and later is
  commercially licensed.

## Decision

Use xUnit v3 (`xunit.v3`) in MTP mode, with the runner set in `global.json`.
Start with the framework's own asserts: no assertion, mocking or
property-testing library until one is justified separately. Each test package
gets a license record in `docs/dev/` in the PR that adds it, with an exact
pinned version.

## Consequences

- Every test project must use xUnit v3 and MTP. Tools that only support
  VSTest, such as some coverage collectors and IDE integrations, may lag, and
  are checked when needed.
- xUnit creates a new instance of the test class for each test, so setup goes
  in constructors and `IDisposable`. Test classes run in parallel by default,
  so before the first database test we need a rule for how parallel tests
  share Postgres. This ADR does not decide it.
- The measured speed difference to MSTest is small (about 0.6 s per 5,000
  tests) and was judged not to matter next to restore and build time.
- FluentAssertions v8 and later is excluded because of its license.

## Alternatives considered

- MSTest 4.x: maintained by Microsoft, fastest in the experiment, and the
  plainest style. Not chosen because its community is smaller (16% in the
  survey). A close call.
- NUnit: mature and widely used, but it had the highest per-test overhead in
  an independent benchmark and runs tests in parallel only when told to.
- TUnit: fastest in its own benchmarks, but young and led mainly by one
  maintainer, which is a risk for a core meant to last years.
- xUnit v2: runs only in the older VSTest mode and was slower there.
