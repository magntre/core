# 0001: Target .NET 11

Status: accepted (2026-11-29)

## Context

The core needs a .NET version to build and run on. .NET 11 (STS) has shipped
(SDK 11.0.100). Per the official release data, .NET 10 (LTS) and .NET 11 (STS)
both reach end of support on 2028-11-14, so STS gives no shorter window. The
next LTS, .NET 12, is expected around Nov 2027.

## Decision

Target .NET 11. Pin the SDK image to `mcr.microsoft.com/dotnet/sdk:11.0`.

## Consequences

- Migration to .NET 12 (LTS) should be a one-step upgrade from 11, and must
  land before 2028-11-14.
- Less field experience with 11 than with 10, which is a year older.
- Every NuGet package needs a .NET 11-compatible release, checked when added.

## Alternatives considered

- .NET 10 (LTS): same end-of-support date and more settled, but it adds a
  version to migrate across to reach 12.
