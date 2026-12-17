# ADR-011 — Specification 4.8.1: Identifiers as Typed Data, Instruction Lanes

| Field | Value |
|---|---|
| Status | Accepted — 2026-12-17; amends ADR-010 (what a message may name) |
| Component | kariricode/authorization 5.1 |
| Standards | KaririCode Specification 4.8.1 §8.4, §13.4, §19.8, §32.3; errata E-047, E-073 … E-078, E-091, E-093, E-094 |
| Related | ADR-007; ADR-010 |

## Context

KaririCode Specification 4.8.1 asks each named constructor of a failure to
state one rule in a fixed text and to take no part of it from its caller;
what a handler needs is typed data, and a rejected value never reaches the
message (§8.4, E-047, E-073). It asks each inline override to be fixed at its
source or to name the tool limitation beside it (E-077), and each component
on the request path to declare instruction lanes (§13.4, E-078).

5.0.0 let a message name the identifiers the configuration rejected or
could not find (ADR-010): a duplicated policy name, a role that inherits
from itself, the roles of a cycle, a malformed permission, the resource type
or policy name with no policy. A handler could read them only by parsing the
message. Two inline `@var` tags gave a reason without the tool limitation,
and `can()`, which an application calls for the requests it serves, had no
lane.

## Decision

1. **Identifiers as typed data.** The messages of `duplicatePolicyName()`,
   `selfInheritance()`, `roleCycle()`, `malformedPermission()`,
   `PolicyNotFoundException::forResourceType()` and `byName()` state their
   rule only. The identifiers are typed properties: `$policyName`, `$role`,
   `$cycle`, `$permission`, `$resourceType`. `emptyRequirement()` keeps the
   attribute in its text, since the attribute is one of the package's own
   (`RequiresRole`, `RequiresScope`…), and carries it as `$attribute` too.
   Signatures and codes do not change.
2. **Inline overrides.** `LoggingBridge` reads the tenant claim through a
   typed helper instead of an annotated local. The `@var T|null` of
   `CacheBridge::remember()` stays with its limitation named: PSR-16's
   `get()` returns `mixed`, and no tool can tie a cached value's type to its
   key.
3. **What waits for 6.0.0.** A class for each failure:
   `InvalidConfigurationException` carries eleven codes,
   `InvalidContextException` and `PolicyNotFoundException` two each
   (`ExceptionShapeTest` lists them exactly). An empty action (7340) is a
   defect of the calling code, so its class takes `Configuration`; a
   malformed resource reference (7341) stays `Validation`, since
   `ResourceIdentifier::parse()` may read a reference a request sent.
4. **Instruction lanes.** `authorization-policy` asks 1,000 times per pass
   whether a user may update a post through a type policy;
   `authorization-rbac` asks 1,000 times whether a user may read or delete an
   invoice through the RBAC fallback, with no policy registered. Both read
   every decision (E-094) and fail when a count differs from the expected
   one. `tools/quality/devkit-instructions.json` holds the baseline,
   instructions per steady pass on PHP 8.4.28:

   | Lane / mode | 5.1.0 (baseline) | 5.0.0, same lanes |
   |---|---|---|
   | authorization-policy / opcache | 34,249,561 | 34,249,561 |
   | authorization-policy / jit | 27,913,055 | 27,881,055 |
   | authorization-rbac / opcache | 27,903,066 | 27,903,066 |
   | authorization-rbac / jit | 23,340,527 | 23,340,527 |

   The runs set `opcache.file_update_protection=0` through
   `PHP_INI_SCAN_DIR`: with its default of 2 seconds, Devkit 1.9.0 can count
   about 240,000 more instructions in the first lane of a run.

## Alternatives Considered

| Alternative | Why not |
|---|---|
| Keep the identifiers in the messages | the caller would write part of the text, and a rejected value would reach it (E-047) |
| Move 7340 to `Configuration` now | the class thrown would change under a `catch (InvalidContextException)` of 5.x |
| Check the cached value's type at run time in `CacheBridge` | the key only ever holds what `$compute` produced, and a check would cost every hit |

## Consequences

- A handler reads the identifier from the typed property; messages are not
  part of the compatibility promise (§32.3).
- `composer perf-cachegrind` gates the speed of a policy decision and of the
  RBAC fallback.

## References

- KaririCode Specification 4.8.1 §8.4, §13.4, §32.3; errata E-047, E-073,
  E-075, E-077, E-078, E-094.
- ADR-007, ADR-010.
