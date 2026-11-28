# ADR-010 — Exceptions on the kariricode/exception Bases, Codes in AzCode

| Field | Value |
|---|---|
| Status | Accepted — 2026-11-27; amends ADR-007 (families, codes and messages stay) |
| Component | kariricode/authorization 4.0 |
| Standards | Spec V4.3.3 §8.1, §8.4, §10; errata E-003, E-047 |
| Related | ADR-007; kariricode/circuit-breaker ADR-006; kariricode/rate-limiter ADR-009 |

## Context

The 4.0 review built the exceptions on an abstract `AuthorizationException` (extends `\RuntimeException`) whose protected constructor put `[AZ_73xx]` in front of each message and published the code as `public readonly int $errorCode`; the codes were typed constants on each of the five final classes, one kariricode/contract family each.

kariricode/exception 2.0 now provides that machinery for every component: abstract bases for the six families, each extending the matching SPL exception and implementing its contract family; the `ErrorCode` interface for a code enum, with `prefix()` and `block()`; the `[PREFIX_code]` prefix, applied with control characters escaped; and CODE-BLOCKS.md, the registry of record for code blocks (Spec V4.3.3 §8.4). It lists 7300–7499 for kariricode/authorization under the prefix AZ, status claimed.

## Decision

- `AzCode`, an int-backed enum implementing `ErrorCode`, holds the seventeen codes with the same numbers: prefix AZ, block 7300–7499.

  | Range | Area | Exception (family) |
  |---|---|---|
  | 7310–7319 | policy lookup | `PolicyNotFoundException` (Configuration) |
  | 7320–7329 | resource resolution | `UnresolvableResourceException` (NotFound) |
  | 7330–7339 | audit trail | `AuditFailedException` (Runtime) |
  | 7340–7349 | request context | `InvalidContextException` (Validation) |
  | 7350–7369 | configuration | `InvalidConfigurationException` (Configuration) |

  7300–7309 and 7370–7499 stay reserved.
- The five classes extend the kariricode/exception base of their family and keep a private constructor behind their named factories. `UnresolvableResourceException` still carries `$resourceType` and `$resourceId`, `AuditFailedException` `$failures`.
- `$errorCode` is now the `AzCode` case, where it was the integer; `getCode()` returns the integer.
- `AuthorizationException` and the code constants are removed. Message wording and the `[AZ_73xx]` prefix do not change; names keep their double quotes, since the base escapes control characters in the whole message.
- `AzCode` is the one backed enum besides the pure ones E-003 asks for, because `ErrorCode` extends `BackedEnum`. The conformance suite checks that every exception extends a kariricode/exception base and declares no code constant, and that every case sits in the block. The registry row moves from claimed to released, in kariricode/exception, when 4.0.0 is tagged.

## Alternatives Considered

| Alternative | Why not |
|---|---|
| Keep `AuthorizationException` between the bases and the five classes | a class has one parent, and it has to be the family base |
| Keep `$errorCode` an integer next to the base's enum | two properties for one fact; `getCode()` already returns the integer |
| Keep the codes as class constants | two places would define them, and the registry check would read constants by reflection |

## Consequences

### Positive
- One exception model across the components; edges and logs read the same `errorCode`, prefix and family everywhere.
- The codes and their layout are one enum.

### Negative
- `kariricode/exception` ^2.0.2 is a runtime dependency.
- Code that read `$e->errorCode` as an integer reads `$e->errorCode->value` or `getCode()`.
- `catch (AuthorizationException $e)` no longer exists; catch a family, or check `$e->errorCode instanceof AzCode`.
- The SPL parent follows the family: the Configuration exceptions now extend `\InvalidArgumentException`, `InvalidContextException` `\DomainException` and `UnresolvableResourceException` `\OutOfBoundsException`, where all extended `\RuntimeException`.

## References
- KaririCode Specification V4.3.3 §8.1, §8.4, §10; errata E-003, E-047.
- kariricode/exception 2.0.2: `ErrorCode`, `ErrorCodeTable`, the family bases and CODE-BLOCKS.md (https://github.com/KaririCode-PHP/exception/blob/main/CODE-BLOCKS.md).
- ADR-007.
