# Contributing to kariricode/authorization

## Setup

```bash
composer install     # the runtime, from composer.lock
kcode init           # the toolchain pinned in devkit.php, into .kcode/
composer check       # cs-check, phpstan, psalm, complexity, the three suites, mutation
composer security    # validate, audit of both locks, secret scan, fail-closed suite
composer sbom        # CycloneDX 1.5 SBOM from composer.lock
```

[KaririCode Devkit](https://github.com/KaririCode-PHP/devkit) (`kcode`) installs the tools and runs this repository's configs (ADR-009). Install the release that `.github/workflows/ci.yml` pins by version and SHA-256. Mutation testing needs pcov or Xdebug.

## Gates (KaririCode Spec V4.11.0 §29.1)

| Script | Passes when |
|---|---|
| `composer phpstan` | level max on src and tests, 0 errors, cognitive complexity ≤ 15 per method |
| `composer psalm` | level 1, 0 errors |
| `composer cs-check` | no file to fix (PER Coding Style; `@PER-CS3x0`) |
| `composer complexity` | cyclomatic ≤ 10, nesting ≤ 3, parameters ≤ 4 (`tools/complexity-baseline.json` may only shrink) |
| `composer test` / `composer test-conformance` | green; risky tests, warnings, notices and deprecations fail; the conformance suite also checks named arguments at 3+ arguments (§30) |
| `composer mutation` | MSI and covered MSI ≥ 80 |
| `composer security` | valid manifest, no advisories, no secrets, fail-closed suite green |

Update the newest record in `docs/quality` when a gate result changes.

## Rules (ARFA 1.3 Level 1 · Spec V4.11.0)

- `declare(strict_types=1)`; one type per file; concrete classes `final`; value objects, events, configuration and attributes `final readonly`; enums pure, except the code table `AzCode`.
- No `*Interface`, `*Manager`, `*Helper`, `*Util` names; no `toArray()`/`fromArray()`/`jsonSerialize()`; no `getX()`/`setX()` accessors; no static properties; no property hooks in classes; inheritance depth ≤ 2.
- Every type docblock states its role, `Preconditions:`, `Thread-safety:`, `Side effects:`, an `Example:`, `References:` and `@since`.
- A denial is an `AuthorizationResult`, never an exception. Exceptions come from named factories only (no `throw new`), extend the kariricode/exception base of exactly one kariricode/contract family, carry an `AzCode` case (7300–7499, prefix `[AZ_73xx]`), and never echo request data (E-047, ADR-010). A new code takes the next free number of its range.
- Lookups that may miss are `find()` and return null (E-036).
- Security paths fail closed: no `catch` that continues after a failure (OWASP Top 10:2025 A10).
- Section markers are exactly 72 characters; formatting follows PER Coding Style 3.1.

## Error-code allocation

| Range | Exception | Family |
|---|---|---|
| 7300–7309 | reserved (former `AccessDeniedException`) | — |
| 7310–7319 | `PolicyNotFoundException` | Configuration |
| 7320–7329 | `UnresolvableResourceException` | NotFound |
| 7330–7339 | `AuditFailedException` | Runtime |
| 7340–7349 | `InvalidContextException` | Validation |
| 7350–7369 | `InvalidConfigurationException` | Configuration |
| 7370 | `AccessDeniedException` | PermissionDenied |
| 7371 | `AuthenticationRequiredException` | Unauthenticated |
| 7372 | `IdentityMissingException` | Configuration |
| 7373–7499 | reserved | — |

The ecosystem registry of record is CODE-BLOCKS.md of kariricode/exception; `CodeBlockRegistryTest` checks the AZ row.

## Decisions

Architectural decisions go in `docs/adr/` (Context → Decision → Alternatives Considered → Consequences → References). Every bug fix ships with a test that fails without it; security-relevant tests carry `#[Group('fail-closed')]`.
