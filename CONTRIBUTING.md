# Contributing to kariricode/authorization

## Setup

```bash
composer install
composer quality     # cs-check, phpstan, psalm, complexity, test, test-conformance, security
composer infection   # mutation testing; needs pcov or Xdebug
composer sbom        # CycloneDX 1.5 SBOM from composer.lock
```

Until kariricode/contract 2.11.0 is on Packagist, install with a path repository that points at a checkout of the contract.

## Gates (KaririCode Spec V4.3.3 §29.1)

| Script | Passes when |
|---|---|
| `composer phpstan` | level max on src, tests and tools, 0 errors |
| `composer psalm` | level 1, 0 errors |
| `composer cs-check` | no file to fix (PER Coding Style; `@PER-CS3x0`) |
| `composer complexity` | cyclomatic ≤ 10, cognitive ≤ 15, nesting ≤ 3, parameters ≤ 4, named arguments at 3+ arguments |
| `composer test` / `composer test-conformance` | green; risky tests, warnings, notices and deprecations fail |
| `composer infection` | MSI and covered MSI ≥ 80 |
| `composer security` | valid manifest, no advisories, no secrets, fail-closed suite green |

Update `docs/quality/QD-V433-COMPLIANCE.md` when a gate result changes.

## Rules (ARFA 1.3 Level 1 · Spec V4.3.3)

- `declare(strict_types=1)`; one type per file; concrete classes `final`; value objects, events, configuration and attributes `final readonly`; enums pure.
- No `*Interface`, `*Manager`, `*Helper`, `*Util` names; no `toArray()`/`fromArray()`/`jsonSerialize()`; no `getX()`/`setX()` accessors; no static properties; no property hooks in classes; inheritance depth ≤ 2.
- Every type docblock states its role, `Preconditions:`, `Thread-safety:`, `Side effects:`, an `Example:`, `References:` and `@since`.
- A denial is an `AuthorizationResult`, never an exception. Exceptions come from named factories only (no `throw new`), implement exactly one kariricode/contract family, use a code in 7300–7499 and a `[AZ_73xx]` message prefix, and never echo request data (E-047).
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
| 7370–7499 | reserved | — |

Ecosystem map (non-overlapping): 1000–1499 AsyncHelper · 2000–2499 EventLoop · 3000–3049 Async · 3100–3169 DependencyInjection · 4000–4099 Queue · 5100–5199 DataFlow · 7000–7099 Template · 7100–7199 CircuitBreaker · **7300–7499 Authorization** · 8100–8199 EventDispatcher · 8200–8249 Observability · 8300–8399 RateLimiter · 8400–8599 Authenticator · 9100–9199 I18n · 9200–9399 CLI.

## Decisions

Architectural decisions go in `docs/adr/` (Context → Decision → Alternatives Considered → Consequences → References). Every bug fix ships with a test that fails without it; security-relevant tests carry `#[Group('fail-closed')]`.
