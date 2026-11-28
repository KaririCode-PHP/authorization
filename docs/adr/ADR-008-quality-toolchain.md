# ADR-008 — Quality Toolchain of Spec V4.3.3

| Field | Value |
|---|---|
| Status | Accepted — 2026-10-02; superseded by ADR-009 (2026-11-27) in how the tools are installed and run, and in the lock file |
| Component | kariricode/authorization 4.0 |
| Standards | Spec V4.3.3 §13, §24, §29, §30, §31, §32 · PER Coding Style 3.1 |
| Related | ADR-007; DependencyInjection, CircuitBreaker and RateLimiter tooling ADRs |

## Context

The Specification requires automated gates (§29.1), conformance tests (§29.2) and a supply-chain gate (§24, §32). KaririCode Devkit generates tool configuration under `.kcode/`; where Devkit and the Specification disagree on component tooling, the Specification prevails, and §31 keeps `phpunit.xml.dist`, `phpstan.neon` and `psalm.xml` at the root. Sibling components revised for Spec V4.3.3 converged on one toolchain; this component adopts it.

## Decision

| Gate | Implementation | Pass criterion |
|---|---|---|
| `composer phpstan` | PHPStan 2.2, level max, on src, tests and tools | 0 errors |
| `composer psalm` | Psalm 6.19, error level 1, on src | 0 errors |
| `composer cs-check` | PHP-CS-Fixer `@PER-CS3x0` (+ risky) | 0 files to fix |
| `composer complexity` | `tools/complexity.php` on the AST (nikic/php-parser) | cyclomatic ≤ 10, cognitive ≤ 15, nesting ≤ 3, parameters ≤ 4, no call with 3+ positional arguments |
| `composer test` | PHPUnit 12.5, Unit and Integration | green; risky, warnings, notices and deprecations fail |
| `composer test-conformance` | `tests/Conformance/ArfaConformanceTest.php` | every rule on every type |
| `composer infection` | Infection 0.35 | MSI and covered MSI ≥ 80 |
| `composer security` | `composer validate --strict`, `composer audit`, `tools/secret-scan.php` (with self-test), fail-closed group | clean |
| `composer sbom` | `tools/sbom.php`, CycloneDX 1.5 from `composer.lock` | written |

- Cognitive complexity follows Campbell's rules (SonarSource, 2018) and is computed by the same AST walk as the other budgets, replacing the PHPStan extension of the first draft. Constructors whose parameters are all promoted are parameter objects and exempt from the parameter budget.
- PER-CS: PHP-CS-Fixer ships no 3.1 set; the 3.0 set applies the 3.1 points E-045/E-046 name (`fn(` without a space, a blank line after the namespace, no hard line limit).
- CI: `.github/workflows/ci.yml`, `permissions: contents: read`, checkout without persisted credentials, actions pinned by full commit SHA (verified with `git ls-remote` on 2026-10-02).
- Lock file: versioned (not ignored) but not distributed (`export-ignore`); committed once kariricode/contract 2.11.0 is on Packagist — a lock resolved against a local path repository would break every install.

## Alternatives Considered

| Alternative | Why not |
|---|---|
| Devkit as the only toolchain | conflicts with §31's project structure; the Specification prevails |
| Cognitive complexity through a PHPStan extension | one more dependency for a metric the AST tool already walks |
| Token-based complexity test in the conformance suite | an approximation; the AST is exact and covers nesting and named arguments |
| Actions pinned by tag | tags can be moved (CVE-2025-30066, tj-actions/changed-files) |

## Consequences

### Positive
- Every gate runs locally with the commands CI uses, identical to the sibling components.
- The conformance suite fails on each rule it checks.

### Negative
- Six development dependencies.
- CI cannot install until kariricode/contract 2.11.0 is published; the quality report stays PENDING until the first green CI run, the lock file and a signed tag exist.

## References
- KaririCode Specification V4.3.3 §13, §24, §29–§32; errata E-045, E-046.
- McCabe (1976); Campbell, *Cognitive Complexity* (SonarSource, 2018).
- GitHub Security Advisory GHSA-mrrh-fwg8-r2c3 (CVE-2025-30066).
