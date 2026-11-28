# QD-V433 — Quality Compliance Report

| Field | Value |
|---|---|
| Component | `kariricode/authorization` 4.0.0 (unreleased) |
| Specification | KaririCode Specification V4.3.3 · ARFA 1.3 Level 1 · OWASP ASVS 5.0 Level 2 |
| Date | 2026-10-02 |
| Status | **PENDING** — local gates green; release items below are open |

## 1. Automated Gates (§29.1)

Measured locally on PHP 8.4.26 with pcov, against a verification stub of kariricode/contract 2.11.0 built from the exact interfaces of the contract's 2.11.0 release (`Security\Identity`, `Exception\*`, `Context\ContextStorage`).

| Gate | Command | Result |
|---|---|---|
| Static analysis | `composer phpstan` | level max, 0 errors (src, tests, tools) |
| Type coverage | `composer psalm` | level 1, 0 errors; 99.9% inferred (identity claims are `mixed` by contract) |
| Code style | `composer cs-check` | 0 files to fix (`@PER-CS3x0`) |
| Complexity | `composer complexity` | 158 methods in 46 files; max cyclomatic 8 (≤ 10), cognitive 9 (≤ 15), nesting 3 (≤ 3), parameters 4 (≤ 4); 0 calls with 3+ positional arguments |
| Tests | `composer test` | 111 tests, green |
| Conformance | `composer test-conformance` | 13 rule groups over every type, green |
| Security | `composer security` | manifest valid, 0 advisories, secret scan 0 findings (7 patterns, self-test passes), fail-closed suite green |
| Mutation | `composer infection` | 335 mutants, 327 killed, 1 timed out, 7 escaped; MSI 97.9%, covered MSI 97.9%, mutation code coverage 100% |
| SBOM | `composer sbom` | CycloneDX 1.5, 109 components (1 required: kariricode/contract) |

### Escaped mutants (all equivalent)

| Location | Mutation | Why it is equivalent |
|---|---|---|
| `PolicyRegistry` (dedup by object id) | `??=` → `=` | the same id always maps to the same object |
| `RoleHierarchy::collect()` | early `return` removed | re-walks a DAG; same result set |
| `RoleHierarchy::visit()` (×3) | early `return` removed / state truncated | re-walks a DAG; no cycle appears; only cost changes |
| `CompositeAuthorizationAuditLogger` | `array_values()` unwrapped | a variadic is already a list |
| `ResourceIdentifier::parse()` | pad length 2 → 3 | destructuring reads the first two elements only |

## 2. Conformance Rules (§29.2)

Enforced by `tests/Conformance/ArfaConformanceTest.php`: strict types and one PSR-4 type per file; no `*Interface`/`*Manager`/`*Helper`/`*Util`; final concretes, readonly value carriers; no serialization methods, magic methods, accessors, hooks in classes or static state; inheritance depth ≤ 2; one contract family per exception, codes 7300–7499; no `throw new`, no fail-open `catch`, no `error_log`, `method_exists`, `fromCallable` or `fn (`; 72-character section markers; canonical docblocks; resolving ADR/doc references; `extra.kariricode` (G4); toolchain in `require-dev`; lock versioned but not distributed; CI actions pinned by SHA; no scaffolding leftovers.

## 3. Production-Readiness Gates (§29.3)

| Gate | Criterion | Status |
|---|---|---|
| G1 | all §29.1 checks pass | local: pass · CI: pending |
| G2 | documentation criteria (§17) | pass — every type: role, preconditions, thread-safety, side effects, example, references, `@since` |
| G3 | no P0 in manual review | pass (review of 2026-10-02) |
| G4 | `arfa.level` and `asvs.level` declared | pass (`extra.kariricode`) |
| G5 | zero known antipatterns | pass (conformance suite) |
| G6 | security gate (§24) | partial — see §4 |

## 4. Security Gate (§24) and Supply Chain (§32)

| Item | Status |
|---|---|
| ASVS level documented and tested | pass — SPEC-001 §8, fail-closed group |
| Threat model | pass — `docs/security/THREAT-MODEL.md` |
| Fail-closed suite | pass |
| Secret scanning | pass |
| `composer.lock` committed | **open** — after kariricode/contract 2.11.0 is on Packagist |
| SBOM generated | pass locally; CI uploads it per build |
| Dependencies pinned | pass for CI actions (SHA); Composer constraints locked with the lock file |
| Signed release tag | **open** — `git tag -s v4.0.0` by the maintainer |
| First green CI run | **open** — CI cannot install until the contract is published |
