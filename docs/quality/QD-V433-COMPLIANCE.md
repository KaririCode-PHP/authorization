# QD-V433 — Quality Compliance Report

| Field | Value |
|---|---|
| Component | `kariricode/authorization` 4.0.0 |
| Specification | KaririCode Specification V4.3.3 · ARFA 1.3 Level 1 · OWASP ASVS 5.0 Level 2 |
| Date | 2026-11-27 |
| Status | **PASS** — every automated gate passes locally and in CI run [46091023022](https://github.com/KaririCode-PHP/authorization/actions/runs/46091023022) at `830610f` |

Toolchain amended 2026-12-02: the complexity check, the secret scan and
the SBOM run from KaririCode Devkit 1.3.1 (`kcode complexity`,
`kcode secret:scan` with its self-test, `kcode sbom`), and CI pins kcode
1.3.1 by version and SHA-256. The copies in `tools/` are gone; the tool
versions pinned in `devkit.php` do not change.

## 1. Automated Gates (§29.1)

Measured locally on PHP 8.4.28 with pcov, through KaririCode Devkit 1.2.2 with the root configs (ADR-009), against kariricode/contract 2.12.1 and kariricode/exception 2.0.2 from Packagist. The suites also pass with the lowest versions the constraints allow (kariricode/contract 2.11.0) on PHP 8.4; CI runs them on PHP 8.5.

| Gate | Command | Result |
|---|---|---|
| Static analysis | `composer phpstan` | level max, 0 errors (src, tests, tools), with the cognitive-complexity rule (≤ 15 per method) |
| Type coverage | `composer psalm` | level 1, 0 errors; 99.89% inferred (identity claims are `mixed` by contract) |
| Code style | `composer cs-check` | 0 of 69 files to fix (`@PER-CS3x0`) |
| Complexity | `composer complexity` | 162 methods within cyclomatic ≤ 10, nesting ≤ 3 and parameters ≤ 4; empty baseline. §30: the conformance suite finds no call with 3+ positional arguments |
| Tests | `composer test` | 129 tests, 2,504 assertions: unit 111, integration 1, conformance 17 |
| Conformance | `composer test-conformance` | 17 tests (rule groups over every type, the registry check), 2,168 assertions |
| Security | `composer security` | manifest valid; 0 advisories in the runtime lock or in `.kcode/composer.lock`; secret scan 0 findings (7 patterns, self-test passes); fail-closed suite 10 tests green |
| Mutation | `composer mutation` | 366 mutants: 325 detected (324 killed, 1 timed out), 5 escaped, 36 not covered; MSI 88.8%, covered MSI 98.5%, mutation code coverage 90.2% |
| SBOM | `composer sbom` | CycloneDX 1.5: 2 runtime components (kariricode/contract, kariricode/exception), 105 development |

### Escaped mutants (all equivalent)

| Location | Mutation | Why it is equivalent |
|---|---|---|
| `PolicyRegistry` (dedup by object id) | `??=` → `=` | the same id always maps to the same object |
| `RoleHierarchy::visit()` (×2) | visited-node state truncated | re-walks a DAG; no cycle appears; only cost changes |
| `CompositeAuthorizationAuditLogger` | `array_values()` unwrapped | a variadic is already a list |
| `ResourceIdentifier::parse()` | pad length 2 → 3 | destructuring reads the first two elements only |

The review of 2026-10-02 measured 335 mutants with Infection 0.35 and full mutation coverage. With Infection 0.29.14 and PHPUnit 12.5.37, 36 mutants in nine classes count as not covered (`Decision`, `Effect`, `PolicyDescriptor`, `AbstractPolicy`, `AlwaysGrantPolicy`, `AlwaysDenyPolicy`, `Role`, `AclEntry`, `RequiresPolicy`): PHPUnit counts a line only for the tests that name its class in `#[CoversClass]`, and the tests that run these methods name other classes, as `Decision::isGranted()` runs through `AuthorizationResult`. One mutant this exposed, an audit failure wrapped twice in `LayeredAuthorizer::audited()`, was not equivalent; a test now kills it.

## 2. Conformance Rules (§29.2)

Enforced by `tests/Conformance/ArfaConformanceTest.php`: strict types and one PSR-4 type per file; no `*Interface`/`*Manager`/`*Helper`/`*Util`; final concretes, readonly value carriers; no serialization methods, magic methods, accessors, hooks in classes or static state; inheritance depth ≤ 2; one contract family per exception, each on a kariricode/exception base, codes in `AzCode` within 7300–7499; no `throw new`, no fail-open `catch`, no `error_log`, `method_exists`, `fromCallable` or `fn (`; 72-character section markers; canonical docblocks; resolving ADR/doc references; `extra.kariricode` (G4); §30 named arguments; the toolchain pinned in `devkit.php` with the root configs; lock versioned but not distributed; CI actions pinned by SHA; no scaffolding leftovers.

## 3. Production-Readiness Gates (§29.3)

| Gate | Criterion | Status |
|---|---|---|
| G1 | all §29.1 checks pass | local: pass · CI: pass (run 46091023022) |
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
| `composer.lock` committed | pass — the runtime, resolved from Packagist (ADR-009) |
| SBOM generated | pass locally; CI uploads it per build |
| Dependencies pinned | pass — CI actions by SHA, kcode by version and SHA-256, the toolchain in `devkit.php` and `.kcode/composer.lock`, the runtime in `composer.lock` |
| Signed release tag | open, not blocking — a release created from the GitHub UI is not signed; `git tag -s v4.0.0` signs it |
| First green CI run | pass — run 46091023022: the gates on PHP 8.4, the suites on PHP 8.5 with the lowest dependencies |
