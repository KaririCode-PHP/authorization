# ADR-009 — Quality Toolchain through KaririCode Devkit

| Field | Value |
|---|---|
| Status | Accepted; amended 2026-12-02 (KaririCode Devkit 1.3.1) — 2026-11-27; supersedes ADR-008 in how the tools are installed and run, and in the lock file |
| Component | kariricode/authorization 4.0 |
| Standards | Spec V4.3.3 §13, §29, §30, §31, §32 |
| Related | ADR-008; kariricode/circuit-breaker ADR-005; kariricode/rate-limiter ADR-008 |

## Context

ADR-008 adopted the toolchain the sibling components used at the time: the tools in `require-dev`, a package-local `ComplexityAnalyzer` that measured cyclomatic and cognitive complexity, nesting, parameters and §30 named arguments, and a lock file that waited for kariricode/contract 2.11.0 on Packagist. It rejected KaririCode Devkit as the only toolchain because kcode then generated its configs under `.kcode/` instead of the root files §31 keeps.

Both reasons are gone. kcode 1.2.x runs the configs a component commits when `devkit.php` sets `'root_configs' => true`, and installs the versions it pins into `.kcode/` with a lock of its own; kariricode/router, exception, async-primitives, circuit-breaker, rate-limiter, dependency-injection and the transport packages run their gates this way and share one `tools/complexity.php`. kariricode/contract 2.11.0 and 2.12.x are on Packagist.

## Decision

| Item | Before (ADR-008) | Now |
|---|---|---|
| Tools | `require-dev` | `devkit.php`: PHPUnit 12.5.37, PHPStan 2.3.7 with tomasvotruba/cognitive-complexity 1.2.0, Psalm 6.19.1, PHP-CS-Fixer 3.95.27, Infection 0.29.14; no `require-dev` |
| Cyclomatic, nesting, parameters | `ComplexityAnalyzer` | the ecosystem's `kcode complexity` over `src`; constructors of readonly classes whose parameters are all promoted stay exempt; the baseline is empty |
| Cognitive complexity | `ComplexityAnalyzer` | the PHPStan rule, over `src`, `tests` and `tools` |
| Named arguments (§30) | `ComplexityAnalyzer` | the conformance suite, with the same rule: a method call, static call or `new` with three or more arguments names them, spreads aside |
| Mutation testing | `composer infection` | `composer mutation`, every thread: the suites keep no state outside the process |
| `composer security` | validate, audit, secret scan with self-test, fail-closed group | the same, auditing both the runtime lock and `.kcode/composer.lock` |
| `composer check` | `composer quality`: every gate but mutation | style, PHPStan, Psalm, complexity, the three suites, mutation |
| `composer.lock` | waiting for the contract on Packagist | committed with the runtime, resolved from Packagist with a clean Composer home; still `export-ignore` |
| Conformance of the toolchain | the tools in `require-dev`, no `kariricode/devkit` | `devkit.php` with `root_configs` and the six tools; no `require-dev` |
| Error-code range | `AZ-7300–7499` | `AZ 7300–7499`, as the other components write it |
| Test suites | `Unit`, `Integration`, `Conformance` | `unit`, `integration`, `conformance` |

Infection 0.29.14 is on the line kcode suggests (`^0.29`), as in kariricode/property-inspector. CI installs kcode by version and SHA-256, runs the gates on PHP 8.4, then the suites on PHP 8.5 with the lowest versions the constraints allow; actions are pinned by commit SHA and pull requests run dependency review.

Amended 2026-12-02: the complexity check, the secret scan and the SBOM
run from KaririCode Devkit 1.3.1 (`kcode complexity`, `kcode secret:scan`,
`kcode sbom`), which ships them since 1.3.0. The copies in `tools/` are
gone, `tools/complexity-baseline.json` lists the accepted breaches, CI
pins kcode 1.3.1 by version and SHA-256, and the tool versions pinned in
`devkit.php` do not change.

## Alternatives Considered

| Alternative | Why not |
|---|---|
| Keep the tools in `require-dev` | their dependencies would enter the component's lock and audit surface, and versions would drift between components |
| Keep `ComplexityAnalyzer` | the shared checker makes the budgets read the same in every component; the two rules it adds move to PHPStan and to the conformance suite, which already walk the code |

## Consequences

### Positive
- The same gates, with the same commands, as the other components.
- The cognitive rule now reaches the tests and tools.

### Negative
- `composer install` alone does not bring the tools; contributors install kcode once (CONTRIBUTING.md).

## References
- KaririCode Specification V4.3.3 §13, §29–§32.
- ADR-008 (the gates and their budgets).
- KaririCode Devkit 1.3.1: https://github.com/KaririCode-PHP/devkit/releases/tag/v1.3.1
