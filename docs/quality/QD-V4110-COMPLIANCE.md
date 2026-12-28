# QD-V4110-COMPLIANCE: kariricode/authorization

Quality record of version 5.3.0 against KaririCode Specification 4.11.0 (§29.4).
The gates ran on 2026-12-28 on revision [`4219c44c0`](https://github.com/KaririCode-PHP/authorization/commit/4219c44c0b38a49866bc9c745f61cce1dd926c00),
with PHP 8.4.29, the official KaririCode DevKit 1.15.0 (`kcode.phar`, SHA-256
`27d68088e0d467b7c1f2a3349dab10608198415d88ef086192c7b56169a1bc9a`) and the tools locked in `devkit.lock`.
The commits after it add these results and corrections of documents, and change nothing else.

- **Status: PASS** (G1, G4 and G5)

**Standards:** Specification 4.11.0; ARFA 1.3 level 1; ASVS 5.0 level 2 (`composer.json`, `extra.kariricode`).

G6, the security gate of §24, runs on the exact commit of the release, so its result cannot be
in this file: the GitHub release carries its evidence.

## Gates (§29.1)

| Check | Command | Budget | Measured | Result |
|---|---|---|---|---|
| Static analysis | `composer phpstan` | level max, no error, no baseline | no error | pass |
| Code style | `composer cs-check` | no file to fix (`@PER-CS3x0`) | 0 of 77 files | pass |
| Complexity | `composer complexity` | budgets of §13, cognitive complexity included | 171 methods within the budgets, 0 accepted | pass |
| Algorithmic cost | `composer perf-audit` | no finding outside the baseline (§13.3) | 50 files, 0 findings, 0 accepted | pass |
| Instruction counts | `composer perf-cachegrind` | each lane within 1% of its baseline (§13.4) | authorization-policy: 33,286,598 opcache (-3.84%), 26,986,593 jit (-3.26%); authorization-rbac: 27,054,607 opcache (-3.88%), 22,535,565 jit (-3.40%) instructions per steady pass | pass |
| Unit tests | `composer test` | every suite passes; no failure, warning, deprecation or risky test | 158 tests, 2,550 assertions | pass |
| Coverage | `kcode test --coverage` | §19.5: 90% of the domain, 80% overall | lines: 96.01% (457 of 476), domain 97.59% (324 of 332); branches: 95.60% (348 of 364), domain 97.99% (244 of 249) | pass |
| Mutation | `composer mutation` | MSI and covered-code MSI at least 80% (§19.4) | covered-code MSI 98%, 383 mutants, 6 not detected | pass |
| Conformance | `composer test-conformance` | the rules of §29.2 pass | 28 tests, 2,187 assertions, part of the suite above | pass |
| Type coverage | `composer psalm` | error level 1, no error, no baseline | no error | pass |
| Security | `composer security` | no advisory, no secret, the fail-closed suite passes (§24) | no advisory in the project and toolchain locks, 0 secrets, 14 fail-closed tests | pass |
| Specification | `kcode spec:check` | nothing failed | 8 checks passed, 0 warnings | pass |
| Examples (§17.3) | `kcode docs:examples:run` | every example that is not illustrative runs | 50 run, 7 illustrative | pass |

## Reproduction

[CI run 52389842456](https://github.com/KaririCode-PHP/authorization/actions/runs/52389842456) ran every check above except coverage and the instruction counts,
which CI does not repeat. Coverage ran on the same revision in a container without network, with PCOV for lines and Xdebug for branches, PHP 8.4.27: `kcode test --coverage`, and PHPUnit with `--path-coverage`.
The instruction counts ran in a container without network, with Valgrind 3.24.0 and PHP 8.4.28, the build of the baseline.

## Not automated

An independent reviewer decided these gates on 2026-12-28, on revision
`4219c44c0b38a49866bc9c745f61cce1dd926c00`. The reviewer is an AI agent (Claude) that wrote
none of the changes. Another such agent had reviewed the library in depth before.

| Gate | Decision | What it rests on |
|---|---|---|
| G2, the content: C1–C5 of §17.1, the README rules of §17.2, and whether each document serves its kind (§17.6) | Accepted | An earlier review compared the documentation with the code and ran its examples: 50 passed, none failed and 7 are marked illustrative. This review read every change since then and the whole 5.3.0 section of the changelog; the version, the supported versions and the required kariricode/exception ^3.0 agree in all documents, and three sentences were corrected: who has to change code for Exception 3, which tests are new, and which paths the router serves. |
| G3: a manual review for P0 issues | Accepted, no P0 | An earlier review found no critical defect and confirmed that the corrections for numeric role names and resource types change no decision. No code under src/ has changed since then. This review found no use of the exception classes that Exception 3.0 replaced, and ran 78 tests of the exceptions, the policy registry, the role hierarchy, the policies and the middleware with Exception 3.0.1: all passed. |
| G4: the declared levels have evidence | Accepted | An earlier review compared the ASVS 5.0 level 2 table of SECURITY.md with the code and its tests; neither the table nor the code has changed since. This review ran the 28 conformance tests, which check the ARFA 1.3 level 1 rules and the declarations in composer.json: all passed. |

The decision covers the commits after that revision as well: they add 3 corrections of documents in the reviewer's own words and this record,
and change nothing else.

The #[Requires…] attributes are declarations: they protect nothing until a middleware of the application reads them. A type policy is asked only when the call names a resource of that type, and '*' is not a wildcard in withTypePolicy(); the library still accepts it as a type name, and refusing it is proposed for the next major version. Implementations of AclLoader and AuthorizationAuditLogger must keep the parameter names of the interfaces. The review does not cover the policies, the loaders and the stores that an application writes, and it did not repeat the complete test suite.
