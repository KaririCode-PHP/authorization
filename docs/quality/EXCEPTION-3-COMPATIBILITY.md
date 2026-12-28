# Exception 3 compatibility

Historical record. From 5.3.0 on, the package requires `kariricode/exception` ^3.0 only.

> This record was written while the change was prepared, on the revisions and versions it names.
> It is history: version 5.3.0 carries the change, and [QD-V4110-COMPLIANCE](QD-V4110-COMPLIANCE.md) holds the
> gates and the decisions of that release.

The dependency range now accepts Exception 3.x alongside the existing
2.x range. No runtime source or benchmark changed. The committed lock keeps
Contract 2.16.0 and Exception 2.1.10; Composer 2.11.4 regenerated its metadata.
An actual alternative installation resolved published Contract 2.17.3 and
Exception 3.0.0, then the previous locked versions were restored.

Both dependency installations passed on PHP 8.4.29 with DevKit 1.14.2:
148 tests / 2,518 assertions, PHPStan maximum, Psalm level 1, and executable documentation
(2 passed, 7 illustrative). The alternative Composer dependency audit also passed.

Four unchanged formal PHP 8.4.28 / Valgrind 3.24.0 lanes passed. Old/new instruction counts: policy OPcache 33,304,617 / 33,286,617; policy JIT 26,986,608 / 26,986,607; RBAC OPcache 27,054,612 / 27,077,112; RBAC JIT 22,535,570 / 22,535,570. All remain at least 3.25% below the committed reference.

DevKit PHAR SHA-256:
e327eee05cedd853e5a043468ea4ba194b322067cb03e8df3648e28e92eba637.
Local results are not independent admission; exact-candidate CI, security
and remaining admission evidence are required.

## Policy contract coverage

The test-only follow-up exercises scope, verdict attribution and the policy
pre-check contract, plus the two documented constant policies. Both published
dependency ranges pass 154 tests and 2,824 assertions. PHPStan and Psalm pass.
Full Xdebug 3.4.5 coverage on PHP 8.4.29: 456/475 lines (96.00%) and
348/376 branches (92.55%); Core 249/249 lines and 191/193 branches.
The runtime and instruction benchmark inputs are unchanged. Independent
security admission and remote checks remain pending.
