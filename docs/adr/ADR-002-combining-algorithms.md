# ADR-002 — Combining Algorithms (AccessStrategy)

| Field | Value |
|---|---|
| Status | Accepted — revised 2026-09-29 (supersedes the 4.0 draft semantics) |
| Component | kariricode/authorization 4.0 |
| Standards | OASIS XACML 3.0 Appendix C (normative) · ARFA 1.3 · Spec V4.3.3 |

## Context

The draft shipped five `AccessStrategy` cases, but two pairs were byte-for-byte identical implementations: `AnyOf` ≡ `GrantOverrides` and `AllOf` ≡ `DenyOverrides`. Only three algorithms existed, and `AllOf` — documented as "all policies must agree" for high-assurance use — granted when one policy granted and the others abstained. Four of the five algorithms also evaluated delegates whose `appliesTo()` was false, so an out-of-scope policy could veto or grant.

## Decision

Each strategy is a distinct, named algorithm. Only **applicable** delegates vote (XACML *NotApplicable* ≙ skipped), evaluation is lazy, and the first delegate with the winning verdict is returned for attribution.

| Strategy | Definition | Source |
|---|---|---|
| FirstApplicable | first Granted/Denied in order | XACML 3.0 C.8 first-applicable |
| DenyOverrides (default) | any Deny → Deny; else any Grant → Grant; else Abstain | XACML 3.0 C.2 deny-overrides |
| GrantOverrides | any Grant → Grant; else any Deny → Deny; else Abstain | XACML 3.0 C.4 permit-overrides |
| AnyOf | any Grant → Grant; otherwise Deny — never Abstain | XACML 3.0 C.6 deny-unless-permit |
| AllOf | every applicable delegate must Grant; an abstention is missing consent → Deny; none applicable → Abstain | KaririCode unanimity rule (intersection semantics) |

Truth table (verified by `tests/Unit/Policy/CompositePolicyTest.php`, 30 cases):

| Applicable verdicts | FirstApplicable | DenyOverrides | GrantOverrides | AnyOf | AllOf |
|---|---|---|---|---|---|
| none applicable | Abstain | Abstain | Abstain | Deny | Abstain |
| only Abstain | Abstain | Abstain | Abstain | Deny | Deny |
| Grant + Abstain | Grant | Grant | Grant | Grant | Deny |
| Deny + Abstain | Deny | Deny | Deny | Deny | Deny |
| Grant + Deny | first in order | Deny | Grant | Grant | Deny |
| only Grant | Grant | Grant | Grant | Grant | Grant |

XACML's *Indeterminate* (and its extended {D}/{P}/{DP} forms) is not modelled: an evaluation error propagates as an exception, which denies by construction.

## Consequences

### Positive
- Every pair of strategies differs on at least one row — the enum no longer lies.
- `AnyOf` and `AllOf` are **closing** strategies: when a policy applies, missing consent becomes a terminal Deny and RBAC/ACL cannot grant — the behaviour high-assurance flows expect.
- Out-of-scope delegates can no longer influence a verdict.

### Negative
- Behaviour change for anyone who used `AnyOf`/`AllOf` in the draft. Both changes move toward denial (fail-safe direction) and are listed under *Security* in the CHANGELOG.
- `AllOf` has no XACML counterpart; its semantics are defined here.

## References
- OASIS, *eXtensible Access Control Markup Language (XACML) Version 3.0*, OASIS Standard, 22 Jan 2013 — Appendix C.
- Symfony Security, `AccessDecisionManager` strategies (affirmative, consensus, unanimous, priority) — compared, not adopted.
