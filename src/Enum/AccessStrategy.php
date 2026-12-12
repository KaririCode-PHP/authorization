<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Enum;

// ── Access Strategy Enum ─────────────────────────────────────────────
// Pure enum (ARFA 1.3 §9.1): configuration value, never persisted.

/**
 * Combining algorithm that CompositePolicy uses to reduce the verdicts of
 * the applicable policies to one.
 *
 * FirstApplicable, DenyOverrides, GrantOverrides and AnyOf follow OASIS XACML
 * 3.0 Appendix C (C.8, C.2, C.4, C.6) without Indeterminate; AllOf is the
 * KaririCode unanimity rule. Deferring strategies abstain when nothing
 * decides; closing strategies (AnyOf, AllOf) turn missing consent into a
 * denial.
 *
 * Preconditions: a pure enum; configuration files resolve a case by name with
 * constant(AccessStrategy::class . '::' . $name).
 *
 * Thread-safety: enum cases are immutable singletons.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     $approval = new CompositePolicy([$twoPersonRule, $amountLimit], AccessStrategy::AllOf, 'Approval');
 *
 * References: OASIS XACML 3.0 Appendix C; ADR-002.
 *
 * @see https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html
 *
 * @since 4.0.0
 *
 * @api
 */
enum AccessStrategy
{
    /**
     * XACML C.8 first-applicable: the first Granted/Denied verdict in
     * delegate order wins. Order-sensitive — register specific first.
     */
    case FirstApplicable;

    /**
     * XACML C.2 deny-overrides: any Deny wins; else any Grant; else
     * Abstain. Default — least privilege with fall-through.
     */
    case DenyOverrides;

    /**
     * XACML C.4 permit-overrides: any Grant wins; else any Deny; else
     * Abstain. For emergency-access style overrides only.
     */
    case GrantOverrides;

    /**
     * XACML C.6 deny-unless-permit: Granted if any delegate grants,
     * otherwise Denied — never Abstain. "At least one of these must say yes".
     */
    case AnyOf;

    /**
     * Unanimous permit: Granted only if every applicable delegate grants;
     * an abstention counts as missing consent and denies. Intersection
     * semantics for high-assurance operations.
     */
    case AllOf;
}
