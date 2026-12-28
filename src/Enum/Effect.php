<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Enum;

// ── Effect Enum ──────────────────────────────────────────────────────
// Pure enum (ARFA 1.3 §9.1) — rule annotation, not persisted.

/**
 * Intended effect of an attribute-based rule when its conditions hold,
 * mirroring XACML 3.0 EffectType (Permit | Deny; Allow = Permit).
 *
 * Preconditions: a pure enum; toDecision() maps Allow to Granted and Deny to
 * Denied.
 *
 * Thread-safety: enum cases are immutable singletons.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Enum\Decision;
 * use KaririCode\Authorization\Enum\Effect;
 *
 * assert(Effect::Deny->toDecision() === Decision::Denied);
 * assert(Effect::Allow->toDecision() === Decision::Granted);
 * ```
 *
 * References: OASIS XACML 3.0 (EffectType).
 *
 * @since 4.0.0
 *
 * @api
 */
enum Effect
{
    case Allow;

    /**
     * A Deny rule should give its reason to AuthorizationResult::denied(), so
     * the audit log can explain the denial to operators (not end users).
     */
    case Deny;

    public function isAllow(): bool
    {
        return self::Allow === $this;
    }

    public function isDeny(): bool
    {
        return self::Deny === $this;
    }

    /**
     * Convert to the corresponding `Decision` value.
     *
     * Used when an ABAC rule engine reduces individual rule effects
     * into a pipeline-level decision.
     */
    public function toDecision(): Decision
    {
        return match ($this) {
            self::Allow => Decision::Granted,
            self::Deny  => Decision::Denied,
        };
    }
}
