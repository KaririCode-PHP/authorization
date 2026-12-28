<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Enum;

// ── Decision Enum ────────────────────────────────────────────────────
// Pure enum (ARFA 1.3 §9.1): in-memory verdict, never persisted as-is.

/**
 * Verdict of a policy, a composite or the pipeline.
 *
 * Maps to the OASIS XACML 3.0 decision values: Granted = Permit, Denied =
 * Deny, Abstain = NotApplicable. Indeterminate is not modelled: an evaluation
 * error propagates as an exception, which denies by construction.
 *
 * Preconditions: a pure enum (E-003) — never persisted or sent on the wire.
 * LayeredAuthorizer never returns Abstain.
 *
 * Thread-safety: enum cases are immutable singletons.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Enum\Decision;
 *
 * assert(Decision::Denied->isDenied() && Decision::Denied->isTerminal());
 * assert(Decision::Abstain->isTerminal() === false);   // the next layer decides
 * ```
 *
 * References: OASIS XACML 3.0; OWASP Top 10:2025 A10.
 *
 * @since 4.0.0
 *
 * @api
 */
enum Decision
{
    case Granted;

    case Denied;

    /**
     * No opinion — defer to the next evaluator. Use when the policy does
     * not govern the context; never as a soft deny (a real Deny is terminal
     * and auditable, an Abstain lets RBAC/ACL grant).
     */
    case Abstain;

    public function isGranted(): bool
    {
        return self::Granted === $this;
    }

    public function isDenied(): bool
    {
        return self::Denied === $this;
    }

    public function isAbstain(): bool
    {
        return self::Abstain === $this;
    }

    /** Whether this verdict stops further evaluation (Granted or Denied). */
    public function isTerminal(): bool
    {
        return self::Abstain !== $this;
    }
}
