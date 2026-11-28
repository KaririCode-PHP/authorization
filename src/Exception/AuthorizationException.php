<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

// ── Base Exception (7300–7499) ───────────────────────────────────────
// Codes are typed constants on each subclass (no magic numbers, Spec
// V4.3.3 §18). Each concrete exception implements exactly one family of
// kariricode/contract (Spec V4.3.3 §8.4), so an edge maps it without
// knowing this component. Registry and HTTP mapping: SPEC-001 §6.

/**
 * Root of the authorization domain's exceptions; catch it to handle any
 * failure this component raises.
 *
 * A denied request is not an exception but an AuthorizationResult (Spec
 * V4.3.3 §8). Each concrete subclass implements exactly one kariricode/contract
 * family, so an edge maps it without knowing this component.
 *
 * Preconditions: instances come only from the named factories of each
 * subclass; codes are 7300–7499 and every message starts with [AZ_73xx];
 * messages never echo request-derived values (E-047).
 *
 * Thread-safety: an exception belongs to the call that threw it.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     catch (AuthorizationException $failure) { $logger->error($failure->getMessage(), ['code' => $failure->errorCode]); }
 *
 * References: Spec V4.3.3 §8.4, E-047; kariricode/contract ADR-005.
 *
 * @since 4.0.0
 */
abstract class AuthorizationException extends \RuntimeException
{
    protected function __construct(
        string $message,
        public readonly int $errorCode,
        ?\Throwable $previous = null,
    ) {
        parent::__construct(message: \sprintf('[AZ_%d] %s', $errorCode, $message), code: $errorCode, previous: $previous);
    }
}
