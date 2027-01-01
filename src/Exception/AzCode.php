<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Exception;

use KaririCode\Exception\CodeBlock;
use KaririCode\Exception\ErrorCode;

// ── Error Codes (7300–7499) ──────────────────────────────────────────

/**
 * The error codes of kariricode/authorization: block 7300–7499 of the
 * ecosystem registry under the prefix AZ, so a log line that starts with
 * `[AZ_7356]` names this package and one failure. The layout follows the
 * failure kinds:
 *
 *     7310–7319  policy lookup ......... PolicyNotFoundException        (Configuration)
 *     7320–7329  resource resolution ... UnresolvableResourceException  (NotFound)
 *     7330–7339  audit trail ........... AuditFailedException           (Runtime)
 *     7340–7349  request context ....... InvalidContextException        (Validation)
 *     7350–7369  configuration ......... InvalidConfigurationException  (Configuration)
 *     7370–7379  the HTTP edge ......... AccessDeniedException (PermissionDenied),
 *                                        AuthenticationRequiredException (Unauthenticated),
 *                                        IdentityMissingException (Configuration)
 *     7300–7309, 7380–7499  reserved
 *
 * Preconditions: a code is stable API (registry rule 4). A case is never
 * renumbered and a retired value is never reused.
 *
 * Thread-safety: enum cases are immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authorization\Exception\AzCode;
 *
 * $code = AzCode::RoleCycle;
 *
 * assert($code->value === 7356 && AzCode::prefix() === 'AZ');
 * assert(AzCode::from(7370) === AzCode::AccessDenied);
 * ```
 *
 * References: KaririCode Spec V4.3.3 §8.4; kariricode/exception ErrorCode
 * and CODE-BLOCKS.md; ADR-010.
 *
 * @see https://github.com/KaririCode-PHP/exception/blob/main/CODE-BLOCKS.md
 *
 * @since 4.0.0
 *
 * @api
 */
enum AzCode: int implements ErrorCode
{
    case PolicyNotFoundForResourceType = 7310;
    case PolicyNotFoundByName          = 7311;
    case UnresolvableResource          = 7320;
    case AuditSinkFailed               = 7330;
    case EmptyAction                   = 7340;
    case MalformedResource             = 7341;
    case EmptyBypassRole               = 7350;
    case DuplicatePolicyName           = 7351;
    case EmptyResourceType             = 7352;
    case EmptyComposite                = 7353;
    case EmptyRoleName                 = 7354;
    case SelfInheritance               = 7355;
    case RoleCycle                     = 7356;
    case EmptyRequirement              = 7357;
    case MalformedPermission           = 7358;
    case EmptyAclSubject               = 7359;
    case EmptyPolicyName               = 7360;
    case WildcardResourceType          = 7361;
    case AccessDenied                  = 7370;
    case AuthenticationRequired        = 7371;
    case IdentityMissing               = 7372;

    #[\Override]
    public static function prefix(): string
    {
        return 'AZ';
    }

    #[\Override]
    public static function block(): CodeBlock
    {
        return new CodeBlock(7300, 7499);
    }
}
