<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Integration\Http;

use Closure;
use KaririCode\Authorization\Contract\Authorizer;
use KaririCode\Authorization\Exception\AccessDeniedException;
use KaririCode\Authorization\Exception\AuthenticationRequiredException;
use KaririCode\Authorization\Exception\IdentityMissingException;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Contract\Security\Identity;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

// ── Authorization Middleware ─────────────────────────────────────────

/**
 * PSR-15 edge of the authorization domain (ARFA 1.3 P4): reads the identity
 * the authentication middleware put on the request, asks the application
 * what the request wants to do, and lets it through only when the
 * Authorizer grants it. A refusal is thrown, not written: the error
 * boundary of the pipeline (kariricode/http's ProblemDetailsMiddleware)
 * answers 403 for an authenticated identity and 401, with its challenge,
 * for an anonymous one, as it answers every other failure. A request the
 * application maps to no decision goes on; an abstention is a refusal
 * (closed world).
 *
 * Preconditions: the authentication middleware runs before it and puts a
 * Contract\Security\Identity, anonymous included, on `$identityAttribute`;
 * without one the request fails with IdentityMissingException 7372, never
 * as an anonymous caller. `$context` builds the AuthorizationContext from
 * the request and the identity. Decide by the route: named as a route's
 * middleware, or piped into kariricode/http's RouterRequestHandler, it reads
 * `_route` and the route parameters. In the framework's Authorization slot
 * no route is matched yet, and a path has spellings a comparison can miss
 * ("//invoices"): there, return null only for the paths known to be public.
 *
 * Thread-safety: immutable; safe to share when the Authorizer is.
 *
 * Side effects: the Authorizer's audit trail records every decision; the
 * granted result goes to the `authorization_result` attribute.
 *
 * Example:
 *
 * ```php
 * // illustrative: needs the application's PSR-7 request and handler, no implementation is installed
 * use KaririCode\Authorization\Integration\Http\AuthorizationMiddleware;
 * use KaririCode\Authorization\ValueObject\AuthorizationContext;
 * use KaririCode\Contract\Security\Identity;
 * use Psr\Http\Message\ServerRequestInterface;
 *
 * $middleware = new AuthorizationMiddleware(
 *     authorizer: $authorizer,
 *     context: static fn (ServerRequestInterface $request, Identity $identity) =>
 *         $request->getAttribute('_route') === 'invoices.approve'
 *             ? new AuthorizationContext($identity, 'invoice.approve')
 *             : null,   // nothing to authorize on this route
 * );
 *
 * $response = $middleware->process($request, $handler);   // throws when the authorizer refuses
 * ```
 *
 * References: ARFA 1.3 P4; RFC 9110 §15.5.2 and §15.5.4; OWASP ASVS 5.0
 * 8.2.1 and 8.3.1; kariricode/http ADR-008; ADR-012.
 *
 * @since 5.2.0
 *
 * @api
 */
final readonly class AuthorizationMiddleware implements MiddlewareInterface
{
    public const string RESULT_ATTRIBUTE = 'authorization_result';

    /**
     * @param Closure(ServerRequestInterface, Identity): ?AuthorizationContext $context           what the request asks to do, or null when it needs no decision
     * @param string                                                          $identityAttribute the attribute the authentication middleware writes
     */
    public function __construct(
        private Authorizer $authorizer,
        private Closure $context,
        private string $identityAttribute = 'identity',
    ) {}

    /**
     * @throws AccessDeniedException           7370 when an authenticated identity is refused
     * @throws AuthenticationRequiredException 7371 when an anonymous caller is refused
     * @throws IdentityMissingException        7372 when no identity is on the request
     */
    #[\Override]
    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $identity = $request->getAttribute($this->identityAttribute);

        if (!$identity instanceof Identity) {
            throw IdentityMissingException::notOnRequest($this->identityAttribute);
        }

        $context = ($this->context)($request, $identity);

        if (null === $context) {
            return $handler->handle($request);
        }

        $result = $this->authorizer->authorize($context);

        if (!$result->isGranted()) {
            throw $identity->isAnonymous() ? AuthenticationRequiredException::forAction($context->action) : AccessDeniedException::forAction($context->action);
        }

        return $handler->handle($request->withAttribute(self::RESULT_ATTRIBUTE, $result));
    }
}
