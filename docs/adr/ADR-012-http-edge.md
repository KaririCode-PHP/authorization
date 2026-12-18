# ADR-012 — The HTTP Edge: a PSR-15 Middleware That Throws the Denial Families

| Field | Value |
|---|---|
| Status | Accepted — 2026-12-18; amends ADR-007 (decision 4: how an edge answers a denial) |
| Component | kariricode/authorization 5.2 |
| Standards | KaririCode Specification 4.8.1 §8.4, §31; Specification ADR-001 and ADR-002; ARFA 1.3 P4; RFC 9110 §15.5.2, §15.5.4; OWASP ASVS 5.0 8.2.1, 8.3.1 |
| Related | ADR-007; ADR-010; kariricode/http ADR-008; kariricode/framework `MiddlewareSlot::Authorization` |

## Context

The framework's HTTP pipeline has a place for authorization
(`MiddlewareSlot::Authorization`, after the identity and the tenant are known)
and no package to put there. An application that wanted the `Authorizer` on
its routes wrote its own middleware, and each one answered a refusal its own
way.

ADR-007 removed the 3.x `AccessDeniedException` because no contract family
mapped to 403 and because a denial is an expected outcome, returned as an
`AuthorizationResult`; it left the edge to map the result to its transport.
Two things have changed since:

- kariricode/contract 2.14.0 added the `PermissionDenied` and `Unauthenticated`
  families, and kariricode/exception 2.1.0 their bases.
- Specification ADR-001 fixed one error model for the ecosystem: a component
  classifies a failure once by its family, and each protocol adapter encodes
  it (HTTP 403 for PermissionDenied, 401 with the challenge for
  Unauthenticated, gRPC `PERMISSION_DENIED` and `UNAUTHENTICATED`). It lists
  the bodies each package wrote by hand as the problem to remove.

## Decision

1. `Integration\Http\AuthorizationMiddleware` (PSR-15, `@api`) reads the
   `Contract\Security\Identity` the authentication middleware puts on the
   request (attribute `identity` by default), asks a closure of the
   application for the `AuthorizationContext` of the request, and calls
   `Authorizer::authorize()`.
   - No context (the closure returns null): the request needs no decision and
     goes on.
   - Granted: the request goes on with the result in the
     `authorization_result` attribute.
   - Refused, abstention included (closed world): the middleware throws. An
     authenticated identity gets `AccessDeniedException` (PermissionDenied,
     7370); an anonymous one gets `AuthenticationRequiredException`
     (Unauthenticated, 7371), since proving who it is may change the answer
     (RFC 9110 §15.5.2).
   - No identity on the request: `IdentityMissingException` (Configuration,
     7372). The pipeline is misassembled; the edge does not decide for an
     anonymous caller it never saw.
2. The middleware writes no response. The error boundary already in the
   pipeline (kariricode/http `ProblemDetailsMiddleware`, kariricode/rest-api
   `RestProblemMiddleware`) encodes the families as RFC 9457 problem details:
   403, or 401 with the `WWW-Authenticate` challenge it is configured with,
   the same body as every other failure, with the correlation id. A gRPC or
   CLI edge maps the same exceptions to its own answer.
3. The `Authorizer` API does not change: the domain still returns
   `AuthorizationResult`, and a denial is still an outcome there. Only the
   HTTP edge turns it into a failure, because at that edge the request ends.
4. The codes sit in a new range of the AZ block:

   | Range | Area | Exception (family) |
   |---|---|---|
   | 7370–7379 | the HTTP edge | `AccessDeniedException` (PermissionDenied), `AuthenticationRequiredException` (Unauthenticated), `IdentityMissingException` (Configuration) |

   7300–7309 stay reserved: the codes of the 3.x `AccessDeniedException` are
   not given a new meaning. The messages are fixed (E-073); the action the
   application named stays in `$action`, the attribute in `$attribute`.
5. `psr/http-message` ^2.0, `psr/http-server-handler` ^1.0 and
   `psr/http-server-middleware` ^1.0 join `require`. They are interfaces
   only, from PHP-FIG, not ecosystem components, so §31's rule that
   components couple through kariricode/contract still holds. The floors of
   kariricode/contract and kariricode/exception rise to ^2.14 and ^2.1, the
   first releases with the two families.

## Alternatives Considered

| Alternative | Why not |
|---|---|
| The middleware writes the 403 itself (ADR-007's reading) | a fifth hand-written error body, the thing Specification ADR-001 removes; the 401 would need the challenge configured twice |
| Answer 403 to an anonymous caller too | RFC 9110 reserves 403 for a request whose credentials do not change the answer; an anonymous caller is asked to authenticate |
| Treat a missing identity as anonymous | a misassembled pipeline would look like ordinary refusals in production, or pass where the authorizer grants anonymous access |
| PSR interfaces in `suggest`, the middleware as an optional class | the conformance suite keeps `require-dev` empty (ADR-009), so tests and static analysis need the interfaces at runtime anyway; an optional parent interface makes the class fail to load instead of failing at install |
| A second package, kariricode/authorization-http | one middleware of a hundred lines; the edge belongs to the component it adapts (ARFA 1.3 P4) |

## Consequences

### Positive
- `MiddlewareSlot::Authorization` has a middleware; a refusal reaches the client as the same problem details every other failure produces.
- Every edge maps a denial without knowing this component: it reads the family.

### Negative
- Three runtime dependencies, interfaces only.
- An application that installs authorization on an older kariricode/contract or kariricode/exception must update them first.
- A route needs the closure to say what it asks for; the middleware does not guess an action from the path.

## References
- KaririCode Specification 4.8.1 §8.4, §31; errata E-047, E-073.
- KaririCode Specification ADR-001 (protocol-agnostic error model) and ADR-002 (corrections).
- ARFA 1.3 P4.
- RFC 9110 §15.5.2 (401 Unauthorized) and §15.5.4 (403 Forbidden).
- OWASP ASVS 5.0 8.2.1 (function-level access control) and 8.3.1 (enforced at a trusted service layer).
- PHP-FIG PSR-7 and PSR-15.
- kariricode/contract 2.14.0; kariricode/exception 2.1.0; kariricode/http ADR-008.
- ADR-007; ADR-010.
