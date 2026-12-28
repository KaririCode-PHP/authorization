<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\Integration\Http;

use Closure;
use KaririCode\Authorization\Contract\Authorizer;
use KaririCode\Authorization\Contract\ResourceOwner;
use KaririCode\Authorization\Exception\AccessDeniedException;
use KaririCode\Authorization\Exception\AuthenticationRequiredException;
use KaririCode\Authorization\Exception\AzCode;
use KaririCode\Authorization\Exception\IdentityMissingException;
use KaririCode\Authorization\Integration\Http\AuthorizationMiddleware;
use KaririCode\Authorization\Tests\Support\Principal;
use KaririCode\Authorization\ValueObject\AuthorizationContext;
use KaririCode\Authorization\ValueObject\AuthorizationResult;
use KaririCode\Authorization\ValueObject\ResourceIdentifier;
use KaririCode\Contract\Exception\Configuration;
use KaririCode\Contract\Exception\PermissionDenied;
use KaririCode\Contract\Exception\Unauthenticated;
use KaririCode\Contract\Security\Identity;
use KaririCode\Exception\Failure;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

#[CoversClass(AuthorizationMiddleware::class)]
#[CoversClass(AccessDeniedException::class)]
#[CoversClass(AuthenticationRequiredException::class)]
#[CoversClass(IdentityMissingException::class)]
final class AuthorizationMiddlewareTest extends TestCase
{
    /** @var list<AuthorizationContext> */
    private array $asked = [];

    /** @var list<ServerRequestInterface> */
    private array $passed = [];

    // ── Decisions ────────────────────────────────────────────────────────

    #[Test]
    public function aGrantedRequestGoesOnWithItsResult(): void
    {
        $response = $this->middleware(AuthorizationResult::granted('editor of the invoice'))->process($this->request(['identity' => new Principal('user-1'), '_route' => 'invoices.approve', 'id' => '42']), $this->handler());

        self::assertSame(204, $response->getStatusCode());
        self::assertCount(1, $this->passed);
        $result = $this->passed[0]->getAttribute(AuthorizationMiddleware::RESULT_ATTRIBUTE);
        self::assertInstanceOf(AuthorizationResult::class, $result);
        self::assertTrue($result->isGranted());
        self::assertSame('invoice.approve', $this->asked[0]->action);
        self::assertSame('invoice#42', $this->asked[0]->resource?->toString());
    }

    #[Test]
    #[Group('fail-closed')]
    public function anAuthenticatedIdentityThatIsRefusedIsAccessDenied(): void
    {
        try {
            $this->middleware(AuthorizationResult::denied('not the owner'))->process($this->request(['identity' => new Principal('user-1'), '_route' => 'invoices.approve', 'id' => '42']), $this->handler());
            self::fail('a refused request went on');
        } catch (AccessDeniedException $e) {
            self::assertSame(AzCode::AccessDenied, $e->errorCode);
            self::assertSame('invoice.approve', $e->action);
            self::assertInstanceOf(PermissionDenied::class, $e);
            self::assertSame('AZ_7370', Failure::of($e)->code);
            self::assertStringNotContainsString('42', $e->getMessage(), 'nothing of the request is in the message');
        }

        self::assertSame([], $this->passed);
    }

    #[Test]
    #[Group('fail-closed')]
    public function anAnonymousCallerThatIsRefusedMustAuthenticate(): void
    {
        try {
            $this->middleware(AuthorizationResult::implicitDeny())->process($this->request(['identity' => Principal::anonymous(), '_route' => 'invoices.approve', 'id' => '42']), $this->handler());
            self::fail('a refused request went on');
        } catch (AuthenticationRequiredException $e) {
            self::assertSame(AzCode::AuthenticationRequired, $e->errorCode);
            self::assertSame('invoice.approve', $e->action);
            self::assertInstanceOf(Unauthenticated::class, $e);
        }

        self::assertSame([], $this->passed);
    }

    #[Test]
    #[Group('fail-closed')]
    public function anAbstentionIsARefusal(): void
    {
        $this->expectException(AccessDeniedException::class);

        $this->middleware(AuthorizationResult::abstain())->process($this->request(['identity' => new Principal('user-1'), '_route' => 'invoices.approve', 'id' => '7']), $this->handler());
    }

    #[Test]
    public function aRequestThatNeedsNoDecisionGoesOnWithoutAskingTheAuthorizer(): void
    {
        $response = $this->middleware(AuthorizationResult::denied('never asked'))->process($this->request(['identity' => Principal::anonymous(), '_route' => 'health']), $this->handler());

        self::assertSame(204, $response->getStatusCode());
        self::assertSame([], $this->asked);
        self::assertNull($this->passed[0]->getAttribute(AuthorizationMiddleware::RESULT_ATTRIBUTE));
    }

    // ── The identity ─────────────────────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function aRequestWithoutAnIdentityFailsAsAConfigurationError(): void
    {
        try {
            $this->middleware(AuthorizationResult::granted('never asked'))->process($this->request(['_route' => 'invoices.approve', 'id' => '42']), $this->handler());
            self::fail('a request without an identity went on');
        } catch (IdentityMissingException $e) {
            self::assertSame(AzCode::IdentityMissing, $e->errorCode);
            self::assertSame('identity', $e->attribute);
            self::assertInstanceOf(Configuration::class, $e);
            self::assertSame('[AZ_7372] No identity is on the request: the authentication middleware runs before the authorization edge.', $e->getMessage());
        }

        self::assertSame([], $this->asked, 'no anonymous decision is guessed at');
    }

    #[Test]
    public function theIdentityIsReadFromTheAttributeItIsGiven(): void
    {
        $principal  = new Principal('user-9');
        $middleware = new AuthorizationMiddleware(authorizer: $this->authorizer(AuthorizationResult::granted('ok')), context: $this->routes(), identityAttribute: 'principal');

        $middleware->process($this->request(['identity' => 'not read', 'principal' => $principal, '_route' => 'invoices.approve', 'id' => '1']), $this->handler());

        self::assertSame($principal, $this->asked[0]->identity);
        self::assertCount(1, $this->passed);
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private function middleware(AuthorizationResult $answer): AuthorizationMiddleware
    {
        return new AuthorizationMiddleware(authorizer: $this->authorizer($answer), context: $this->routes());
    }

    /** @return Closure(ServerRequestInterface, Identity): ?AuthorizationContext */
    private function routes(): Closure
    {
        return static function (ServerRequestInterface $request, Identity $identity): ?AuthorizationContext {
            $id = $request->getAttribute('id');

            return match ($request->getAttribute('_route')) {
                'invoices.approve' => new AuthorizationContext(identity: $identity, action: 'invoice.approve', resource: ResourceIdentifier::of('invoice', \is_string($id) ? $id : 'unknown')),
                default            => null,
            };
        };
    }

    private function authorizer(AuthorizationResult $answer): Authorizer
    {
        $asked = function (AuthorizationContext $context): void {
            $this->asked[] = $context;
        };

        return new readonly class ($answer, $asked) implements Authorizer {
            /** @param Closure(AuthorizationContext): void $asked */
            public function __construct(private AuthorizationResult $answer, private Closure $asked) {}

            public function authorize(AuthorizationContext $context): AuthorizationResult
            {
                ($this->asked)($context);

                return $this->answer;
            }

            public function can(Identity $identity, string $action, ResourceIdentifier|ResourceOwner|string|null $resource = null, array $attributes = []): bool
            {
                return $this->answer->isGranted();
            }

            public function check(Identity $identity, string $action, ResourceIdentifier|ResourceOwner|string|null $resource = null, array $attributes = []): AuthorizationResult
            {
                return $this->answer;
            }
        };
    }

    /**
     * @param array<string, mixed> $attributes
     */
    private function request(array $attributes): ServerRequestInterface
    {
        $request = $this->createStub(ServerRequestInterface::class);
        $request->method('getAttribute')->willReturnCallback(static fn(string $name, mixed $default = null): mixed => $attributes[$name] ?? $default);
        $request->method('withAttribute')->willReturnCallback(fn(string $name, mixed $value): ServerRequestInterface => $this->request([...$attributes, $name => $value]));

        return $request;
    }

    private function handler(): RequestHandlerInterface
    {
        $response = $this->createStub(ResponseInterface::class);
        $response->method('getStatusCode')->willReturn(204);
        $passed = function (ServerRequestInterface $request): void {
            $this->passed[] = $request;
        };

        return new readonly class ($response, $passed) implements RequestHandlerInterface {
            /** @param Closure(ServerRequestInterface): void $passed */
            public function __construct(private ResponseInterface $response, private Closure $passed) {}

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                ($this->passed)($request);

                return $this->response;
            }
        };
    }
}
