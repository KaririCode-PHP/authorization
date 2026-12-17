<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Unit\Core\Policy;

use KaririCode\Authorization\Core\Policy\CompositePolicy;
use KaririCode\Authorization\Enum\AccessStrategy;
use KaririCode\Authorization\Enum\Decision;
use KaririCode\Authorization\Exception\InvalidConfigurationException;
use KaririCode\Authorization\Tests\Support\Fixtures;
use KaririCode\Authorization\Tests\Support\StubPolicy;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(CompositePolicy::class)]
final class CompositePolicyTest extends TestCase
{
    /**
     * The truth table of ADR-002 / CompositePolicy docblock.
     *
     * @return iterable<string, array{AccessStrategy, list<Decision>, Decision}>
     */
    public static function truthTable(): iterable
    {
        $G = Decision::Granted;
        $D = Decision::Denied;
        $A = Decision::Abstain;

        $rows = [
            'only Abstain'    => [[$A, $A], ['FirstApplicable' => $A, 'DenyOverrides' => $A, 'GrantOverrides' => $A, 'AnyOf' => $D, 'AllOf' => $D]],
            'Grant+Abstain'   => [[$A, $G], ['FirstApplicable' => $G, 'DenyOverrides' => $G, 'GrantOverrides' => $G, 'AnyOf' => $G, 'AllOf' => $D]],
            'Deny+Abstain'    => [[$A, $D], ['FirstApplicable' => $D, 'DenyOverrides' => $D, 'GrantOverrides' => $D, 'AnyOf' => $D, 'AllOf' => $D]],
            'Grant then Deny' => [[$G, $D], ['FirstApplicable' => $G, 'DenyOverrides' => $D, 'GrantOverrides' => $G, 'AnyOf' => $G, 'AllOf' => $D]],
            'Deny then Grant' => [[$D, $G], ['FirstApplicable' => $D, 'DenyOverrides' => $D, 'GrantOverrides' => $G, 'AnyOf' => $G, 'AllOf' => $D]],
            'only Grant'      => [[$G, $G], ['FirstApplicable' => $G, 'DenyOverrides' => $G, 'GrantOverrides' => $G, 'AnyOf' => $G, 'AllOf' => $G]],
        ];

        foreach ($rows as $label => [$verdicts, $expected]) {
            foreach (AccessStrategy::cases() as $strategy) {
                yield $strategy->name . ' / ' . $label => [$strategy, $verdicts, $expected[$strategy->name]];
            }
        }
    }

    /** @param list<Decision> $verdicts */
    #[Test]
    #[DataProvider('truthTable')]
    public function itCombinesVerdictsPerStrategy(AccessStrategy $strategy, array $verdicts, Decision $expected): void
    {
        $delegates = \array_map(
            static fn(int $i, Decision $d): StubPolicy => new StubPolicy('p' . $i, $d),
            \array_keys($verdicts),
            $verdicts,
        );

        $result = new CompositePolicy($delegates, $strategy)->evaluate(Fixtures::context());

        self::assertSame($expected, $result->decision);
    }

    #[Test]
    #[DataProvider('strategies')]
    public function itIgnoresDelegatesThatDoNotApply(AccessStrategy $strategy): void
    {
        $outOfScope = new StubPolicy('out-of-scope', Decision::Denied, applies: false);
        $inScope    = new StubPolicy('in-scope', Decision::Granted);

        $result = new CompositePolicy([$outOfScope, $inScope], $strategy)->evaluate(Fixtures::context());

        self::assertSame(Decision::Granted, $result->decision);
        self::assertSame(0, $outOfScope->evaluations);
    }

    #[Test]
    public function withNothingApplicableOnlyAnyOfDenies(): void
    {
        $context = Fixtures::context();
        foreach (AccessStrategy::cases() as $strategy) {
            $result   = new CompositePolicy([new StubPolicy('p', Decision::Granted, applies: false)], $strategy)->evaluate($context);
            $expected = AccessStrategy::AnyOf === $strategy ? Decision::Denied : Decision::Abstain;
            self::assertSame($expected, $result->decision, $strategy->name);
        }
    }

    #[Test]
    public function itAttributesTheFirstWinningDelegate(): void
    {
        $result = new CompositePolicy(
            [new StubPolicy('specific', Decision::Granted), new StubPolicy('global', Decision::Granted)],
            AccessStrategy::DenyOverrides,
        )->evaluate(Fixtures::context());

        self::assertSame('specific', $result->policyName);
    }

    #[Test]
    public function firstApplicableStopsAtTheFirstVerdict(): void
    {
        $later = new StubPolicy('later', Decision::Denied);

        new CompositePolicy([new StubPolicy('first', Decision::Granted), $later], AccessStrategy::FirstApplicable)
            ->evaluate(Fixtures::context());

        self::assertSame(0, $later->evaluations);
    }

    #[Test]
    public function allOfNamesTheDelegateThatWithheldConsent(): void
    {
        $result = new CompositePolicy(
            [new StubPolicy('owner', Decision::Granted), new StubPolicy('tier', Decision::Abstain)],
            AccessStrategy::AllOf,
            'Approval',
        )->evaluate(Fixtures::context());

        self::assertTrue($result->isDenied());
        self::assertSame('Approval', $result->policyName);
        self::assertStringContainsString('"tier"', $result->reason);
    }

    #[Test]
    public function itAppliesWhenAnyDelegateApplies(): void
    {
        $composite = new CompositePolicy([
            new StubPolicy('a', Decision::Granted, applies: false),
            new StubPolicy('b', Decision::Granted, applies: true),
        ]);

        self::assertTrue($composite->appliesTo(Fixtures::context()));
        self::assertSame('CompositePolicy', $composite->policyName());
    }

    #[Test]
    public function itRequiresAtLeastOneDelegate(): void
    {
        $this->expectException(InvalidConfigurationException::class);

        new CompositePolicy([]);
    }

    /** @return iterable<string, array{AccessStrategy}> */
    public static function strategies(): iterable
    {
        foreach (AccessStrategy::cases() as $strategy) {
            yield $strategy->name => [$strategy];
        }
    }
}
