<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Conformance;

use KaririCode\Authorization\Exception\AzCode;
use KaririCode\Exception\ErrorCodeTable;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * AzCode against the ecosystem registry of record, CODE-BLOCKS.md of
 * kariricode/exception, read from the installed package (ADR-010).
 */
#[CoversNothing]
final class CodeBlockRegistryTest extends TestCase
{
    private const string REGISTRY = __DIR__ . '/../../vendor/kariricode/exception/CODE-BLOCKS.md';

    #[Test]
    public function azCodeIsAValidCodeTable(): void
    {
        $table = new ErrorCodeTable(AzCode::class);

        self::assertSame('AZ', $table->prefix);
        self::assertSame([7300, 7499], [$table->block->first, $table->block->last]);
    }

    #[Test]
    public function theRegistryGivesThisPackageItsBlockAndPrefix(): void
    {
        $rows = \array_values(\array_filter(
            \file(self::REGISTRY, \FILE_IGNORE_NEW_LINES) ?: [],
            static fn(string $line): bool => \str_contains($line, '| kariricode/authorization |'),
        ));

        self::assertCount(1, $rows, 'one block for kariricode/authorization');
        self::assertMatchesRegularExpression('/\A\| 7300–7499 \| AZ \| kariricode\/authorization \| (released|claimed) \|/u', $rows[0]);
    }

    #[Test]
    public function codesFollowTheDocumentedLayout(): void
    {
        $ranges = [
            'policy lookup'       => [7310, 7319],
            'resource resolution' => [7320, 7329],
            'audit trail'         => [7330, 7339],
            'request context'     => [7340, 7349],
            'configuration'       => [7350, 7369],
            'HTTP edge'           => [7370, 7379],
        ];

        foreach (AzCode::cases() as $case) {
            $inRange = \array_filter($ranges, static fn(array $range): bool => $case->value >= $range[0] && $case->value <= $range[1]);
            self::assertCount(1, $inRange, $case->name . ' sits in a documented range');
        }
    }
}
