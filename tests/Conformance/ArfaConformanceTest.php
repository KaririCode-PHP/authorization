<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Conformance;

use KaririCode\Authorization\Exception\AzCode;
use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * KaririCode Spec V4.3.3 §29.2 conformance rules, gate G4 (§29.3) and the
 * supply-chain checks of §24/§32, executed against the repository.
 */
#[CoversNothing]
final class ArfaConformanceTest extends TestCase
{
    private const array FAMILIES = ['Validation', 'NotFound', 'Configuration', 'Protocol', 'ContainerFailure', 'Runtime'];

    private const array DOC_LABELS = ['Preconditions:', 'Thread-safety:', 'Side effects:', 'Example:', 'References:', '@since'];

    #[Test]
    public function everyFileDeclaresStrictTypesAndOneMatchingType(): void
    {
        foreach (SourceTree::files() as $relative => $path) {
            $code = SourceTree::read($path);
            self::assertStringContainsString('declare(strict_types=1);', $code, $relative);
            self::assertSame(1, \preg_match_all('/^(?:final |abstract |readonly )*(?:class|interface|enum|trait) \w+/m', $code), $relative);
        }
        self::assertCount(\count(SourceTree::files()), SourceTree::types(), 'every file maps to its PSR-4 type');
    }

    #[Test]
    public function namesAvoidBannedSuffixesAndVagueNouns(): void
    {
        foreach (SourceTree::types() as $fqcn => $type) {
            self::assertDoesNotMatchRegularExpression('/Interface$|Manager|Helper|Util/', $type->getShortName(), $fqcn . ' (§16)');
        }
    }

    #[Test]
    public function concreteClassesAreFinalAndValueCarriersAreReadonly(): void
    {
        foreach (SourceTree::types() as $fqcn => $type) {
            if ($type->isInterface() || $type->isEnum() || $type->isAbstract()) {
                continue;
            }
            self::assertTrue($type->isFinal(), $fqcn . ' must be final');
            $carrier = 1 === \preg_match('/\\\\(ValueObject|Event|Configuration)\\\\/', $fqcn) || [] !== $type->getAttributes(\Attribute::class);
            if ($carrier) {
                self::assertTrue($type->isReadOnly(), $fqcn . ' must be a readonly class');
            }
        }
    }

    #[Test]
    public function noSerializationMagicAccessorsHooksOrStaticState(): void
    {
        foreach (SourceTree::types() as $fqcn => $type) {
            foreach ($type->getMethods() as $method) {
                if ($method->getDeclaringClass()->getName() !== $fqcn) {
                    continue;
                }
                $name = $method->getName();
                self::assertNotContains($name, ['toArray', 'fromArray', 'jsonSerialize'], $fqcn . ' (E-001)');
                self::assertFalse(\str_starts_with($name, '__') && '__construct' !== $name, $fqcn . '::' . $name . ' (magic method)');
                self::assertDoesNotMatchRegularExpression('/^[gs]et[A-Z]/', $name, $fqcn . '::' . $name . ' (§18 accessor)');
            }
            foreach ($type->getProperties() as $property) {
                self::assertFalse($property->isStatic(), $fqcn . '::$' . $property->getName() . ' is static state (§12)');
                if (!$type->isInterface()) {
                    self::assertFalse($property->hasHooks(), $fqcn . '::$' . $property->getName() . ' declares hooks (E-040)');
                }
            }
        }
    }

    #[Test]
    public function inheritanceDepthWithinTheEcosystemIsAtMostTwo(): void
    {
        foreach (SourceTree::types() as $fqcn => $type) {
            $depth  = 0;
            $parent = $type->getParentClass();
            while (false !== $parent && \str_starts_with($parent->getName(), 'KaririCode\\')) {
                ++$depth;
                $parent = $parent->getParentClass();
            }
            self::assertLessThanOrEqual(2, $depth, $fqcn);
        }
    }

    #[Test]
    public function everyExceptionHasOneContractFamilyAndCodesInRange(): void
    {
        foreach (SourceTree::types() as $fqcn => $type) {
            if (!$type->isSubclassOf(\Throwable::class) || $type->isAbstract()) {
                continue;
            }
            $families = \array_filter(self::FAMILIES, static fn(string $f): bool => $type->implementsInterface('KaririCode\\Contract\\Exception\\' . $f));
            self::assertCount(1, $families, $fqcn . ' (Spec V4.3.3 §8.4)');
            $base = $type->getParentClass();
            self::assertNotFalse($base, $fqcn);
            self::assertSame('KaririCode\\Exception', $base->getNamespaceName(), $fqcn . ' extends a kariricode/exception family base (ADR-010)');
            self::assertSame([], $type->getReflectionConstants(\ReflectionClassConstant::IS_PUBLIC), $fqcn . ': codes live in AzCode, not in class constants');
        }

        foreach (AzCode::cases() as $case) {
            self::assertTrue(AzCode::block()->contains($case->value), 'AzCode::' . $case->name . ' sits in 7300–7499');
        }
    }

    #[Test]
    public function throwSitesUseNamedFactoriesAndNoCatchFailsOpen(): void
    {
        foreach (SourceTree::files() as $relative => $path) {
            $code = SourceTree::code($path);
            self::assertStringNotContainsString('throw new ', $code, $relative . ': throw sites use named factories (§8.4)');
            foreach (['error_log(', 'method_exists(', 'fromCallable(', 'fn' . ' ('] as $banned) {
                self::assertStringNotContainsString($banned, $code, $relative . ': ' . $banned);
            }
            \preg_match_all('/catch \([^)]*\)\s*\{(?<body>[^}]*)\}/', $code, $catches);
            foreach ($catches['body'] as $body) {
                self::assertMatchesRegularExpression('/\bthrow\b|\$failures\[\]/', $body, $relative . ': catch fails open (A10:2025)');
            }
        }
    }

    #[Test]
    public function sectionMarkersAreExactly72Characters(): void
    {
        foreach (SourceTree::files() as $relative => $path) {
            foreach (\explode("\n", SourceTree::read($path)) as $number => $line) {
                $trimmed = \ltrim($line);
                if (\str_starts_with($trimmed, '// ──')) {
                    self::assertSame(72, \mb_strlen($trimmed), $relative . ':' . ($number + 1));
                }
            }
        }
    }

    #[Test]
    public function everyTypeDocblockHasTheCanonicalSections(): void
    {
        foreach (SourceTree::types() as $fqcn => $type) {
            $doc = (string) $type->getDocComment();
            foreach (self::DOC_LABELS as $label) {
                self::assertStringContainsString($label, $doc, $fqcn . ' (§17: ' . $label . ')');
            }
        }
    }

    #[Test]
    public function documentationReferencesResolve(): void
    {
        $root      = SourceTree::root();
        $documents = [$root . '/README.md', $root . '/CONTRIBUTING.md', ...\glob($root . '/docs/*/*.md') ?: [], ...\array_values(SourceTree::files())];
        $missing   = [];
        foreach ($documents as $document) {
            $text = SourceTree::read($document);
            \preg_match_all('#docs/(?:adr|spec|quality|security)/[\w.-]+\.md#', $text, $paths);
            foreach ($paths[0] as $reference) {
                \is_file($root . '/' . $reference) || $missing[] = \basename($document) . ' -> ' . $reference;
            }
            \preg_match_all('/\bADR-(\d{3})\b/', $text, $adrs);
            foreach (\array_unique($adrs[1]) as $number) {
                [] !== (\glob($root . "/docs/adr/ADR-{$number}-*.md") ?: []) || $missing[] = \basename($document) . " -> ADR-{$number}";
            }
        }
        self::assertSame([], $missing);
    }

    #[Test]
    public function composerDeclaresTheConformanceAndTheToolchain(): void
    {
        $composer = $this->composer();
        $extra    = $composer['extra'] ?? null;
        self::assertIsArray($extra);
        self::assertSame(
            ['arfa' => ['version' => '1.3', 'level' => 1], 'asvs' => ['version' => '5.0', 'level' => 2], 'spec' => '4.6.0', 'error-code-range' => 'AZ 7300–7499'],
            $extra['kariricode'] ?? null,
            'Spec V4.3.3 §4 and gate G4',
        );
        self::assertSame(['php', 'kariricode/contract', 'kariricode/exception'], \array_keys((array) ($composer['require'] ?? [])), 'the contract and the exception bases are the only runtime dependencies (§31)');
        self::assertArrayNotHasKey('require-dev', $composer, 'KaririCode Devkit installs the toolchain (ADR-009)');

        $devkit = require SourceTree::root() . '/devkit.php';
        self::assertIsArray($devkit);
        self::assertTrue($devkit['root_configs'] ?? false, 'kcode runs the configs committed at the root (§31)');
        $tools = $devkit['tools'] ?? null;
        self::assertIsArray($tools);
        foreach (['phpunit', 'phpstan', 'psalm', 'php-cs-fixer', 'infection/infection', 'tomasvotruba/cognitive-complexity'] as $tool) {
            self::assertArrayHasKey($tool, $tools);
        }
    }

    #[Test]
    public function callsWithThreeOrMoreArgumentsNameThem(): void
    {
        $offenders = [];
        foreach (SourceTree::files() as $relative => $path) {
            foreach (self::unnamedCallLines(SourceTree::read($path)) as $line) {
                $offenders[] = $relative . ':' . $line;
            }
        }

        self::assertSame([], $offenders, 'Spec V4.3.3 §30: a method call, static call or `new` with three or more arguments names them');
    }

    #[Test]
    public function theLockFileIsVersionedButNotDistributedAndCiIsPinned(): void
    {
        $root = SourceTree::root();
        self::assertStringNotContainsString('composer.lock', SourceTree::read($root . '/.gitignore'));
        self::assertMatchesRegularExpression('#^/composer\.lock\s+export-ignore$#m', SourceTree::read($root . '/.gitattributes'));

        \preg_match_all('/uses:\s*([^\s#]+)/', SourceTree::read($root . '/.github/workflows/ci.yml'), $uses);
        self::assertNotEmpty($uses[1]);
        foreach ($uses[1] as $action) {
            self::assertMatchesRegularExpression('/@[0-9a-f]{40}$/', $action, $action);
        }
    }

    #[Test]
    public function theTreeHasNoScaffoldingArtifacts(): void
    {
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator(SourceTree::root(), \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::SELF_FIRST,
        );
        foreach ($iterator as $entry) {
            \assert($entry instanceof \SplFileInfo);
            if (\str_contains($entry->getPathname(), '/vendor/')) {
                continue;
            }
            self::assertStringNotContainsString('{', $entry->getFilename(), 'brace-expansion leftover: ' . $entry->getPathname());
        }
    }

    /** @return list<int> start lines of the calls with three or more arguments, spreads aside, one of them positional */
    private static function unnamedCallLines(string $code): array
    {
        $calls = new NodeFinder()->find(
            new ParserFactory()->createForHostVersion()->parse($code) ?? [],
            static fn(Node $node): bool => $node instanceof Node\Expr\MethodCall
                || $node instanceof Node\Expr\NullsafeMethodCall
                || $node instanceof Node\Expr\StaticCall
                || ($node instanceof Node\Expr\New_ && !$node->class instanceof Node\Stmt\Class_),
        );
        $lines = [];
        foreach ($calls as $call) {
            if (!$call instanceof Node\Expr\CallLike || $call->isFirstClassCallable()) {
                continue;
            }
            $arguments = \array_filter($call->getArgs(), static fn(Node\Arg $argument): bool => !$argument->unpack);
            if (\count($arguments) >= 3 && [] !== \array_filter($arguments, static fn(Node\Arg $argument): bool => null === $argument->name)) {
                $lines[] = $call->getStartLine();
            }
        }

        return $lines;
    }

    /** @return array<string, mixed> */
    private function composer(): array
    {
        $composer = \json_decode(SourceTree::read(SourceTree::root() . '/composer.json'), true, flags: \JSON_THROW_ON_ERROR);
        self::assertIsArray($composer);

        /** @var array<string, mixed> $composer */
        return $composer;
    }
}
