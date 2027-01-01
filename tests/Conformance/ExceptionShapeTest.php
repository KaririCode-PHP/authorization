<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tests\Conformance;

use Closure;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use ReflectionClass;
use ReflectionMethod;
use ReflectionNamedType;
use ReflectionParameter;
use SplFileInfo;
use Throwable;

/**
 * The shape of a failure class and the names of Specification 4.8.1 (§8.4,
 * §18, §29.2), over every type of src/: an exception is a final class built
 * only by its named constructors, with a private constructor and one code;
 * no named constructor takes its text or writes its data into it; each one
 * reports the line that called it; no method outside an exception returns
 * one; no name contradicts its declaration. What the package cannot
 * change before its next major release is listed in the constants below,
 * with the decision record that schedules it. The lists are exact: a new
 * deviation fails, and so does a listed one that no longer exists.
 */
#[CoversNothing]
final class ExceptionShapeTest extends TestCase
{
    private const string SOURCE = __DIR__ . '/../../src';

    /** Exceptions whose public constructor stays, deprecated, until the next major release. */
    private const array PUBLIC_CONSTRUCTORS = [];

    /** Exceptions that carry several codes until the next major release gives each its own class: class => codes. */
    private const array SEVERAL_CODES = [
        // ADR-011: 6.0.0 gives each rule and each failure its own class.
        \KaririCode\Authorization\Exception\InvalidConfigurationException::class => [7350, 7351, 7352, 7353, 7354, 7355, 7356, 7357, 7358, 7359, 7360, 7361],
        \KaririCode\Authorization\Exception\InvalidContextException::class       => [7340, 7341],
        \KaririCode\Authorization\Exception\PolicyNotFoundException::class       => [7310, 7311],
    ];

    /** Methods outside an exception that return one: adapters that map a caught failure at a boundary (§8.4). */
    private const array ADAPTERS = [];

    /** Names that a vendor interface, a protocol or a specification imposes (§18, E-089): name => what imposes it. */
    private const array IMPOSED_NAMES = [];

    /** Names that contradict their declarations, deprecated until the next major release renames them (E-089). */
    private const array CONTRADICTING_NAMES = [];

    /** The parameter names that would let a caller write the text (§8.4, E-073). */
    private const string TEXT = '/\A(?:reason|rule|message|text|detail|details|requirement|description|why|hint|explanation)\z/';

    /** The names that ask a question (§18). */
    private const string QUESTION = '/^(?:is|has|can|should|was|needs)[A-Z]/';

    #[Test]
    public function everyExceptionIsFinal(): void
    {
        $open = [];

        foreach (self::exceptions() as $type) {
            if (!$type->isFinal()) {
                $open[] = $type->getName();
            }
        }

        self::assertSame([], $open);
    }

    #[Test]
    public function aConstructorIsPrivateUnlessItIsDeprecatedUntilTheNextMajor(): void
    {
        $public = [];

        foreach (self::exceptions() as $type) {
            $constructor = $type->getConstructor();
            $own         = null !== $constructor && $constructor->getDeclaringClass()->getName() === $type->getName();

            if ($own && $constructor->isPrivate()) {
                continue;
            }

            // A constructor inherited from the package's own base is deprecated there until the next major release.
            $public[] = $type->getName();
            self::assertTrue(\str_contains((string) $constructor?->getDocComment(), '@deprecated'), $type->getName() . ': a private constructor, or one deprecated until the next major release');
        }

        self::assertSame(self::sorted(self::PUBLIC_CONSTRUCTORS), self::sorted($public));
    }

    #[Test]
    public function eachExceptionCarriesOneCode(): void
    {
        $several = [];

        foreach (self::exceptions() as $type) {
            $codes = [];

            foreach (self::namedConstructors($type) as $method) {
                $exception = self::build($method);

                if (null !== $exception) {
                    $codes[] = $exception->getCode();
                }
            }

            self::assertNotSame([], $codes, $type->getName() . ': no named constructor could be built with sample arguments');
            $codes = \array_values(\array_unique($codes));
            \sort($codes);

            if (\count($codes) > 1) {
                $several[$type->getName()] = $codes;
            }
        }

        \ksort($several);
        $expected = self::SEVERAL_CODES;
        \ksort($expected);
        self::assertSame($expected, $several);
    }

    #[Test]
    public function noNamedConstructorTakesItsText(): void
    {
        $found = [];

        foreach (self::exceptions() as $type) {
            foreach (self::namedConstructors($type) as $method) {
                if (\str_contains((string) $method->getDocComment(), '@deprecated')) {
                    continue; // removed in the next major release, with the text it takes
                }

                foreach ($method->getParameters() as $parameter) {
                    if (1 === \preg_match(self::TEXT, $parameter->getName())) {
                        $found[] = $type->getName() . '::' . $method->getName() . '($' . $parameter->getName() . ')';
                    }
                }
            }
        }

        self::assertSame([], $found);
    }

    #[Test]
    public function eachNamedConstructorStatesAFixedText(): void
    {
        $varying = [];

        foreach (self::exceptions() as $type) {
            foreach (self::namedConstructors($type) as $method) {
                if (\str_contains((string) $method->getDocComment(), '@deprecated')) {
                    continue; // removed in the next major release, with the text it takes
                }

                $first  = self::build($method);
                $second = self::build($method, 1);

                if (null !== $first && null !== $second && $first->getMessage() !== $second->getMessage()) {
                    $varying[] = $type->getName() . '::' . $method->getName();
                }
            }
        }

        self::assertSame([], $varying, 'the text states the rule; what varies is typed data (§8.4, E-073)');
    }

    #[Test]
    public function eachNamedConstructorReportsTheLineThatCallsIt(): void
    {
        $elsewhere = [];

        foreach (self::exceptions() as $type) {
            if (!self::reportsTheCaller($type)) {
                continue; // a base that records the line of `new`, as PHP does
            }

            foreach (self::namedConstructors($type) as $method) {
                $arguments = self::arguments($method);

                if (null === $arguments) {
                    continue;
                }

                $class          = $type->getName();
                $name           = $method->getName();
                [$built, $line] = [$class::$name(...$arguments), __LINE__];
                self::assertInstanceOf(Throwable::class, $built);

                if (__FILE__ !== $built->getFile() || $built->getLine() !== $line) {
                    $elsewhere[] = $class . '::' . $name;
                }
            }
        }

        self::assertSame([], $elsewhere, 'a named constructor runs `new self` itself, so kariricode/exception reports the throw site (§8.4, E-074)');
    }

    #[Test]
    public function noMethodOutsideAnExceptionReturnsOne(): void
    {
        $found = [];

        foreach (self::types() as $type) {
            if ($type->isSubclassOf(Throwable::class)) {
                continue;
            }

            foreach ($type->getMethods() as $method) {
                $returns = $method->getReturnType();

                if ($method->getDeclaringClass()->getName() === $type->getName()
                    && $returns instanceof ReflectionNamedType
                    && !$returns->isBuiltin()
                    && \is_a($returns->getName(), Throwable::class, allow_string: true)) {
                    $found[] = $type->getName() . '::' . $method->getName();
                }
            }
        }

        self::assertSame(self::sorted(self::ADAPTERS), self::sorted($found));
    }

    #[Test]
    public function namesDoNotContradictTheirDeclarations(): void
    {
        $found = [];

        foreach (self::types() as $type) {
            \array_push($found, ...self::contradictingMethods($type));
            \array_push($found, ...self::contradictingProperties($type));
        }

        $known = [...\array_keys(self::IMPOSED_NAMES), ...self::CONTRADICTING_NAMES];
        self::assertSame(self::sorted($known), self::sorted($found));
    }

    /**
     * @param ReflectionClass<object> $type
     * @return list<string>
     */
    private static function contradictingMethods(ReflectionClass $type): array
    {
        $found = [];

        foreach ($type->getMethods() as $method) {
            if ($method->getDeclaringClass()->getName() !== $type->getName()) {
                continue;
            }

            $returns     = (string) $method->getReturnType();
            $contradicts = match (true) {
                1 === \preg_match(self::QUESTION, $method->getName())          => !\in_array($returns, ['bool', '?bool'], true),
                1 === \preg_match('/^(?:get|to|as)[A-Z]/', $method->getName()) => \in_array($returns, ['', 'void', 'never'], true),
                1 === \preg_match('/^set[A-Z]/', $method->getName())           => !\in_array($returns, ['void', 'self', 'static', $type->getName()], true),
                default                                                        => false,
            };

            if ($contradicts) {
                $found[] = $type->getName() . '::' . $method->getName();
            }
        }

        return $found;
    }

    /**
     * @param ReflectionClass<object> $type
     * @return list<string>
     */
    private static function contradictingProperties(ReflectionClass $type): array
    {
        $found = [];

        foreach ($type->getProperties() as $property) {
            if ($property->getDeclaringClass()->getName() === $type->getName()
                && 1 === \preg_match(self::QUESTION, $property->getName())
                && !\in_array((string) $property->getType(), ['bool', '?bool'], true)) {
                $found[] = $type->getName() . '::$' . $property->getName();
            }
        }

        return $found;
    }

    /**
     * @param ReflectionClass<Throwable> $type
     *
     * @return list<ReflectionMethod> the public static methods that build the exception
     */
    private static function namedConstructors(ReflectionClass $type): array
    {
        return \array_values(\array_filter(
            $type->getMethods(ReflectionMethod::IS_STATIC | ReflectionMethod::IS_PUBLIC),
            static fn(ReflectionMethod $method): bool => $method->isStatic() && $method->isPublic()
                && $method->getDeclaringClass()->getName() === $type->getName()
                && \in_array((string) $method->getReturnType(), ['self', 'static', $type->getName()], true),
        ));
    }

    /** The exception a named constructor builds from sample arguments, or null when a parameter has no sample. */
    private static function build(ReflectionMethod $method, int $variant = 0): ?Throwable
    {
        $arguments = self::arguments($method, $variant);

        if (null === $arguments) {
            return null;
        }

        $built = $method->invokeArgs(null, $arguments);
        self::assertInstanceOf(Throwable::class, $built);

        return $built;
    }

    /**
     * Sample arguments for a named constructor, or null when a parameter has
     * no sample. Variant 1 gives every scalar, string and previous exception
     * another value, and a nullable one a value, so a text that writes its
     * data differs between the two variants; an enum keeps its first case,
     * since a case may select the rule.
     *
     * @return list<mixed>|null
     */
    private static function arguments(ReflectionMethod $method, int $variant = 0): ?array
    {
        $arguments = [];

        foreach ($method->getParameters() as $parameter) {
            $sample = (1 === $variant ? self::other($parameter) : null) ?? self::sample($parameter);

            if (null === $sample) {
                return null;
            }

            $arguments[] = $sample();
        }

        return $arguments;
    }

    /**
     * @return (Closure(): mixed)|null a second value for a scalar, a string or a previous exception
     */
    private static function other(ReflectionParameter $parameter): ?Closure
    {
        $type = $parameter->getType();

        if (!$type instanceof ReflectionNamedType || $parameter->isVariadic()) {
            return null;
        }

        return match ($type->getName()) {
            'string', 'mixed'                   => static fn(): string => 'other',
            'int'                               => static fn(): int => 2,
            'float'                             => static fn(): float => 2.0,
            'bool'                              => static fn(): bool => true,
            Throwable::class, \Exception::class => static fn(): Throwable => new \RuntimeException('other'),
            default                             => null,
        };
    }

    /**
     * Whether the base of the exception reports the line that called its
     * named constructor (kariricode/exception 2.0.6).
     *
     * @param ReflectionClass<Throwable> $type
     */
    private static function reportsTheCaller(ReflectionClass $type): bool
    {
        for ($class = $type; false !== $class; $class = $class->getParentClass()) {
            foreach ($class->getTraits() as $trait) {
                if ($trait->hasMethod('pointAtCaller')) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @return (Closure(): mixed)|null
     */
    private static function sample(ReflectionParameter $parameter): ?Closure
    {
        if ($parameter->isDefaultValueAvailable()) {
            return static fn(): mixed => $parameter->getDefaultValue();
        }

        $type = $parameter->getType();

        if ($type instanceof \ReflectionUnionType) {
            $type = $type->getTypes()[0]; // the first member of the union stands for it
        }

        if (!$type instanceof ReflectionNamedType) {
            return null === $type ? static fn(): string => 'sample' : null;
        }

        if ($type->allowsNull()) {
            return static fn(): mixed => null;
        }

        $name = $type->getName();

        return match (true) {
            'string' === $name, 'mixed' === $name                   => static fn(): string => 'sample',
            'int' === $name                                         => static fn(): int => 1,
            'float' === $name                                       => static fn(): float => 1.0,
            'bool' === $name                                        => static fn(): bool => false,
            'array' === $name                                       => self::listOf($parameter),
            \enum_exists($name)                                     => self::firstCase($name),
            Throwable::class === $name, \Exception::class === $name => static fn(): Throwable => new \RuntimeException('sample'),
            \Error::class === $name                                 => static fn(): Throwable => new \Error('sample'),
            \class_exists($name) && \is_a($name, Throwable::class, allow_string: true) && (new ReflectionClass($name))->isInternal()
                                                                                                                     => static fn(): object => (new ReflectionClass($name))->newInstance('sample'),
            (\class_exists($name) || \interface_exists($name)) && \is_a($name, Throwable::class, allow_string: true) => self::packageFailure($name),
            default                                                                                                  => null,
        };
    }

    /**
     * @return Closure(): array<mixed> an empty array, or one failure when the docblock asks for a list of them
     */
    private static function listOf(ReflectionParameter $parameter): Closure
    {
        $doc        = (string) $parameter->getDeclaringFunction()->getDocComment();
        $throwables = 1 === \preg_match('/@param\s+(?:non-empty-)?(?:list|array)<\\\\?Throwable>\s+\$' . $parameter->getName() . '\b/', $doc);

        return $throwables ? static fn(): array => [new \RuntimeException('sample')] : static fn(): array => [];
    }

    /**
     * @return (Closure(): Throwable)|null a failure of src/ of the given type, built by the first of its named constructors that takes no failure of its own
     */
    private static function packageFailure(string $type): ?Closure
    {
        foreach (self::exceptions() as $candidate) {
            if (!\is_a($candidate->getName(), $type, allow_string: true)) {
                continue;
            }

            foreach (self::namedConstructors($candidate) as $method) {
                $own = \array_filter(
                    $method->getParameters(),
                    static fn(ReflectionParameter $parameter): bool => !$parameter->isDefaultValueAvailable()
                        && $parameter->getType() instanceof ReflectionNamedType
                        && !$parameter->getType()->isBuiltin()
                        && \is_a($parameter->getType()->getName(), Throwable::class, allow_string: true),
                );

                if ([] === $own) {
                    return static fn(): Throwable => self::build($method) ?? new \RuntimeException('sample');
                }
            }
        }

        return null;
    }

    /**
     * @return (Closure(): mixed)|null the first case of an enum, or null when it has none
     */
    private static function firstCase(string $enum): ?Closure
    {
        $cases = \enum_exists($enum) ? (new \ReflectionEnum($enum))->getCases() : [];

        return [] === $cases ? null : static fn(): mixed => $cases[0]->getValue();
    }

    /**
     * @return list<ReflectionClass<Throwable>> the concrete exceptions src/ declares
     */
    private static function exceptions(): array
    {
        return \array_values(\array_filter(
            self::types(),
            static fn(ReflectionClass $type): bool => $type->isSubclassOf(Throwable::class) && !$type->isAbstract() && !$type->isInterface(),
        ));
    }

    /**
     * @return list<ReflectionClass<object>> every class, interface, trait and enum src/ declares
     */
    private static function types(): array
    {
        $types = [];
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(self::SOURCE, RecursiveDirectoryIterator::SKIP_DOTS));

        foreach ($files as $file) {
            if (!$file instanceof SplFileInfo || 'php' !== $file->getExtension()) {
                continue;
            }

            foreach (self::declared((string) \file_get_contents($file->getPathname())) as $name) {
                if (\class_exists($name) || \interface_exists($name) || \trait_exists($name) || \enum_exists($name)) {
                    $types[] = new ReflectionClass($name);
                }
            }
        }

        return $types;
    }

    /**
     * @return list<string> the types a file declares by name
     */
    private static function declared(string $code): array
    {
        $tokens    = \token_get_all($code);
        $namespace = '';
        $names     = [];

        foreach ($tokens as $index => $token) {
            if (!\is_array($token)) {
                continue;
            }

            if (T_NAMESPACE === $token[0]) {
                $namespace = self::nameAfter($tokens, $index) . '\\';
            } elseif (\in_array($token[0], [T_CLASS, T_INTERFACE, T_TRAIT, T_ENUM], true) && '' !== self::nameAfter($tokens, $index)) {
                $names[] = $namespace . self::nameAfter($tokens, $index);
            }
        }

        return $names;
    }

    /**
     * @param array<int, array{int, string, int}|string> $tokens
     */
    private static function nameAfter(array $tokens, int $index): string
    {
        $next = $index + 1;

        while (isset($tokens[$next]) && \is_array($tokens[$next]) && T_WHITESPACE === $tokens[$next][0]) {
            ++$next;
        }

        $token = $tokens[$next] ?? '';

        return \is_array($token) && \in_array($token[0], [T_STRING, T_NAME_QUALIFIED], true) ? $token[1] : '';
    }

    /**
     * @param array<array-key, string> $names
     *
     * @return list<string>
     */
    private static function sorted(array $names): array
    {
        $names = \array_values($names);
        \sort($names);

        return $names;
    }
}
