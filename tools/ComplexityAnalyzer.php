<?php

declare(strict_types=1);

namespace KaririCode\Authorization\Tools;

use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\ParserFactory;

/**
 * Measures the Spec V4.3.3 §13 per-method budgets on the PHP AST
 * (nikic/php-parser): cyclomatic complexity (McCabe 1976), cognitive
 * complexity (Campbell, SonarSource 2018), control-flow nesting and
 * parameter count; it also reports calls with three or more arguments
 * passed positionally (§30: named arguments at 3+ parameters).
 *
 * Preconditions: files contain valid PHP 8.4. Constructors whose
 * parameters are all promoted are parameter objects and are exempt from the
 * parameter budget; function calls (PHP built-ins and closures) are exempt
 * from the named-argument rule.
 *
 * Thread-safety: stateless.
 *
 * Side effects: reads the files it is given.
 *
 * Example:
 *
 *     $metrics = new ComplexityAnalyzer()->analyze(['src/Core/LayeredAuthorizer.php']);
 *
 * References: McCabe, "A Complexity Measure" (1976); Campbell, "Cognitive
 * Complexity" (SonarSource, 2018); Spec V4.3.3 §13, §30.
 *
 * @since 4.0.0
 */
final class ComplexityAnalyzer
{
    public const int MAX_CYCLOMATIC = 10;

    public const int MAX_COGNITIVE = 15;

    public const int MAX_NESTING = 3;

    public const int MAX_PARAMETERS = 4;

    public const int NAMED_ARGUMENTS_FROM = 3;

    /**
     * @param list<string> $files
     *
     * @return list<array{method: string, cyclomatic: int, cognitive: int, nesting: int, parameters: int, exempt: bool, positionalCalls: int}>
     */
    public function analyze(array $files): array
    {
        $parser  = new ParserFactory()->createForNewestSupportedVersion();
        $finder  = new NodeFinder();
        $metrics = [];

        foreach ($files as $file) {
            $code = \file_get_contents($file);
            $ast  = new NodeTraverser(new NameResolver())->traverse(false === $code ? [] : $parser->parse($code) ?? []);
            foreach ($finder->findInstanceOf($ast, Node\Stmt\ClassLike::class) as $class) {
                foreach ($class->getMethods() as $method) {
                    $body      = $method->stmts ?? [];
                    $metrics[] = [
                        'method'          => ($class->namespacedName ?? $class->name ?? 'class@anonymous') . '::' . $method->name->toString(),
                        'cyclomatic'      => 1 + \count($finder->find($body, self::isDecision(...))),
                        'cognitive'       => self::cognitive($body, 0, null),
                        'nesting'         => self::nesting($body, 0),
                        'parameters'      => \count($method->params),
                        'exempt'          => self::isParameterObject($method),
                        'positionalCalls' => \count($finder->find($body, self::isPositionalCall(...))),
                    ];
                }
            }
        }

        return $metrics;
    }

    /**
     * @param list<array{method: string, cyclomatic: int, cognitive: int, nesting: int, parameters: int, exempt: bool, positionalCalls: int}> $metrics
     *
     * @return list<string>
     */
    public static function violations(array $metrics): array
    {
        $violations = [];
        foreach ($metrics as $m) {
            $checks = [
                'cyclomatic' => [$m['cyclomatic'], self::MAX_CYCLOMATIC],
                'cognitive'  => [$m['cognitive'], self::MAX_COGNITIVE],
                'nesting'    => [$m['nesting'], self::MAX_NESTING],
                'parameters' => [$m['exempt'] ? 0 : $m['parameters'], self::MAX_PARAMETERS],
            ];
            foreach ($checks as $metric => [$value, $limit]) {
                if ($value > $limit) {
                    $violations[] = \sprintf('%s: %s %d > %d', $m['method'], $metric, $value, $limit);
                }
            }
            if ($m['positionalCalls'] > 0) {
                $violations[] = \sprintf('%s: %d call(s) with %d+ positional arguments', $m['method'], $m['positionalCalls'], self::NAMED_ARGUMENTS_FROM);
            }
        }

        return $violations;
    }

    /**
     * Highest value of each metric (exempt constructors excluded from parameters).
     *
     * @param list<array{method: string, cyclomatic: int, cognitive: int, nesting: int, parameters: int, exempt: bool, positionalCalls: int}> $metrics
     *
     * @return array{cyclomatic: int, cognitive: int, nesting: int, parameters: int}
     */
    public static function peaks(array $metrics): array
    {
        $peaks = ['cyclomatic' => 0, 'cognitive' => 0, 'nesting' => 0, 'parameters' => 0];
        foreach ($metrics as $m) {
            $peaks['cyclomatic'] = \max($peaks['cyclomatic'], $m['cyclomatic']);
            $peaks['cognitive']  = \max($peaks['cognitive'], $m['cognitive']);
            $peaks['nesting']    = \max($peaks['nesting'], $m['nesting']);
            $peaks['parameters'] = $m['exempt'] ? $peaks['parameters'] : \max($peaks['parameters'], $m['parameters']);
        }

        return $peaks;
    }

    private static function isDecision(Node $node): bool
    {
        return match (true) {
            $node instanceof Node\Stmt\If_,
            $node instanceof Node\Stmt\ElseIf_,
            $node instanceof Node\Stmt\For_,
            $node instanceof Node\Stmt\Foreach_,
            $node instanceof Node\Stmt\While_,
            $node instanceof Node\Stmt\Do_,
            $node instanceof Node\Stmt\Catch_,
            $node instanceof Node\Expr\Ternary,
            $node instanceof Node\Expr\BinaryOp\BooleanAnd,
            $node instanceof Node\Expr\BinaryOp\BooleanOr,
            $node instanceof Node\Expr\BinaryOp\LogicalAnd,
            $node instanceof Node\Expr\BinaryOp\LogicalOr,
            $node instanceof Node\Expr\BinaryOp\Coalesce,
            $node instanceof Node\Expr\AssignOp\Coalesce => true,
            $node instanceof Node\Stmt\Case_             => null !== $node->cond,
            $node instanceof Node\MatchArm               => null !== $node->conds,
            default                                      => false,
        };
    }

    /**
     * Cognitive complexity: +1 per break in linear flow, plus the current
     * nesting level for structures that nest; one +1 per sequence of like
     * boolean operators; else/elseif add +1 without the nesting bonus.
     *
     * @param array<Node>|Node|null $node
     */
    private static function cognitive(array|Node|null $node, int $nesting, ?Node $parent): int
    {
        if (null === $node) {
            return 0;
        }
        if (\is_array($node)) {
            return \array_sum(\array_map(static fn(Node $child): int => self::cognitive($child, $nesting, $parent), $node));
        }
        if ($node instanceof Node\Stmt\If_) {
            return 1 + $nesting
                + self::cognitive($node->cond, $nesting, $node)
                + self::cognitive($node->stmts, $nesting + 1, $node)
                + \array_sum(\array_map(static fn(Node\Stmt\ElseIf_ $e): int => 1 + self::cognitive($e->cond, $nesting, $e) + self::cognitive($e->stmts, $nesting + 1, $e), $node->elseifs))
                + (null === $node->else ? 0 : 1 + self::cognitive($node->else->stmts, $nesting + 1, $node->else));
        }

        $score = 0;
        $inner = $nesting;
        if (self::nests($node)) {
            $score = 1 + $nesting;
            $inner = $nesting + 1;
        } elseif ($node instanceof Node\Expr\Closure || $node instanceof Node\Expr\ArrowFunction) {
            $inner = $nesting + 1;
        } elseif (self::isBooleanSequenceStart($node, $parent)) {
            $score = 1;
        }

        foreach ($node->getSubNodeNames() as $name) {
            $child = $node->{$name};
            if ($child instanceof Node || \is_array($child)) {
                $score += self::cognitive(\array_filter(\is_array($child) ? $child : [$child], static fn(mixed $c): bool => $c instanceof Node), $inner, $node);
            }
        }

        return $score;
    }

    private static function nests(Node $node): bool
    {
        return $node instanceof Node\Stmt\For_
            || $node instanceof Node\Stmt\Foreach_
            || $node instanceof Node\Stmt\While_
            || $node instanceof Node\Stmt\Do_
            || $node instanceof Node\Stmt\Switch_
            || $node instanceof Node\Expr\Match_
            || $node instanceof Node\Stmt\Catch_
            || $node instanceof Node\Expr\Ternary;
    }

    private static function isBooleanSequenceStart(Node $node, ?Node $parent): bool
    {
        $boolean = $node instanceof Node\Expr\BinaryOp\BooleanAnd
            || $node instanceof Node\Expr\BinaryOp\BooleanOr
            || $node instanceof Node\Expr\BinaryOp\LogicalAnd
            || $node instanceof Node\Expr\BinaryOp\LogicalOr;

        return $boolean && (null === $parent || $parent::class !== $node::class);
    }

    /** @param array<Node> $statements */
    private static function nesting(array $statements, int $depth): int
    {
        $max = $depth;
        foreach ($statements as $statement) {
            $children = self::bodies($statement);
            $next     = [] === $children ? $depth : $depth + 1;
            $max      = \max($max, [] === $children ? $depth : $next);
            foreach ($children as $body) {
                $max = \max($max, self::nesting($body, $next));
            }
        }

        return $max;
    }

    /**
     * Statement lists nested one level under a control structure.
     *
     * @return array<array<Node>>
     */
    private static function bodies(Node $node): array
    {
        return match (true) {
            $node instanceof Node\Stmt\If_ => [
                $node->stmts,
                ...\array_map(static fn(Node\Stmt\ElseIf_ $e): array => $e->stmts, $node->elseifs),
                ...(null === $node->else ? [] : [$node->else->stmts]),
            ],
            $node instanceof Node\Stmt\For_,
            $node instanceof Node\Stmt\Foreach_,
            $node instanceof Node\Stmt\While_,
            $node instanceof Node\Stmt\Do_      => [$node->stmts],
            $node instanceof Node\Stmt\Switch_  => \array_map(static fn(Node\Stmt\Case_ $c): array => $c->stmts, $node->cases),
            $node instanceof Node\Stmt\TryCatch => [
                $node->stmts,
                ...\array_map(static fn(Node\Stmt\Catch_ $c): array => $c->stmts, $node->catches),
                ...(null === $node->finally ? [] : [$node->finally->stmts]),
            ],
            default => [],
        };
    }

    /** A method, static or constructor call with 3+ arguments, any of them positional. */
    private static function isPositionalCall(Node $node): bool
    {
        if (!$node instanceof Node\Expr\New_ && !$node instanceof Node\Expr\MethodCall
            && !$node instanceof Node\Expr\NullsafeMethodCall && !$node instanceof Node\Expr\StaticCall) {
            return false;
        }
        $args = \array_filter($node->args, static fn(Node $a): bool => $a instanceof Node\Arg);

        return \count($args) >= self::NAMED_ARGUMENTS_FROM
            && \array_any($args, static fn(Node\Arg $a): bool => null === $a->name && !$a->unpack);
    }

    private static function isParameterObject(Node\Stmt\ClassMethod $method): bool
    {
        return '__construct' === $method->name->toString()
            && [] !== $method->params
            && \array_all($method->params, static fn(Node\Param $p): bool => 0 !== $p->flags);
    }
}
