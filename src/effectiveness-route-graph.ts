import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { dirname, extname, join, relative, resolve, sep } from "node:path";
import ts from "typescript";
import type {
  EffectivenessCallReceipt,
  EffectivenessConsumerReceipt,
  EffectivenessRouteReceipt,
  ProducerImplementation,
} from "./effectiveness-schema.js";
import { statSafe } from "./fs-walk.js";

const SOURCE_EXTENSIONS = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"] as const;
const byText = (a: string, b: string): number => a.localeCompare(b);
const slash = (value: string): string => value.split(sep).join("/");

// Command discovery is deliberately narrower than Node's complete, versioned CLI.
// Every accepted form below has an execution-backed route test. Unknown options
// are rejected before interpreting a later source argument as an entrypoint.
const NODE_OPTIONS_WITH_VALUE = new Set([
  "-C",
  "-r",
  "--conditions",
  "--import",
  "--require",
]);

const NODE_ENTRY_FLAGS = new Set(["--no-warnings", "--trace-warnings"]);

// These modes consume, validate, or print without executing a later file as the
// program entrypoint. Their operands and trailing arguments are never routes.
const NODE_NON_ENTRY_MODES = [
  "-c", "--check",
  "-e", "--eval",
  "-h", "--help",
  "-p", "--print",
  "-v", "--version",
  "--prof-process",
  "--run",
  "--v8-options",
] as const;

function repoRelative(root: string, file: string): string | undefined {
  const rel = slash(relative(root, file));
  return rel === "" || rel === ".." || rel.startsWith("../") ? undefined : rel;
}

function sourceCandidates(path: string): string[] {
  const stem = path.replace(/\.(?:js|jsx|mjs|cjs)$/, "");
  return [path, ...SOURCE_EXTENSIONS.map((extension) => `${stem}${extension}`), ...SOURCE_EXTENSIONS.map((extension) => join(path, `index${extension}`))];
}

function resolveLocalModule(root: string, sourceFile: string, specifier: string): string | undefined {
  if (!specifier.startsWith(".")) return undefined;
  const base = resolve(root, dirname(sourceFile), specifier);
  return sourceCandidates(base).find((candidate) => existsSync(candidate));
}

function productionRoots(root: string, implementations: readonly ProducerImplementation[]): string[] {
  const roots = new Set<string>();
  const auditRoot = join(root, "src", "cli", "run-audit.ts");
  if (existsSync(auditRoot)) roots.add(auditRoot);
  const packagePath = join(root, "package.json");
  if (existsSync(packagePath)) {
    const manifest = JSON.parse(readFileSync(packagePath, "utf8")) as PackageManifest;
    const manager = manifest.packageManager?.split("@")[0];
    const auditClosure = existsSync(auditRoot)
      ? reachableSources(root, [auditRoot]).files
      : new Set<string>();
    const implementationIds = new Set(implementations
      .filter((item) => !auditClosure.has(join(root, item.file)))
      .map((item) => `${item.file}#${item.symbol}`));
    if (manager) {
      const targets = [...new Set(Object.keys(manifest.scripts ?? {})
        .map((script) => invocationTarget(root, manifest, manager, [script]))
        .filter((target): target is string => !!target))];
      const program = programForSources(targets);
      const checker = program.getTypeChecker();
      for (const target of targets) {
        const source = program.getSourceFile(target);
        let callsImplementation = false;
        const visit = (node: ts.Node): void => {
          if (ts.isCallExpression(node)) {
            const identity = symbolIdentity(root, checker, expressionSymbol(checker, node.expression));
            if (identity && implementationIds.has(`${identity.file}#${identity.symbol}`)) callsImplementation = true;
          }
          ts.forEachChild(node, visit);
        };
        if (source) visit(source);
        if (callsImplementation) roots.add(target);
      }
    }
  }
  return [...roots].sort(byText);
}

interface ReachableSources {
  readonly files: Set<string>;
  readonly resolutionCandidates: Set<string>;
  readonly rootsByFile: ReadonlyMap<string, readonly string[]>;
  readonly commandReceiptsByFile: ReadonlyMap<string, readonly EffectivenessCallReceipt[]>;
  /** Executor calls naming a repo entrypoint through a wrapper not proven to forward it (#1367). */
  readonly unprovenCommands: ReadonlySet<string>;
}

interface PackageManifest {
  readonly packageManager?: string;
  readonly scripts?: Readonly<Record<string, string>>;
}

function intrinsicGlobalThisReference(checker: ts.TypeChecker, expression: ts.Expression): boolean {
  if (!ts.isIdentifier(expression) || expression.text !== "globalThis") return false;
  const referenced = canonicalSymbol(checker, checker.getSymbolAtLocation(expression));
  const intrinsic = canonicalSymbol(checker, checker.resolveName("globalThis", undefined, ts.SymbolFlags.Value, false));
  return referenced !== undefined && referenced === intrinsic;
}

const intrinsicPromiseReassignmentCache = new WeakMap<ts.Program, boolean>();

function intrinsicPromiseReassigned(program: ts.Program, checker: ts.TypeChecker, promiseSymbol: ts.Symbol): boolean {
  const cached = intrinsicPromiseReassignmentCache.get(program);
  if (cached !== undefined) return cached;
  const promiseKey = symbolKey(checker, promiseSymbol);
  for (const source of program.getSourceFiles()) {
    if (source.isDeclarationFile) continue;
    let reassigned = false;
    const visit = (node: ts.Node): void => {
      if (reassigned) return;
      if (ts.isBinaryExpression(node)
        && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment
        && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
        const left = transparentExpressionOperand(node.left) ?? node.left;
        const assignedSymbol = ts.isIdentifier(left)
          ? canonicalSymbol(checker, checker.getSymbolAtLocation(left))
          : ts.isPropertyAccessExpression(left)
            ? canonicalSymbol(checker, checker.getSymbolAtLocation(left.name))
            : undefined;
        if (promiseKey && symbolKey(checker, assignedSymbol) === promiseKey) {
          reassigned = true;
          return;
        }
        if (ts.isPropertyAccessExpression(left)
          && left.name.text === "Promise"
          && intrinsicGlobalThisReference(checker, left.expression)) {
          reassigned = true;
          return;
        }
        if (ts.isElementAccessExpression(left)
          && left.argumentExpression
          && ts.isStringLiteralLike(left.argumentExpression)
          && left.argumentExpression.text === "Promise"
          && intrinsicGlobalThisReference(checker, left.expression)) {
          reassigned = true;
          return;
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
    if (reassigned) {
      intrinsicPromiseReassignmentCache.set(program, true);
      return true;
    }
  }
  intrinsicPromiseReassignmentCache.set(program, false);
  return false;
}

function intrinsicPromiseConstructor(program: ts.Program, checker: ts.TypeChecker, expression: ts.Expression): boolean {
  const operand = transparentExpressionOperand(expression);
  if (operand) return intrinsicPromiseConstructor(program, checker, operand);
  if (!ts.isIdentifier(expression) || expression.text !== "Promise") return false;
  const symbol = canonicalSymbol(checker, checker.getSymbolAtLocation(expression));
  return symbol?.declarations?.some((declaration) => program.isSourceFileDefaultLibrary(declaration.getSourceFile())) === true
    && !intrinsicPromiseReassigned(program, checker, symbol);
}

/** Anonymous owners execute only when the syntax and callee identity prove invocation. */
function provenAnonymousInvocation(
  program: ts.Program,
  checker: ts.TypeChecker,
  declaration: ts.FunctionLikeDeclaration,
  expression: ts.Node,
): boolean {
  if (!ts.isArrowFunction(declaration) && !ts.isFunctionExpression(declaration)) return false;
  if (ts.isFunctionExpression(declaration) && declaration.asteriskToken) return false;
  const parent = expression.parent;
  if (ts.isCallExpression(parent) && parent.expression === expression) return true;
  return ts.isNewExpression(parent)
    && parent.arguments?.[0] === expression
    && intrinsicPromiseConstructor(program, checker, parent.expression);
}

/**
 * Which operands of a call reach the native child_process executable and argv. A wrapper earns a
 * forwarding mapping only when it hands its own parameters, unchanged, to an already-mapped
 * executor (GitLab #1367): a caller's requested `("node", ["src/child.ts"])` proves nothing about a
 * wrapper that ignores, replaces, rebuilds, reorders or filters them before the native call.
 */
type CommandForwarding =
  | { readonly kind: "forwarded"; readonly executable: number; readonly argv: number }
  | { readonly kind: "unproven"; readonly reason: string };

const NATIVE_FORWARDING: CommandForwarding = { kind: "forwarded", executable: 0, argv: 1 };
const MUTATING_ARRAY_METHODS = new Set(["copyWithin", "fill", "pop", "push", "reverse", "shift", "sort", "splice", "unshift"]);

function joinForwarding(current: CommandForwarding | undefined, next: CommandForwarding): CommandForwarding {
  if (!current) return next;
  if (current.kind === "unproven") return current;
  if (next.kind === "unproven") return next;
  return current.executable === next.executable && current.argv === next.argv
    ? current
    : { kind: "unproven", reason: `conflicting forwarding (executable/argv parameters ${current.executable}/${current.argv} vs ${next.executable}/${next.argv})` };
}

function sameForwarding(a: CommandForwarding | undefined, b: CommandForwarding): boolean {
  if (!a || a.kind !== b.kind) return false;
  return a.kind === "unproven" || (b.kind === "forwarded" && a.executable === b.executable && a.argv === b.argv);
}

/** True when `symbol` is reassigned, element-assigned or mutated in place anywhere inside `scope`. */
function bindingMutated(checker: ts.TypeChecker, scope: ts.Node, symbol: ts.Symbol): boolean {
  let mutated = false;
  const refersTo = (node: ts.Node): boolean => ts.isIdentifier(node) && canonicalSymbol(checker, checker.getSymbolAtLocation(node)) === symbol;
  const visit = (node: ts.Node): void => {
    if (mutated) return;
    if (ts.isBinaryExpression(node)
      && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment
      && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
      const left = transparentExpressionOperand(node.left) ?? node.left;
      if (refersTo(left) || ((ts.isElementAccessExpression(left) || ts.isPropertyAccessExpression(left)) && refersTo(left.expression))) {
        mutated = true;
        return;
      }
    }
    if (ts.isCallExpression(node)
      && ts.isPropertyAccessExpression(node.expression)
      && MUTATING_ARRAY_METHODS.has(node.expression.name.text)
      && refersTo(transparentExpressionOperand(node.expression.expression) ?? node.expression.expression)) {
      mutated = true;
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(scope);
  return mutated;
}

/**
 * Resolve an operand to the index of the owner's own parameter it carries unchanged. `copy` also
 * admits `[...param]`, the defensive snapshot production takes of argv. Const local aliases are
 * followed within the shared hop limit; anything else (a literal, a computed value, a call such
 * as `args.filter(...)`, an element pick, or a mutated binding) is not a forward.
 */
function forwardedParameter(
  checker: ts.TypeChecker,
  owner: ts.FunctionLikeDeclaration,
  operand: ts.Expression,
  copy: boolean,
  remainingAliasHops = MAX_LOCAL_ALIAS_HOPS,
): number | undefined {
  const inner = transparentExpressionOperand(operand);
  if (inner) return forwardedParameter(checker, owner, inner, copy, remainingAliasHops);
  if (copy && ts.isArrayLiteralExpression(operand)) {
    const [only] = operand.elements;
    return operand.elements.length === 1 && only && ts.isSpreadElement(only)
      ? forwardedParameter(checker, owner, only.expression, false, remainingAliasHops)
      : undefined;
  }
  // A rewrite is opaque to this analysis. Only a transform that declares, and tests, that it keeps
  // every non-output operand in place may stand between a wrapper's argv and its native call.
  if (copy && ts.isCallExpression(operand)) {
    const transform = canonicalSymbol(checker, checker.getSymbolAtLocation(operand.expression));
    const declared = transform?.declarations?.some((declaration) => ts.isFunctionDeclaration(declaration)
      && ts.getJSDocTags(declaration).some((tag) => tag.tagName.text === "preservesCommandEntrypoint")) === true;
    return declared && operand.arguments[0]
      ? forwardedParameter(checker, owner, operand.arguments[0], true, remainingAliasHops)
      : undefined;
  }
  if (!ts.isIdentifier(operand) || !owner.body) return undefined;
  const symbol = canonicalSymbol(checker, checker.getSymbolAtLocation(operand));
  const declaration = symbol?.declarations?.[0];
  if (!symbol || !declaration || symbol.declarations!.length !== 1 || bindingMutated(checker, owner.body, symbol)) return undefined;
  if (ts.isParameter(declaration)) {
    const index = owner.parameters.indexOf(declaration);
    return index >= 0 && !declaration.dotDotDotToken && ts.isIdentifier(declaration.name) ? index : undefined;
  }
  if (ts.isVariableDeclaration(declaration) && declaration.initializer && isConstVariable(declaration) && remainingAliasHops > 0) {
    return forwardedParameter(checker, owner, declaration.initializer, copy, remainingAliasHops - 1);
  }
  return undefined;
}

function deriveForwarding(
  checker: ts.TypeChecker,
  owner: ts.FunctionLikeDeclaration,
  call: ts.CallExpression,
  callee: CommandForwarding,
): CommandForwarding {
  if (callee.kind === "unproven") return { kind: "unproven", reason: `calls an executor whose forwarding is unproven (${callee.reason})` };
  const executableOperand = call.arguments[callee.executable];
  const argvOperand = call.arguments[callee.argv];
  const sourceFile = call.getSourceFile();
  const at = `${slash(sourceFile.fileName).split("/").at(-1)}:${sourceFile.getLineAndCharacterOfPosition(call.getStart()).line + 1}`;
  if (!executableOperand || !argvOperand) return { kind: "unproven", reason: `executor call at ${at} omits its executable or argv operand` };
  const executable = forwardedParameter(checker, owner, executableOperand, false);
  if (executable === undefined) return { kind: "unproven", reason: `executor call at ${at} does not forward a parameter as its executable (\`${executableOperand.getText()}\`)` };
  const argv = forwardedParameter(checker, owner, argvOperand, true);
  if (argv === undefined) return { kind: "unproven", reason: `executor call at ${at} does not forward a parameter unchanged as its argv (\`${argvOperand.getText()}\`)` };
  return { kind: "forwarded", executable, argv };
}

function importedExecutionSymbols(program: ts.Program, checker: ts.TypeChecker): Map<string, CommandForwarding> {
  const result = new Map<string, CommandForwarding>();
  const add = (symbol: ts.Symbol | undefined, forwarding: CommandForwarding): boolean => {
    const key = symbolKey(checker, symbol);
    if (!key) return false;
    const joined = joinForwarding(result.get(key), forwarding);
    if (sameForwarding(result.get(key), joined)) return false;
    result.set(key, joined);
    return true;
  };
  const get = (symbol: ts.Symbol | undefined): CommandForwarding | undefined => {
    const key = symbolKey(checker, symbol);
    return key === undefined ? undefined : result.get(key);
  };
  for (const source of program.getSourceFiles()) {
    if (source.isDeclarationFile) continue;
    const visit = (node: ts.Node): void => {
      if (ts.isImportDeclaration(node)
        && ts.isStringLiteral(node.moduleSpecifier)
        && node.moduleSpecifier.text === "node:child_process") {
        const bindings = node.importClause?.namedBindings;
        if (bindings && ts.isNamedImports(bindings)) {
          for (const binding of bindings.elements) {
            add(checker.getSymbolAtLocation(binding.name), NATIVE_FORWARDING);
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }

  let changed = true;
  while (changed) {
    changed = false;
    // A wrapper's mapping is judged over every executor call in its body: one forwarding call
    // proves the route even beside unrelated literal commands, and none leaves it unproven.
    const owners = new Map<ts.FunctionLikeDeclaration, { symbols: ts.Symbol[]; forwarded?: CommandForwarding; unproven?: CommandForwarding }>();
    for (const source of program.getSourceFiles()) {
      if (source.isDeclarationFile) continue;
      const visit = (node: ts.Node): void => {
        if (ts.isVariableDeclaration(node) && node.initializer && ts.isIdentifier(node.name)) {
          const initializer = get(expressionSymbol(checker, node.initializer));
          if (initializer) changed = add(checker.getSymbolAtLocation(node.name), initializer) || changed;
        }
        if (ts.isPropertyAssignment(node)) {
          const initializer = get(expressionSymbol(checker, node.initializer));
          if (initializer) {
            for (const symbol of objectMemberSymbols(checker, node)) {
              changed = add(symbol, initializer) || changed;
            }
          }
        }
        if (ts.isCallExpression(node)) {
          const called = get(expressionSymbol(checker, node.expression));
          if (called) {
            let functionOwner: ts.Node | undefined = node.parent;
            while (functionOwner) {
              while (functionOwner && !ts.isFunctionLike(functionOwner)) functionOwner = functionOwner.parent;
              if (!functionOwner) break;
              const declaration = functionOwner as ts.FunctionLikeDeclaration;
              // Calling a generator only constructs its iterator. Nothing in its body executes
              // until a separately proven iteration step, so neither a direct native call nor an
              // eager nested owner may make the generator callable an execution symbol.
              if (declaration.asteriskToken) break;
              let memberExpression: ts.Node = declaration;
              while (memberExpression.parent && transparentExpressionOperand(memberExpression.parent) === memberExpression) {
                memberExpression = memberExpression.parent;
              }
              const symbols: (ts.Symbol | undefined)[] = [
                declaration.name && (ts.isIdentifier(declaration.name) || ts.isStringLiteralLike(declaration.name))
                  ? canonicalSymbol(checker, checker.getSymbolAtLocation(declaration.name))
                  : ts.isVariableDeclaration(memberExpression.parent) && ts.isIdentifier(memberExpression.parent.name)
                    ? canonicalSymbol(checker, checker.getSymbolAtLocation(memberExpression.parent.name))
                    : undefined,
              ];
              // Object-property functions are the ordinary shape for an injected executor
              // (`ctx.exec`). An arrow has no symbol of its own and a method's literal symbol can
              // differ from its contextual interface member, so retain both identities. Otherwise
              // wrapping `execFileSync` makes every command behind that interface disappear.
              const property = ts.isPropertyAssignment(memberExpression.parent)
                ? memberExpression.parent
                : ts.isMethodDeclaration(declaration) && ts.isObjectLiteralExpression(declaration.parent)
                  ? declaration
                  : undefined;
              if (property) symbols.push(...objectMemberSymbols(checker, property));
              // An anonymous owner has no callable identity. Climb only when syntax and callee
              // provenance prove that owner executes: an IIFE, or the first argument to the
              // intrinsic Promise constructor. Unknown callbacks and shadowed Promise bindings are
              // dormant until an independently discovered call proves otherwise.
              const named = symbols.filter((symbol): symbol is ts.Symbol => symbol !== undefined);
              if (named.length === 0) {
                if (!provenAnonymousInvocation(program, checker, declaration, memberExpression)) break;
                functionOwner = functionOwner.parent;
                continue;
              }
              const forwarding = deriveForwarding(checker, declaration, node, called);
              const entry = owners.get(declaration) ?? { symbols: named };
              if (forwarding.kind === "forwarded") entry.forwarded = joinForwarding(entry.forwarded, forwarding);
              else entry.unproven ??= forwarding;
              owners.set(declaration, entry);
              break;
            }
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(source);
    }
    for (const { symbols, forwarded, unproven } of owners.values()) {
      for (const symbol of symbols) changed = add(symbol, (forwarded ?? unproven)!) || changed;
    }
  }
  return result;
}

function literalString(checker: ts.TypeChecker, expression: ts.Expression): string | undefined {
  if (ts.isStringLiteralLike(expression)) return expression.text;
  if (ts.isIdentifier(expression)) {
    const symbol = canonicalSymbol(checker, checker.getSymbolAtLocation(expression));
    const declaration = symbol?.declarations?.find(ts.isVariableDeclaration);
    return declaration?.initializer ? literalString(checker, declaration.initializer) : undefined;
  }
  return undefined;
}

function literalArray(checker: ts.TypeChecker, expression: ts.Expression): string[] | undefined {
  if (ts.isIdentifier(expression)) {
    const symbol = canonicalSymbol(checker, checker.getSymbolAtLocation(expression));
    const declaration = symbol?.declarations?.find(ts.isVariableDeclaration);
    return declaration?.initializer ? literalArray(checker, declaration.initializer) : undefined;
  }
  if (!ts.isArrayLiteralExpression(expression)) return undefined;
  const result: string[] = [];
  for (const element of expression.elements) {
    if (ts.isSpreadElement(element)) {
      const spread = literalArray(checker, element.expression);
      if (!spread) break;
      result.push(...spread);
      continue;
    }
    const value = literalString(checker, element);
    if (value === undefined) break;
    result.push(value);
  }
  return result;
}

function nodeEntrypoint(args: readonly string[]): string | undefined {
  let parseOptions = true;
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index]!;
    if (parseOptions && argument === "--") {
      parseOptions = false;
      continue;
    }
    if (parseOptions) {
      if (NODE_NON_ENTRY_MODES.some((option) => argument === option
        || argument.startsWith(`${option}=`)
        || (option.length === 2 && argument.startsWith(option) && argument.length > 2))) return undefined;
      const exactValueOption = NODE_OPTIONS_WITH_VALUE.has(argument);
      if (exactValueOption) {
        const value = args[index + 1];
        if (!value || value.startsWith("-")) return undefined;
        index += 1;
        continue;
      }
      if ([...NODE_OPTIONS_WITH_VALUE].some((option) => option.startsWith("--") && argument.startsWith(`${option}=`))) {
        if (argument.endsWith("=")) return undefined;
        continue;
      }
      if (NODE_ENTRY_FLAGS.has(argument)) continue;
      if (argument.startsWith("-")) return undefined;
    }
    return SOURCE_EXTENSIONS.includes(extname(argument) as typeof SOURCE_EXTENSIONS[number]) ? argument : undefined;
  }
  return undefined;
}

function invocationTarget(root: string, manifest: PackageManifest, bin: string, args: readonly string[], seen = new Set<string>(), candidates?: Set<string>): string | undefined {
  const manager = manifest.packageManager?.split("@")[0];
  const executable = slash(bin).split("/").at(-1);
  if (manager && executable === manager) {
    // Shipping M1 uses pnpm's output-only flag before its script command.
    const commandArgs = manager === "pnpm" && args[0] === "--silent" ? args.slice(1) : args;
    if (commandArgs[0] === "exec") return commandArgs[1] ? invocationTarget(root, manifest, commandArgs[1], commandArgs.slice(2), seen, candidates) : undefined;
    const script = commandArgs[0] === "run" ? commandArgs[1] : commandArgs[0];
    if (!script || seen.has(script)) return undefined;
    const command = manifest.scripts?.[script];
    if (!command) return undefined;
    const tokens = command.trim().split(/\s+/);
    if (tokens.some((token) => /^(?:&&|\|\||[|;])$/.test(token))) return undefined;
    return tokens[0] ? invocationTarget(root, manifest, tokens[0], tokens.slice(1), new Set([...seen, script]), candidates) : undefined;
  }
  // `tools/harvey-tsx` (GitLab #1359) is a POSIX guard that `exec`s node_modules/.bin/tsx with argv
  // unchanged, so for entrypoint resolution it IS tsx. Without this every `pnpm <script>` command
  // edge vanished the day the scripts moved onto the launcher, and the receipts for quick-scan and
  // static-detect silently dropped out of the route graph.
  if (executable !== "tsx" && executable !== "harvey-tsx" && executable !== "node") return undefined;
  const entry = executable === "node"
    ? nodeEntrypoint(args)
    : args.find((argument) => !argument.startsWith("-"));
  if (!entry || !SOURCE_EXTENSIONS.includes(extname(entry) as typeof SOURCE_EXTENSIONS[number])) return undefined;
  const target = resolve(root, entry);
  if (!repoRelative(root, target)) return undefined;
  // An absent supported entrypoint may become reachable without changing its caller.
  candidates?.add(target);
  return existsSync(target) ? target : undefined;
}

function commandTargets(
  root: string,
  source: ts.SourceFile,
  checker: ts.TypeChecker,
  executionSymbols: ReadonlyMap<string, CommandForwarding>,
  manifest: PackageManifest,
  candidates: Set<string>,
  unproven: Set<string>,
): string[] {
  const result = new Set<string>();
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const calledSymbol = expressionSymbol(checker, node.expression);
      const forwarding = executionSymbols.get(symbolKey(checker, calledSymbol) ?? "");
      if (forwarding?.kind === "forwarded") {
        const binOperand = node.arguments[forwarding.executable];
        const argsOperand = node.arguments[forwarding.argv];
        const bin = binOperand && literalString(checker, binOperand);
        const args = argsOperand && literalArray(checker, argsOperand);
        const target = bin && args ? invocationTarget(root, manifest, bin, args, new Set(), candidates) : undefined;
        if (target) result.add(target);
      } else if (forwarding?.kind === "unproven" && node.arguments[0] && node.arguments[1]) {
        // Keep the requested entrypoint out of the examined population: nothing proves it runs.
        const bin = literalString(checker, node.arguments[0]);
        const args = literalArray(checker, node.arguments[1]);
        const requested = bin && args ? invocationTarget(root, manifest, bin, args, new Set(), new Set()) : undefined;
        const consumerFile = repoRelative(root, source.fileName);
        const targetFile = requested && repoRelative(root, requested);
        if (consumerFile && targetFile) {
          unproven.add(`${consumerFile}#${calledSymbol?.getName() ?? "<executor>"}: command route to ${targetFile} is unproven: ${forwarding.reason}`);
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return [...result].sort(byText);
}

function reachableSources(root: string, roots: readonly string[]): ReachableSources {
  const packagePath = join(root, "package.json");
  const manifest = existsSync(packagePath)
    ? JSON.parse(readFileSync(packagePath, "utf8")) as PackageManifest
    : {};
  let program = programForSources(roots);
  while (true) {
    const result = reachableSourcesWithProgram(root, roots, program, manifest);
    if ([...result.files].every((file) => program.getSourceFile(file))) return result;
    program = programForSources([...result.files]);
  }
}

function reachableSourcesWithProgram(root: string, roots: readonly string[], program: ts.Program, manifest: PackageManifest): ReachableSources {
  const reached = new Set<string>();
  const resolutionCandidates = new Set<string>(roots);
  const rootsByFile = new Map<string, Set<string>>();
  const commandReceiptsByFile = new Map<string, readonly EffectivenessCallReceipt[]>();
  const unprovenCommands = new Set<string>();
  const checker = program.getTypeChecker();
  const executionSymbols = importedExecutionSymbols(program, checker);
  const pending = roots.map((file) => ({ file, root: file, commands: [] as readonly EffectivenessCallReceipt[] }));
  while (pending.length > 0) {
    const { file, root: routeRoot, commands } = pending.shift()!;
    if (!existsSync(file)) continue;
    const knownRoots = rootsByFile.get(file) ?? new Set<string>();
    if (knownRoots.has(routeRoot)) continue;
    knownRoots.add(routeRoot);
    rootsByFile.set(file, knownRoots);
    if (reached.has(file)) continue;
    reached.add(file);
    commandReceiptsByFile.set(file, commands);
    const source = program.getSourceFile(file);
    if (!source) continue;
    for (const statement of source.statements) {
      const specifier = (ts.isImportDeclaration(statement) || ts.isExportDeclaration(statement)) && statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier)
        ? statement.moduleSpecifier.text
        : undefined;
      if (!specifier) continue;
      if (specifier.startsWith(".")) {
        const base = resolve(root, dirname(repoRelative(root, file) ?? file), specifier);
        for (const candidate of sourceCandidates(base)) resolutionCandidates.add(candidate);
      }
      const resolved = resolveLocalModule(root, repoRelative(root, file) ?? file, specifier);
      if (resolved) pending.push({ file: resolved, root: routeRoot, commands });
    }
    for (const target of commandTargets(root, source, checker, executionSymbols, manifest, resolutionCandidates, unprovenCommands)) {
      const consumerFile = repoRelative(root, file);
      const targetFile = repoRelative(root, target);
      if (!consumerFile || !targetFile) continue;
      const receipt: EffectivenessCallReceipt = {
        id: `command:${consumerFile}->${targetFile}`,
        kind: "command",
        consumerFile,
        targetFile,
        targetSymbol: "<entrypoint>",
      };
      pending.push({ file: target, root: routeRoot, commands: [...commands, receipt] });
    }
  }
  return {
    files: reached,
    resolutionCandidates,
    rootsByFile: new Map([...rootsByFile].map(([file, fileRoots]) => [file, [...fileRoots].sort(byText)])),
    commandReceiptsByFile,
    unprovenCommands,
  };
}

function canonicalSymbol(checker: ts.TypeChecker, symbol: ts.Symbol | undefined): ts.Symbol | undefined {
  if (!symbol) return undefined;
  if ((symbol.flags & ts.SymbolFlags.Alias) !== 0) {
    try {
      return checker.getAliasedSymbol(symbol);
    } catch {
      return symbol;
    }
  }
  return symbol;
}

function symbolKey(checker: ts.TypeChecker, symbol: ts.Symbol | undefined): string | undefined {
  const resolved = canonicalSymbol(checker, symbol);
  if (!resolved) return undefined;
  const sites = (resolved.declarations ?? [])
    .map((declaration) => `${declaration.getSourceFile().fileName}:${declaration.pos}:${declaration.end}`)
    .sort(byText);
  return sites.length > 0
    ? `${resolved.getName()}@${sites.join("|")}`
    : checker.getFullyQualifiedName(resolved);
}

function declarationSymbol(node: ts.Declaration): string | undefined {
  const name = (node as ts.NamedDeclaration).name;
  if (name && (ts.isIdentifier(name) || ts.isStringLiteralLike(name))) return name.text;
  if (ts.isSourceFile(node)) return "<module>";
  return undefined;
}

function symbolIdentity(root: string, checker: ts.TypeChecker, symbol: ts.Symbol | undefined): { file: string; symbol: string } | undefined {
  const resolved = canonicalSymbol(checker, symbol);
  if (!resolved) return undefined;
  for (const declaration of resolved.declarations ?? []) {
    const file = repoRelative(root, declaration.getSourceFile().fileName);
    const name = declarationSymbol(declaration) ?? resolved.getName();
    if (file && name && !name.startsWith("__")) return { file, symbol: name };
  }
  return undefined;
}

function transparentExpressionOperand(node: ts.Node): ts.Expression | undefined {
  if (ts.isParenthesizedExpression(node)
    || ts.isAsExpression(node)
    || ts.isTypeAssertionExpression(node)
    || ts.isSatisfiesExpression(node)
    || ts.isNonNullExpression(node)) return node.expression;
  return undefined;
}

const MAX_LOCAL_ALIAS_HOPS = 8;

function isConstVariable(declaration: ts.VariableDeclaration): boolean {
  return (declaration.parent.flags & ts.NodeFlags.Const) !== 0;
}

function expressionSymbol(
  checker: ts.TypeChecker,
  expression: ts.Expression,
  seen = new Set<ts.Symbol>(),
  remainingAliasHops = MAX_LOCAL_ALIAS_HOPS,
): ts.Symbol | undefined {
  const operand = transparentExpressionOperand(expression);
  if (operand) return expressionSymbol(checker, operand, seen, remainingAliasHops);
  if (ts.isPropertyAccessExpression(expression)) {
    const property = canonicalSymbol(checker, checker.getSymbolAtLocation(expression.name));
    const initializer = property?.declarations?.find(ts.isPropertyAssignment)?.initializer;
    // Follow named aliases (`{ exec: execFileSync }`) but retain the property identity for an
    // anonymous function initializer. The latter is where importedExecutionSymbols records an
    // executor wrapper; resolving the anonymous arrow/function itself yields no symbol.
    return initializer ? expressionSymbol(checker, initializer, seen, remainingAliasHops) ?? property : property;
  }
  if (ts.isElementAccessExpression(expression) && expression.argumentExpression && ts.isStringLiteralLike(expression.argumentExpression)) {
    const property = canonicalSymbol(checker, checker.getTypeAtLocation(expression.expression).getProperty(expression.argumentExpression.text));
    const initializer = property?.declarations?.find(ts.isPropertyAssignment)?.initializer;
    return initializer ? expressionSymbol(checker, initializer, seen, remainingAliasHops) ?? property : property;
  }
  const symbol = canonicalSymbol(checker, checker.getSymbolAtLocation(expression));
  if (!ts.isIdentifier(expression) || !symbol || seen.has(symbol) || remainingAliasHops === 0) return symbol;
  const declarations = (symbol.declarations ?? []).filter(ts.isVariableDeclaration);
  if (declarations.length !== 1 || !isConstVariable(declarations[0]!) || !declarations[0]!.initializer) return symbol;
  return expressionSymbol(
    checker,
    declarations[0]!.initializer,
    new Set([...seen, symbol]),
    remainingAliasHops - 1,
  ) ?? symbol;
}

function assignedPropertyKeys(checker: ts.TypeChecker, sources: readonly ts.SourceFile[]): ReadonlySet<string> {
  const keys = new Set<string>();
  for (const source of sources) {
    const visit = (node: ts.Node): void => {
      if (ts.isBinaryExpression(node)
        && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment
        && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
        const left = transparentExpressionOperand(node.left) ?? node.left;
        let candidates: readonly (ts.Symbol | undefined)[] = [];
        if (ts.isPropertyAccessExpression(left)) candidates = [checker.getSymbolAtLocation(left.name)];
        else if (ts.isElementAccessExpression(left) && left.argumentExpression) {
          const owner = checker.getTypeAtLocation(left.expression);
          const keyType = checker.getTypeAtLocation(left.argumentExpression);
          if (keyType.isStringLiteral()) candidates = [owner.getProperty(keyType.value)];
          else {
            const alternatives = keyType.isUnion() ? keyType.types : [keyType];
            // Numeric array-element writes change data, not named producer properties. An unknown
            // string key may replace any named property and is conservatively tracked as such.
            if (!alternatives.every((type) => (type.flags & ts.TypeFlags.NumberLike) !== 0)) candidates = owner.getProperties();
          }
        }
        for (const candidate of candidates) {
          const key = symbolKey(checker, candidate);
          if (key) keys.add(key);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  return keys;
}

interface AliasContext {
  assignedProperties: ReadonlySet<string>;
  isDefaultLibrary: (source: ts.SourceFile) => boolean;
}

function localAliasAmbiguity(
  checker: ts.TypeChecker,
  expression: ts.Expression,
  context: AliasContext,
  seen = new Set<ts.Symbol>(),
  remainingAliasHops = MAX_LOCAL_ALIAS_HOPS,
): string | undefined {
  const operand = transparentExpressionOperand(expression);
  if (operand) return localAliasAmbiguity(checker, operand, context, seen, remainingAliasHops);
  if (ts.isPropertyAccessExpression(expression)) {
    const property = canonicalSymbol(checker, checker.getSymbolAtLocation(expression.name));
    if (context.assignedProperties.has(symbolKey(checker, property) ?? "")) return `mutable property alias ${expression.name.text}`;
    if (property?.declarations?.some((declaration) => context.isDefaultLibrary(declaration.getSourceFile()))) return undefined;
    const ownerAmbiguity = localAliasAmbiguity(checker, expression.expression, context, seen, remainingAliasHops);
    if (ownerAmbiguity) return ownerAmbiguity;
    const initializer = property?.declarations?.find(ts.isPropertyAssignment)?.initializer;
    return initializer ? localAliasAmbiguity(checker, initializer, context, seen, remainingAliasHops) : undefined;
  }
  if (ts.isElementAccessExpression(expression) && expression.argumentExpression && ts.isStringLiteralLike(expression.argumentExpression)) {
    const property = canonicalSymbol(checker, checker.getTypeAtLocation(expression.expression).getProperty(expression.argumentExpression.text));
    if (context.assignedProperties.has(symbolKey(checker, property) ?? "")) return `mutable property alias ${expression.argumentExpression.text}`;
    if (property?.declarations?.some((declaration) => context.isDefaultLibrary(declaration.getSourceFile()))) return undefined;
    const ownerAmbiguity = localAliasAmbiguity(checker, expression.expression, context, seen, remainingAliasHops);
    if (ownerAmbiguity) return ownerAmbiguity;
    const initializer = property?.declarations?.find(ts.isPropertyAssignment)?.initializer;
    return initializer ? localAliasAmbiguity(checker, initializer, context, seen, remainingAliasHops) : undefined;
  }
  if (!ts.isIdentifier(expression)) return undefined;
  const symbol = canonicalSymbol(checker, checker.getSymbolAtLocation(expression));
  if (!symbol || seen.has(symbol)) return undefined;
  const declarations = (symbol.declarations ?? []).filter(ts.isVariableDeclaration);
  if (declarations.length !== 1 || !declarations[0]!.initializer) return undefined;
  if (!isConstVariable(declarations[0]!)) return `mutable local alias ${expression.text}`;
  if (remainingAliasHops === 0) return `local alias ${expression.text} exceeds the ${MAX_LOCAL_ALIAS_HOPS}-hop resolution limit`;
  return localAliasAmbiguity(
    checker,
    declarations[0]!.initializer,
    context,
    new Set([...seen, symbol]),
    remainingAliasHops - 1,
  );
}

function propertyName(name: ts.PropertyName): string | undefined {
  if (ts.isIdentifier(name) || ts.isStringLiteralLike(name) || ts.isNumericLiteral(name)) return name.text;
  return ts.isComputedPropertyName(name) && ts.isStringLiteralLike(name.expression)
    ? name.expression.text
    : undefined;
}

function objectMemberSymbols(
  checker: ts.TypeChecker,
  member: ts.PropertyAssignment | ts.MethodDeclaration,
): (ts.Symbol | undefined)[] {
  const name = propertyName(member.name);
  const literal = canonicalSymbol(checker, checker.getSymbolAtLocation(member.name));
  if (!ts.isObjectLiteralExpression(member.parent) || !name) return [literal];
  return [
    literal,
    canonicalSymbol(checker, checker.getTypeAtLocation(member.parent).getProperty(name)),
    canonicalSymbol(checker, checker.getContextualType(member.parent)?.getProperty(name)),
  ];
}

function typeContainsFinding(checker: ts.TypeChecker, type: ts.Type, seen = new Set<ts.Type>()): boolean {
  if (seen.has(type)) return false;
  seen.add(type);
  if (type.isUnionOrIntersection()) return type.types.some((item) => typeContainsFinding(checker, item, seen));
  const arguments_ = checker.getTypeArguments(type as ts.TypeReference);
  if (arguments_.some((item) => item !== type && typeContainsFinding(checker, item, seen))) return true;
  const indexed = checker.getIndexTypeOfType(type, ts.IndexKind.Number);
  if (indexed && indexed !== type && typeContainsFinding(checker, indexed, seen)) return true;
  const properties = new Set(type.getProperties().map((property) => property.getName()));
  return properties.has("id") && properties.has("taxonomy") && properties.has("severity") && properties.has("location");
}

function callableReturnsFinding(checker: ts.TypeChecker, node: ts.Expression): boolean {
  return checker.getTypeAtLocation(node).getCallSignatures()
    .some((signature) => typeContainsFinding(checker, checker.getReturnTypeOfSignature(signature)));
}

// #1564: every program re-read and re-parsed the TypeScript lib files and every @types/node declaration,
// which is most of what a small program costs (MEASURED 2026-10-31: ~330 ms per program over a two-file
// fixture, against ~50 ms to run the fixture). Declaration files under `node_modules` and the compiler's
// own lib directory are parsed once per process and reused while their size and mtime hold. A target's
// own sources are never cached, so the graph still reflects the tree as it is on every call.
// Known limits: the size+mtime stamp serves a stale parse when a file is rewritten with the same size and an
// mtime that was preserved (`cp -p`, `tar`, `rsync -t`), and the cache has no eviction, so it grows with every
// distinct declaration file a long-lived process reads.
const declarationCache = new Map<string, { stamp: string; file: ts.SourceFile }>();
const libDirectory = dirname(ts.getDefaultLibFilePath({}));

function isSharedDeclaration(fileName: string): boolean {
  return fileName.endsWith(".d.ts") && (fileName.includes(`${sep}node_modules${sep}`) || fileName.includes("/node_modules/") || fileName.startsWith(libDirectory));
}

function compilerHost(options: ts.CompilerOptions): ts.CompilerHost {
  const host = ts.createCompilerHost(options, true);
  const read = host.getSourceFile.bind(host);
  host.getSourceFile = (fileName, languageVersionOrOptions, onError, shouldCreate) => {
    if (!isSharedDeclaration(fileName)) return read(fileName, languageVersionOrOptions, onError, shouldCreate);
    const stat = statSafe(fileName);
    if (stat === undefined) return read(fileName, languageVersionOrOptions, onError, shouldCreate);
    const stamp = `${stat.size}:${stat.mtimeMs}:${JSON.stringify(languageVersionOrOptions)}`;
    const cached = declarationCache.get(fileName);
    if (cached?.stamp === stamp) return cached.file;
    const file = read(fileName, languageVersionOrOptions, onError, shouldCreate);
    if (file) declarationCache.set(fileName, { stamp, file });
    return file;
  };
  return host;
}

function programForSources(sources: readonly string[], oldProgram?: ts.Program): ts.Program {
  const options: ts.CompilerOptions = { allowJs: true, checkJs: false, module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext, target: ts.ScriptTarget.ES2023, skipLibCheck: true };
  return ts.createProgram({ rootNames: [...sources], options, host: compilerHost(options), oldProgram });
}

function isDeclarationReference(node: ts.Identifier): boolean {
  const parent = node.parent;
  return ("name" in parent && parent.name === node)
    || ts.isImportSpecifier(parent)
    || ts.isExportSpecifier(parent)
    || ts.isImportClause(parent)
    || ts.isNamespaceImport(parent);
}

function isDispatchReference(node: ts.Identifier): boolean {
  const parent = node.parent;
  return (ts.isCallExpression(parent) && parent.arguments.includes(node))
    || (ts.isNewExpression(parent) && parent.arguments?.includes(node) === true);
}

export interface RouteGraphImplementation extends ProducerImplementation {
  readonly producerId: string;
  readonly deliveryKind?: "semantic-call" | "registry-dispatch" | "artifact-ingest" | "conservation";
  readonly endpoint?: EffectivenessRouteReceipt["endpoint"];
}

interface EffectivenessRouteGraph {
  /** Every source file parsed for this static reachability graph. */
  readonly examinedFiles: readonly string[];
  readonly roots: readonly string[];
  readonly calls: readonly EffectivenessCallReceipt[];
  readonly consumers: readonly EffectivenessConsumerReceipt[];
  readonly routes: readonly EffectivenessRouteReceipt[];
  readonly unresolvedFindingDispatches: readonly string[];
  readonly corpusIds: readonly string[];
}

/**
 * Derive routes from the real TypeScript module closure. Declarations are identified by semantic
 * symbols, so aliases, re-exports and property calls retain the declaration identity instead of the
 * spelling used at the call site. A registry member counts only when its function value is referenced
 * from a reachable production module; imports and textual mentions do not.
 */
/**
 * #1508: with `node_modules` a symlink to another checkout's install, TypeScript resolves imports through the
 * real path, outside `root`, so a call target is not mappable to a repository file and surfaces as
 * "finding-bearing dispatch has no resolvable declaration" — which reads as a source defect. MEASURED
 * 2026-10-28: the same revision, under the same /private/tmp path, exits 0 with a real install and fails with
 * the symlink, so the symlink (not the checkout path) is the trigger. Empty when node_modules is a real directory.
 */
export function symlinkedNodeModulesNote(root: string): string {
  const modules = join(root, "node_modules");
  try {
    if (!lstatSync(modules).isSymbolicLink()) return "";
    return `\nnote: ${modules} is a symlink to ${realpathSync.native(modules)}. TypeScript resolves imports through the real path, outside this checkout, so call targets in dependencies cannot be mapped to repository files and are reported as unresolved. This is an environment problem, not a source defect: run a real \`CI=true pnpm install\` in this checkout.`;
  } catch {
    return "";
  }
}

export function discoverEffectivenessRouteGraph(
  root: string,
  implementations: readonly RouteGraphImplementation[],
  requestedRoots?: readonly string[],
  options: { readonly detectUnknown?: boolean } = {},
): EffectivenessRouteGraph {
  const roots = (requestedRoots ?? productionRoots(root, implementations)).map((file) => resolve(root, file));
  const reachability = reachableSources(root, roots);
  const program = programForSources([...reachability.files]);
  return routeGraphForReachability(root, implementations, roots, reachability, program, options);
}

/** Reuse parsed source within one inventory build, with independent root and venue checkers. */
export function discoverEffectivenessRouteGraphs(
  root: string,
  implementations: readonly RouteGraphImplementation[],
  venueRoots: readonly string[],
  independentVenueImplementations?: readonly RouteGraphImplementation[],
): {
  readonly production: EffectivenessRouteGraph;
  readonly venues: readonly EffectivenessRouteGraph[];
  readonly independentVenues?: readonly EffectivenessRouteGraph[];
} {
  const production = productionRoots(root, implementations).map((file) => resolve(root, file));
  const venues = venueRoots.map((file) => [resolve(root, file)]);
  const [productionResult, ...venueResults] = discoverEffectivenessGraphs(root, implementations, [
    { roots: production, detectUnknown: true },
    ...venues.map((roots) => ({ roots, detectUnknown: false, alternateImplementations: independentVenueImplementations })),
  ]);
  const independentVenues = independentVenueImplementations
    ? venueResults.map((result) => result.alternate!).filter((graph): graph is EffectivenessRouteGraph => graph !== undefined)
    : undefined;
  return {
    production: productionResult!.primary,
    venues: venueResults.map((result) => result.primary),
    ...(independentVenues ? { independentVenues } : {}),
  };
}

/** Derive only scored-venue graphs for independent inventory validation. */
export function discoverEffectivenessVenueRouteGraphs(
  root: string,
  implementations: readonly RouteGraphImplementation[],
  venueRoots: readonly string[],
): readonly EffectivenessRouteGraph[] {
  return discoverEffectivenessGraphs(root, implementations, venueRoots.map((file) => ({
    roots: [resolve(root, file)],
    detectUnknown: false,
  }))).map((result) => result.primary);
}

function discoverEffectivenessGraphs(
  root: string,
  implementations: readonly RouteGraphImplementation[],
  inputs: readonly {
    readonly roots: readonly string[];
    readonly detectUnknown: boolean;
    readonly alternateImplementations?: readonly RouteGraphImplementation[];
  }[],
): { readonly primary: EffectivenessRouteGraph; readonly alternate?: EffectivenessRouteGraph }[] {
  const packagePath = join(root, "package.json");
  const manifest = existsSync(packagePath)
    ? JSON.parse(readFileSync(packagePath, "utf8")) as PackageManifest
    : {};
  let previousProgram: ts.Program | undefined;
  const graph = (
    roots: readonly string[],
    detectUnknown: boolean,
    alternateImplementations?: readonly RouteGraphImplementation[],
  ): { readonly primary: EffectivenessRouteGraph; readonly alternate?: EffectivenessRouteGraph } => {
    let program = programForSources(roots, previousProgram);
    while (true) {
      const reachability = reachableSourcesWithProgram(root, roots, program, manifest);
      if ([...reachability.files].every((file) => program.getSourceFile(file))) {
        // Each graph owns its checker while TypeScript reuses unchanged parsed source files.
        // The completed program already contains every file examined by this root.
        previousProgram = program;
        return {
          primary: routeGraphForReachability(root, implementations, roots, reachability, program, { detectUnknown }),
          ...(alternateImplementations
            ? { alternate: routeGraphForReachability(root, alternateImplementations, roots, reachability, program, { detectUnknown }) }
            : {}),
        };
      }
      program = programForSources([...reachability.files], program);
    }
  };
  return inputs.map((input) => graph(input.roots, input.detectUnknown, input.alternateImplementations));
}

function routeGraphForReachability(
  root: string,
  implementations: readonly RouteGraphImplementation[],
  roots: readonly string[],
  reachability: ReachableSources,
  program: ts.Program,
  options: { readonly detectUnknown?: boolean },
): EffectivenessRouteGraph {
  const reachable = reachability.files;
  const checker = program.getTypeChecker();
  const implementationByIdentity = new Map(implementations.map((item) => [`${item.file}#${item.symbol}`, item]));
  const calls = new Map<string, EffectivenessCallReceipt>();
  for (const receipts of reachability.commandReceiptsByFile.values()) {
    for (const receipt of receipts) calls.set(receipt.id, receipt);
  }
  const live = new Map<string, { rootId: string; receiptId: string; callReceiptIds: readonly string[]; kind: "call" | "registry" }[]>();
  // Like alias ambiguity, an unproven command route is disclosed in every graph, venues included.
  const unresolved = new Set<string>(reachability.unprovenCommands);
  const unresolvedCandidates: { message: string; consumerFile: string; targetFile?: string }[] = [];
  const corpusIds = new Set<string>();
  const rootIds = new Set(roots.map((entry) => repoRelative(root, entry)).filter((entry): entry is string => !!entry));
  const registeredFiles = new Set(implementations.map((item) => item.file));
  const aliasContext: AliasContext = {
    assignedProperties: assignedPropertyKeys(checker, program.getSourceFiles().filter((source) => reachable.has(source.fileName))),
    isDefaultLibrary: (source) => program.isSourceFileDefaultLibrary(source),
  };

  for (const source of program.getSourceFiles()) {
    if (!reachable.has(source.fileName)) continue;
    const consumerFile = repoRelative(root, source.fileName);
    if (!consumerFile) continue;
    const visit = (node: ts.Node): void => {
      if (ts.isPropertyAssignment(node)
        && (ts.isIdentifier(node.name) || ts.isStringLiteralLike(node.name))
        && node.name.text === "id"
        && ts.isStringLiteralLike(node.initializer)) corpusIds.add(node.initializer.text);
      if (ts.isCallExpression(node)) {
        const ambiguousAlias = localAliasAmbiguity(checker, node.expression, aliasContext);
        const signature = checker.getResolvedSignature(node);
        const identity = symbolIdentity(root, checker, expressionSymbol(checker, node.expression))
          ?? (signature?.declaration ? symbolIdentity(root, checker, checker.getSymbolAtLocation((signature.declaration as ts.NamedDeclaration).name ?? signature.declaration)) : undefined);
        const findingBearing = typeContainsFinding(checker, checker.getTypeAtLocation(node));
        if (ambiguousAlias) {
          // Known alias ambiguity needs an exclusion reason in every reachable consumer, including
          // venue graphs that suppress diagnostics for otherwise unregistered producers.
          if (findingBearing) {
            unresolved.add(`${consumerFile}#${ambiguousAlias}: finding-bearing call has ambiguous producer identity`);
          }
        } else if (identity) {
          const target = `${identity.file}#${identity.symbol}`;
          const id = `call:${consumerFile}->${target}`;
          const implementation = implementationByIdentity.get(target);
          if (implementation) {
            calls.set(id, { id, kind: "call", consumerFile, targetFile: identity.file, targetSymbol: identity.symbol });
            const rootId = (reachability.rootsByFile.get(source.fileName) ?? [])
              .map((entry) => repoRelative(root, entry))
              .filter((entry): entry is string => !!entry)
              .sort(byText)[0] ?? consumerFile;
            const commandIds = (reachability.commandReceiptsByFile.get(source.fileName) ?? []).map((receipt) => receipt.id);
            live.set(target, [...(live.get(target) ?? []), { rootId, receiptId: id, callReceiptIds: [...commandIds, id], kind: "call" }]);
          } else if (options.detectUnknown !== false && !identity.file.startsWith("node_modules/") && (rootIds.has(consumerFile) || registeredFiles.has(consumerFile)) && findingBearing) {
            unresolvedCandidates.push({ message: `${consumerFile}#${identity.symbol}: finding-bearing call target ${target} is unregistered`, consumerFile, targetFile: identity.file });
          }
        } else if (options.detectUnknown !== false && rootIds.has(consumerFile) && findingBearing) {
          unresolvedCandidates.push({ message: `${consumerFile}: finding-bearing dispatch has no resolvable declaration`, consumerFile });
        }
      }
      if ((ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node))
        && ((ts.isCallExpression(node.parent) && node.parent.arguments.includes(node))
          || (ts.isNewExpression(node.parent) && node.parent.arguments?.includes(node) === true))) {
        const ambiguousAlias = localAliasAmbiguity(checker, node, aliasContext);
        if (ambiguousAlias) {
          if (callableReturnsFinding(checker, node)) {
            unresolved.add(`${consumerFile}#${ambiguousAlias}: finding-bearing registry reference has ambiguous producer identity`);
          }
        } else {
          const identity = symbolIdentity(root, checker, expressionSymbol(checker, node));
          if (identity) {
            const target = `${identity.file}#${identity.symbol}`;
            if (implementationByIdentity.has(target)) {
              const id = `registry:${consumerFile}->${target}`;
              calls.set(id, { id, kind: "registry", consumerFile, targetFile: identity.file, targetSymbol: identity.symbol });
              const rootId = (reachability.rootsByFile.get(source.fileName) ?? [])
                .map((entry) => repoRelative(root, entry))
                .filter((entry): entry is string => !!entry)
                .sort(byText)[0] ?? consumerFile;
              const commandIds = (reachability.commandReceiptsByFile.get(source.fileName) ?? []).map((receipt) => receipt.id);
              live.set(target, [...(live.get(target) ?? []), { rootId, receiptId: id, callReceiptIds: [...commandIds, id], kind: "registry" }]);
            }
          }
        }
      }
      if (ts.isIdentifier(node) && !isDeclarationReference(node) && isDispatchReference(node)) {
        const identity = symbolIdentity(root, checker, checker.getSymbolAtLocation(node));
        if (identity) {
          const target = `${identity.file}#${identity.symbol}`;
          const implementation = implementationByIdentity.get(target);
          if (implementation && !ts.isCallExpression(node.parent)) {
            const id = `registry:${consumerFile}->${target}`;
            calls.set(id, { id, kind: "registry", consumerFile, targetFile: identity.file, targetSymbol: identity.symbol });
            const rootId = (reachability.rootsByFile.get(source.fileName) ?? [])
              .map((entry) => repoRelative(root, entry))
              .filter((entry): entry is string => !!entry)
              .sort(byText)[0] ?? consumerFile;
            const commandIds = (reachability.commandReceiptsByFile.get(source.fileName) ?? []).map((receipt) => receipt.id);
            live.set(target, [...(live.get(target) ?? []), { rootId, receiptId: id, callReceiptIds: [...commandIds, id], kind: "registry" }]);
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }

  const transportCache = new Map<string, boolean>();
  for (const candidate of unresolvedCandidates) {
    const isTransport = registeredFiles.has(candidate.consumerFile) || (!!candidate.targetFile && (() => {
      const cached = transportCache.get(candidate.targetFile!);
      if (cached !== undefined) return cached;
      const transportClosure = reachableSources(root, [join(root, candidate.targetFile!)]).files;
      const result = [...registeredFiles].some((file) => transportClosure.has(join(root, file)));
      transportCache.set(candidate.targetFile!, result);
      return result;
    })());
    if (!isTransport) unresolved.add(candidate.message);
  }

  const consumers: EffectivenessConsumerReceipt[] = [];
  const routes: EffectivenessRouteReceipt[] = [];
  for (const implementation of [...implementations].sort((a, b) => `${a.file}#${a.symbol}`.localeCompare(`${b.file}#${b.symbol}`))) {
    const identity = `${implementation.file}#${implementation.symbol}`;
    const discovered = [...new Map((live.get(identity) ?? []).map((receipt) => [receipt.receiptId, receipt])).values()].sort((a, b) => a.receiptId.localeCompare(b.receiptId));
    // Static reachability is a declaration graph only. Registry membership, implementation-file
    // reachability, artifact metadata and conservation declarations are excluded from liveness
    // evidence; schema-v3 runtime ProducerExecutionReceipts carry those facts.
    for (const receipt of discovered) {
      if (!calls.has(receipt.receiptId)) calls.set(receipt.receiptId, {
        id: receipt.receiptId,
        kind: receipt.kind,
        consumerFile: receipt.rootId,
        targetFile: implementation.file,
        targetSymbol: implementation.symbol,
      });
      const consumerId = `consumer:${implementation.producerId}:${receipt.receiptId}`;
      consumers.push({ id: consumerId, producerId: implementation.producerId, implementationId: identity, callReceiptId: receipt.receiptId });
      routes.push({
        id: `route:${implementation.producerId}:${receipt.receiptId}`,
        producerId: implementation.producerId,
        implementationId: identity,
        rootId: receipt.rootId,
        callReceiptIds: [...receipt.callReceiptIds],
        consumerReceiptId: consumerId,
        endpoint: implementation.endpoint ?? "client-finding-delivery",
      });
    }
  }
  return {
    examinedFiles: [...new Set([...reachability.files, ...reachability.resolutionCandidates])]
      .map((file) => repoRelative(root, file))
      .filter((file): file is string => !!file)
      .sort(byText),
    roots: roots.map((entry) => repoRelative(root, entry)).filter((entry): entry is string => !!entry).sort(byText),
    calls: [...calls.values()].sort((a, b) => a.id.localeCompare(b.id)),
    consumers: consumers.sort((a, b) => a.id.localeCompare(b.id)),
    routes: routes.sort((a, b) => a.id.localeCompare(b.id)),
    unresolvedFindingDispatches: [...unresolved].sort(byText),
    corpusIds: [...corpusIds].sort(byText),
  };
}
