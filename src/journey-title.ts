// M8 Journey Coverage — how a test or suite call states its title (GitLab #1918).
//
// A title is literal (`it("signs in", ...)`), computed (`test(`adds ${n}`, ...)` in a loop, a helper or
// from a variable) or the template of a table call (`it.each(rows)("adds %i", ...)`). Discovery reads
// it here to make one inventory row per source call, and the grader reads the same call again here to
// tell that the file has not changed since: one reader, so both take the same view of a call.
import ts from "typescript";

export interface JourneyCallTitle {
  /** What the row shows: the literal, or the source's own template with each computed part as `${name}` or `${…}`. */
  text: string;
  /** The fixed text around the generated parts, in order; one piece when nothing is generated. */
  pieces: string[];
  /** The call takes its cases from a table (`.each`, `.for`). */
  table: boolean;
}

interface CalleeShape {
  /** Dotted callee name with the table or condition call removed: `it`, `test.describe`, `test.skip`. */
  name: string;
  table: boolean;
}

/** Vitest's table registrars; a plugin that gives another framework the same call shape is read the same way. */
const TABLE_MEMBERS = new Set(["each", "for"]);
/** Curried registrars that take a condition, not a table: `it.skipIf(cond)("title", fn)`. */
const CONDITION_MEMBERS = new Set(["runIf", "skipIf"]);

function unwrap(expression: ts.Expression): ts.Expression {
  let current = expression;
  while (ts.isParenthesizedExpression(current) || ts.isAsExpression(current) || ts.isSatisfiesExpression(current) || ts.isNonNullExpression(current)) current = current.expression;
  return current;
}

function dottedName(expression: ts.Expression): string | undefined {
  const value = unwrap(expression);
  if (ts.isIdentifier(value)) return value.text;
  if (ts.isPropertyAccessExpression(value)) {
    const head = dottedName(value.expression);
    return head === undefined ? undefined : `${head}.${value.name.text}`;
  }
  return undefined;
}

/**
 * The registrar a call is made on. `it.each(rows)(title, fn)` and the tagged form are calls on a
 * call: the registrar's name is on the inner call, so that one is looked through here.
 */
export function journeyCalleeShape(call: ts.CallExpression): CalleeShape | undefined {
  const callee = unwrap(call.expression);
  const inner = ts.isCallExpression(callee) ? callee.expression : ts.isTaggedTemplateExpression(callee) ? callee.tag : undefined;
  if (inner === undefined) {
    const name = dottedName(callee);
    return name === undefined ? undefined : { name, table: false };
  }
  const name = dottedName(inner);
  const cut = name?.lastIndexOf(".") ?? -1;
  if (name === undefined || cut < 0) return undefined;
  const member = name.slice(cut + 1);
  if (TABLE_MEMBERS.has(member)) return { name: name.slice(0, cut), table: true };
  if (CONDITION_MEMBERS.has(member) && ts.isCallExpression(callee)) return { name: name.slice(0, cut), table: false };
  return undefined;
}

type Part = { fixed: string } | { computed: string };

/** Only a plain name is shown; any other expression could carry text the inventory must not copy out of the target. */
function computedLabel(expression: ts.Expression): string {
  return dottedName(expression) ?? "…";
}

function partsOf(expression: ts.Expression): Part[] | undefined {
  const value = unwrap(expression);
  if (ts.isStringLiteralLike(value)) return [{ fixed: value.text }];
  if (ts.isTemplateExpression(value)) {
    return [{ fixed: value.head.text }, ...value.templateSpans.flatMap((span): Part[] => [{ computed: computedLabel(span.expression) }, { fixed: span.literal.text }])];
  }
  if (ts.isBinaryExpression(value) && value.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = partsOf(value.left);
    const right = partsOf(value.right);
    return left && right ? [...left, ...right] : undefined;
  }
  // A callback, an options object or a condition in the title position is not a title: `test.skip(({ browserName }) => ..., "why")`.
  if (ts.isFunctionLike(value) || ts.isObjectLiteralExpression(value) || ts.isArrayLiteralExpression(value) || ts.isNumericLiteral(value)
    || ts.isPrefixUnaryExpression(value) || value.kind === ts.SyntaxKind.TrueKeyword || value.kind === ts.SyntaxKind.FalseKeyword || value.kind === ts.SyntaxKind.NullKeyword) return undefined;
  if (ts.isBinaryExpression(value) && value.operatorToken.kind !== ts.SyntaxKind.QuestionQuestionToken && value.operatorToken.kind !== ts.SyntaxKind.BarBarToken) return undefined;
  return [{ computed: computedLabel(value) }];
}

// Where a table call's title takes a value from the row: printf tokens (`%s`, `%i`, `%#`, `%%`) and `$name` keys.
const TABLE_PLACEHOLDER = /%[A-Za-z#$%]|\$[A-Za-z0-9_][\w.]*/g;

/** The title a test or suite call states, or undefined when its first argument is not a title. */
export function journeyCallTitle(call: ts.CallExpression): JourneyCallTitle | undefined {
  const shape = journeyCalleeShape(call);
  const [first] = call.arguments;
  if (!shape || !first) return undefined;
  const parts = partsOf(first);
  if (!parts) return undefined;
  const pieces = [""];
  for (const part of parts) {
    if ("computed" in part) { pieces.push(""); continue; }
    const fixed = shape.table ? part.fixed.split(TABLE_PLACEHOLDER) : [part.fixed];
    pieces[pieces.length - 1] += fixed[0]!;
    pieces.push(...fixed.slice(1));
  }
  // Two generated parts side by side are one gap.
  const merged = pieces.filter((piece, index) => index === 0 || index === pieces.length - 1 || piece !== "");
  return { text: parts.map((part) => ("computed" in part ? `\${${part.computed}}` : part.fixed)).join(""), pieces: merged, table: shape.table };
}
