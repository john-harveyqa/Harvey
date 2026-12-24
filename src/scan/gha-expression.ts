// GitLab #3500: a reader for GitHub Actions `${{ }}` expressions, evaluated for one situation: an outsider with a
// fork and no standing in the repository caused the event. Two questions are answered from it. `outsiderReach` says
// whether that outsider passes an `if:` condition, and `sourceOf` says whose code a checkout `ref:` names. Both have an
// explicit unknown, so a condition or value that is decided elsewhere (a label, a step output, a variable) is never
// taken as a yes.

export type OutsiderTrigger = "pull_request_target" | "workflow_run" | "issue_comment";

export interface OutsiderEvent {
  trigger: OutsiderTrigger;
  /** The activity type of the event, such as `synchronize`. */
  action: string;
}

/** `free` is a value the outsider picks, so they satisfy the condition and its negation alike. */
export type Reach = "yes" | "free" | "no" | "unknown";

/** Whose code a ref names: `branch` is the outsider's branch NAME, which says nothing about which repository it is read from. */
export type RefSource = "contributor" | "branch" | "base" | "empty" | "unknown";

type Expr =
  | { kind: "literal"; value: string | number | boolean | null }
  | { kind: "path"; path: string }
  | { kind: "call"; name: string; args: Expr[] }
  | { kind: "not"; operand: Expr }
  | { kind: "logic"; op: "&&" | "||"; left: Expr; right: Expr }
  | { kind: "compare"; op: string; left: Expr; right: Expr };

const TOKEN = /\s*(?:('(?:[^']|'')*')|(&&|\|\||==|!=|<=|>=|[!<>(),[\]])|(-?\d+(?:\.\d+)?)|([A-Za-z_][\w-]*(?:\.(?:[A-Za-z_][\w-]*|\*))*)|(\.(?:[A-Za-z_][\w-]*|\*)))/y;
const MAX_EXPRESSION_LENGTH = 4000;
const MAX_EXPRESSION_DEPTH = 50;

function tokens(text: string): string[] | undefined {
  const out: string[] = [];
  TOKEN.lastIndex = 0;
  const end = text.trimEnd().length;
  while (TOKEN.lastIndex < end) {
    const match = TOKEN.exec(text);
    if (!match) return undefined;
    out.push(match[0].trim());
  }
  return out;
}

class Unreadable extends Error {}

function parse(text: string): Expr | undefined {
  if (text.length > MAX_EXPRESSION_LENGTH) return undefined;
  const list = tokens(text);
  if (!list?.length) return undefined;
  let at = 0;
  const take = (expected: string): void => {
    if (list[at++] !== expected) throw new Unreadable();
  };
  const primary = (depth: number): Expr => {
    if (depth > MAX_EXPRESSION_DEPTH) throw new Unreadable();
    const token = list[at++];
    if (token === undefined) throw new Unreadable();
    if (token === "!") return { kind: "not", operand: primary(depth + 1) };
    if (token === "(") {
      const inner = logic("||", depth + 1);
      take(")");
      return inner;
    }
    if (token.startsWith("'")) return { kind: "literal", value: token.slice(1, -1).replaceAll("''", "'") };
    if (/^-?\d/.test(token)) return { kind: "literal", value: Number(token) };
    if (!/^[A-Za-z_]/.test(token)) throw new Unreadable();
    if (/^(true|false|null)$/i.test(token)) return { kind: "literal", value: token.toLowerCase() === "null" ? null : token.toLowerCase() === "true" };
    if (list[at] === "(") {
      at += 1;
      const args: Expr[] = [];
      while (list[at] !== ")") {
        args.push(logic("||", depth + 1));
        if (list[at] !== ")") take(",");
      }
      at += 1;
      return { kind: "call", name: token.toLowerCase(), args };
    }
    let path = token;
    for (;;) {
      if (list[at]?.startsWith(".")) path += list[at++]!;
      else if (list[at] === "[") {
        const key = list[at + 1] ?? "";
        path += `.${key.startsWith("'") ? key.slice(1, -1) : key}`;
        at += 2;
        take("]");
      } else return { kind: "path", path };
    }
  };
  const comparison = (depth: number): Expr => {
    let left = primary(depth);
    while (/^(==|!=|<=?|>=?)$/.test(list[at] ?? "")) left = { kind: "compare", op: list[at++]!, left, right: primary(depth) };
    return left;
  };
  const logic = (op: "&&" | "||", depth: number): Expr => {
    const operand = (): Expr => (op === "||" ? logic("&&", depth) : comparison(depth));
    let left = operand();
    while (list[at] === op) {
      at += 1;
      left = { kind: "logic", op, left, right: operand() };
    }
    return left;
  };
  try {
    const expr = logic("||", 0);
    return at === list.length ? expr : undefined;
  } catch (error) {
    if (error instanceof Unreadable) return undefined;
    throw error;
  }
}

const PAYLOAD_KEYS: Record<OutsiderTrigger, readonly string[]> = {
  pull_request_target: ["pull_request", "number"],
  workflow_run: ["workflow_run", "workflow"],
  issue_comment: ["issue", "comment"],
};
const COMMON_KEYS = ["action", "repository", "organization", "sender", "installation", "enterprise"];

/** Whether the event carries this path at all: `github.event.pull_request.*` is empty on an `issue_comment` event. */
function absent(path: string, trigger: OutsiderTrigger): boolean {
  if (/^github\.(head_ref|base_ref)$/.test(path)) return trigger !== "pull_request_target";
  const key = /^github\.event\.([\w-]+)/.exec(path)?.[1];
  return key !== undefined && !COMMON_KEYS.includes(key) && !PAYLOAD_KEYS[trigger].includes(key);
}

const HEAD = String.raw`github\.event\.(?:pull_request\.head\.repo|workflow_run\.head_repository)`;
const HEAD_REPO_NAME = new RegExp(`^${HEAD}\\.(full_name|owner\\.login|name|id)$`);
const OWN_REPO_NAME = /^github\.(repository|repository_owner|repository_id|event\.repository\.(full_name|owner\.login|name|id)|event\.pull_request\.base\.repo\.(full_name|owner\.login|name|id)|event\.workflow_run\.repository\.(full_name|owner\.login|name|id))$/;
const HEAD_IS_FORK = new RegExp(`^${HEAD}\\.fork$`);
const ASSOCIATION = /^github\.event\.(pull_request|comment|issue)\.author_association$/;
const OUTSIDER_ASSOCIATION = /\b(CONTRIBUTOR|FIRST_TIME_CONTRIBUTOR|FIRST_TIMER|NONE)\b/i;
const AUTHOR_LOGIN = /^github\.event\.(pull_request|comment)\.user\.login$/;
const ACTOR_LOGIN = /^github\.(actor|triggering_actor|event\.sender\.login)$/;
const OUTSIDER_CHOSEN = /^github\.(head_ref|event\.(comment\.body|issue\.(title|body)|pull_request\.(title|body|draft|head\.(ref|label))|workflow_run\.(head_branch|conclusion|display_title|head_commit\.message)))$/;

function knownValue(expr: Expr, event: OutsiderEvent): { value: string | number | boolean | null } | undefined {
  if (expr.kind === "literal") return { value: expr.value };
  if (expr.kind !== "path") return undefined;
  const { path } = expr;
  if (absent(path, event.trigger)) return { value: null };
  if (path === "github.event_name") return { value: event.trigger };
  if (path === "github.event.action") return { value: event.action };
  if (HEAD_IS_FORK.test(path)) return { value: true };
  if (path === "github.event.workflow_run.event") return { value: "pull_request" };
  return undefined;
}

const fromBoolean = (value: boolean): Reach => (value ? "yes" : "no");
const negate = (reach: Reach): Reach => (reach === "yes" ? "no" : reach === "no" ? "yes" : reach);

function equality(left: Expr, right: Expr, event: OutsiderEvent): Reach {
  const a = knownValue(left, event);
  const b = knownValue(right, event);
  if (a && b) return fromBoolean(String(a.value).toLowerCase() === String(b.value).toLowerCase());
  const [path, other] = left.kind === "path" && !a ? [left.path, right] : right.kind === "path" ? [right.path, left] : ["", left];
  const otherPath = other.kind === "path" ? other.path : "";
  if ((HEAD_REPO_NAME.test(path) && (OWN_REPO_NAME.test(otherPath) || other.kind === "literal")) || (OWN_REPO_NAME.test(path) && HEAD_REPO_NAME.test(otherPath))) return "no";
  if (ASSOCIATION.test(path) && other.kind === "literal") return OUTSIDER_ASSOCIATION.test(String(other.value)) ? "free" : "no";
  if (AUTHOR_LOGIN.test(path) && other.kind === "literal") return "no";
  if (OUTSIDER_CHOSEN.test(path) && other.kind === "literal") return "free";
  return "unknown";
}

function call(expr: Extract<Expr, { kind: "call" }>, event: OutsiderEvent): Reach {
  if (expr.name === "always" || expr.name === "success") return "yes";
  if (expr.name === "cancelled") return "no";
  if (!/^(contains|startswith|endswith)$/.test(expr.name) || expr.args.length !== 2) return "unknown";
  const [whole, part] = expr.args as [Expr, Expr];
  if (whole.kind === "path" && OUTSIDER_CHOSEN.test(whole.path)) return absent(whole.path, event.trigger) ? "no" : part.kind === "literal" ? "free" : "unknown";
  if (part.kind === "path" && ASSOCIATION.test(part.path) && !absent(part.path, event.trigger)) {
    const list = whole.kind === "call" && whole.name === "fromjson" ? whole.args[0] : whole;
    if (list?.kind === "literal") return OUTSIDER_ASSOCIATION.test(String(list.value)) ? "free" : "no";
  }
  return "unknown";
}

function reach(expr: Expr, event: OutsiderEvent): Reach {
  const known = knownValue(expr, event);
  if (known) return fromBoolean(known.value !== null && known.value !== "" && known.value !== 0 && known.value !== false);
  switch (expr.kind) {
    case "not":
      return negate(reach(expr.operand, event));
    case "logic": {
      const sides = [reach(expr.left, event), reach(expr.right, event)];
      const order: Reach[] = expr.op === "&&" ? ["no", "unknown", "free", "yes"] : ["yes", "free", "unknown", "no"];
      return order.find((value) => sides.includes(value))!;
    }
    case "compare": {
      if (expr.op === "==") return equality(expr.left, expr.right, event);
      if (expr.op !== "!=") return "unknown";
      // An outsider is not the account a `!=` names; whether they can act AS the account an `==` names is left open.
      if (expr.left.kind === "path" && ACTOR_LOGIN.test(expr.left.path) && expr.right.kind === "literal") return "yes";
      return negate(equality(expr.left, expr.right, event));
    }
    case "call":
      return call(expr, event);
    case "path":
      if (/^github\.event\.(issue\.pull_request(\.\w+)?|pull_request|workflow_run|comment|issue)$/.test(expr.path)) return "yes";
      return OUTSIDER_CHOSEN.test(expr.path) ? "free" : "unknown";
    default:
      return "unknown";
  }
}

const WHOLE_EXPRESSION = /^\s*\$\{\{((?:(?!\}\}).)*)\}\}\s*$/s;

/** Whether an outsider passes an `if:` condition for this event. */
export function outsiderReach(condition: string, event: OutsiderEvent): Reach {
  const inner = WHOLE_EXPRESSION.exec(condition)?.[1] ?? condition;
  const expr = inner.includes("${{") ? undefined : parse(inner);
  return expr ? reach(expr, event) : "unknown";
}

/** A condition that lets a job run although a job it needs was skipped or failed. */
export function ignoresNeeds(condition: string): boolean {
  return /\b(always|failure|cancelled)\s*\(\s*\)/i.test(condition);
}

const CONTRIBUTOR_COMMIT = /^github\.event\.(pull_request\.(head\.sha|merge_commit_sha)|workflow_run\.(head_sha|head_commit\.id))$/;
const CONTRIBUTOR_BRANCH = /^github\.(head_ref|event\.(pull_request\.head\.(ref|label)|workflow_run\.head_branch))$/;
const BASE_REF = /^github\.(sha|ref|ref_name|base_ref|workflow_sha|event\.pull_request\.base\.(ref|sha)|event\.repository\.default_branch)$/;
const PULL_REF = /(^|\/)pull\/.{1,300}?\/(head|merge)$/;

function sourceOfPath(path: string, trigger: OutsiderTrigger): RefSource {
  if (absent(path, trigger)) return "empty";
  if (CONTRIBUTOR_COMMIT.test(path) || new RegExp(`^${HEAD}\\.`).test(path)) return "contributor";
  if (CONTRIBUTOR_BRANCH.test(path)) return "branch";
  return BASE_REF.test(path) || OWN_REPO_NAME.test(path) ? "base" : "unknown";
}

/** A pull request ref is the contributor's code when the event carries the number it is built from; `workflow_run.pull_requests` lists none for a fork. */
function pullRefSource(numbers: readonly (Expr | undefined)[], trigger: OutsiderTrigger): RefSource {
  const paths = numbers.flatMap((expr) => (expr?.kind === "path" ? [expr.path] : []));
  if (paths.some((path) => absent(path, trigger))) return "empty";
  return paths.some((path) => path.startsWith("github.event.workflow_run.pull_requests")) ? "unknown" : "contributor";
}

function sourceOfExpr(expr: Expr, event: OutsiderEvent): RefSource {
  if (expr.kind === "literal") return expr.value === "" || expr.value === null ? "empty" : PULL_REF.test(String(expr.value)) ? "contributor" : "base";
  if (expr.kind === "path") return sourceOfPath(expr.path, event.trigger);
  if (expr.kind === "call" && expr.name === "format" && expr.args[0]?.kind === "literal" && PULL_REF.test(String(expr.args[0].value))) return pullRefSource(expr.args.slice(1), event.trigger);
  if (expr.kind !== "logic") return "unknown";
  if (expr.op === "||") {
    const left = sourceOfExpr(expr.left, event);
    return left === "empty" ? sourceOfExpr(expr.right, event) : left;
  }
  const condition = reach(expr.left, event);
  return condition === "no" ? "empty" : condition === "unknown" ? "unknown" : sourceOfExpr(expr.right, event);
}

/** Whose code the text of a `ref:` or `repository:` names for this event. */
export function sourceOf(text: string, event: OutsiderEvent): RefSource {
  if (text.trim() === "") return "empty";
  if (text.length > MAX_EXPRESSION_LENGTH) return "unknown";
  const parts = [...text.matchAll(/\$\{\{((?:(?!\}\}).)*)\}\}/gs)].map((match) => parse(match[1]!));
  if (PULL_REF.test(text.trim()) && !WHOLE_EXPRESSION.test(text)) return pullRefSource(parts, event.trigger);
  const sources = parts.map((expr) => (expr ? sourceOfExpr(expr, event) : "unknown"));
  if (WHOLE_EXPRESSION.test(text)) return sources[0]!;
  return (["unknown", "contributor", "branch"] as const).find((source) => sources.includes(source)) ?? "base";
}
