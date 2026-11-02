// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED, GitLab #1548), a
// sibling of prop-spread-allowlist-input-type-constraint-shapes-reported.tsx. Each component spreads a
// constant whose declaration sets `type` to a string literal AFTER the caller's allow-listed object, the
// shape prop-spread-allowlist-input-type-constraint-shapes.tsx clears, but the constant does not stay
// fixed: a property is assigned on it, Object.assign writes request data into it, it is held under a
// second name, or it is handed to a function that sets `type` (declared below, so it is not hoisted).
// The caller can still choose the type through the constant. The first two are the MR !128 verifier's
// probes p03 and p19, silent before the constant arms checked that the constant stays fixed. The
// second group (index assignment under a request-chosen key, a var alias, a reassigned alias, a
// constant stored in an object, an array or a constructor call, a ternary alias, a returned
// reference) was found by the same verifier's second round (probes x07 to x11, x16, x24, x25); each
// is read by exactly one arm, so removing that arm drops this file's count by one. One finding per
// component, counted in src/cli/quick-scan.test.ts.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

const INDEXED_TYPE = { type: "text" };
INDEXED_TYPE[new URLSearchParams(window.location.search).get("k") ?? "type"] = "email";

const VAR_TYPE = { type: "text" };
var varAlias = VAR_TYPE;

const REASSIGNED_TYPE = { type: "text" };
let reassignedSlot: { type: string } | undefined;
reassignedSlot = REASSIGNED_TYPE;

const HOLDER_TYPE = { type: "text" };
const holder = { cfg: HOLDER_TYPE };

const ARRAY_TYPE = { type: "text" };
const registry = [ARRAY_TYPE];

const NEW_TYPE = { type: "text" };
new Registrar(NEW_TYPE);

const TERNARY_TYPE = { type: "text" };
const picked = window.name ? TERNARY_TYPE : undefined;

const TERNARY_ELSE_TYPE = { type: "text" };
const pickedElse = window.name ? undefined : TERNARY_ELSE_TYPE;

const RETURNED_TYPE = { type: "text" };
function currentType() {
  return RETURNED_TYPE;
}

// Third round (verifier probes m11, m17, m19 to m22, d01, d02): the constant under a wrapper the alias
// arm strips, a delete, and an array literal that is used directly.
const NONNULL_TYPE = { type: "text" };
const nonNullAlias = NONNULL_TYPE!;

const CAST_TYPE = { type: "text" };
const castAlias = CAST_TYPE as { type: string };

const SATISFIES_TYPE = { type: "text" };
const satisfiesAlias = SATISFIES_TYPE satisfies object;

const OR_LEFT_TYPE = { type: "text" };
const orLeftAlias = OR_LEFT_TYPE || {};

const OR_RIGHT_TYPE = { type: "text" };
const orRightAlias = window.name || OR_RIGHT_TYPE;

const NULLISH_LEFT_TYPE = { type: "text" };
const nullishLeftAlias = NULLISH_LEFT_TYPE ?? {};

const NULLISH_RIGHT_TYPE = { type: "text" };
const nullishRightAlias = window.name ?? NULLISH_RIGHT_TYPE;

const AND_RIGHT_TYPE = { type: "text" };
const andRightAlias = window.name && AND_RIGHT_TYPE;

const COMMA_TYPE = { type: "text" };
const commaAlias = (0, COMMA_TYPE);

const DELETE_PROPERTY_TYPE = { type: "text" };
delete DELETE_PROPERTY_TYPE.type;

const DELETE_INDEX_TYPE = { type: "text" };
delete DELETE_INDEX_TYPE[new URLSearchParams(window.location.search).get("k") ?? "type"];

const DELETE_CAST_TYPE = { type: "text" };
delete (DELETE_CAST_TYPE as { type?: string }).type;

const FOREACH_TYPE = { type: "text" };
[FOREACH_TYPE, {}].forEach((entry) => {
  entry.type = window.location.hash;
});

const ASSIGNED_TYPE = { type: "text" };
ASSIGNED_TYPE.type = new URLSearchParams(window.location.search).get("t") ?? "";

const MERGED_TYPE = { type: "text" };
Object.assign(MERGED_TYPE, JSON.parse(window.location.hash.slice(1) || "{}"));

const ALIASED_TYPE = { type: "text" };
const aliasedType = ALIASED_TYPE;

const PASSED_TYPE = { type: "text" };
configure(PASSED_TYPE, window.location.hash);

export function ConstantAssignedAfterDeclaration({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...ASSIGNED_TYPE} />;
}

export function ConstantInObjectObjectAssigned({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const props = { ...safeProps, ...MERGED_TYPE };
  return <input {...props} />;
}

export function ConstantAliasedElsewhere({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...ALIASED_TYPE} />;
}

export function ConstantPassedToFunction({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const props = { ...safeProps, ...PASSED_TYPE };
  return <input {...props} />;
}

export function ConstantIndexAssigned({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...INDEXED_TYPE} />;
}

export function ConstantVarAliased({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...VAR_TYPE} />;
}

export function ConstantReassignedAlias({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...REASSIGNED_TYPE} />;
}

export function ConstantStoredInObject({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...HOLDER_TYPE} />;
}

export function ConstantStoredInArray({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...ARRAY_TYPE} />;
}

export function ConstantHandedToConstructor({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...NEW_TYPE} />;
}

export function ConstantChosenByTernary({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...TERNARY_TYPE} />;
}

export function ConstantChosenByTernaryElse({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...TERNARY_ELSE_TYPE} />;
}

export function ConstantReturnedByFunction({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...RETURNED_TYPE} />;
}

export function ConstantCastAlias({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...CAST_TYPE} />;
}

export function ConstantNonNullAlias({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...NONNULL_TYPE} />;
}

export function ConstantSatisfiesAlias({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...SATISFIES_TYPE} />;
}

export function ConstantOrLeftAlias({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...OR_LEFT_TYPE} />;
}

export function ConstantOrRightAlias({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...OR_RIGHT_TYPE} />;
}

export function ConstantNullishLeftAlias({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...NULLISH_LEFT_TYPE} />;
}

export function ConstantNullishRightAlias({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...NULLISH_RIGHT_TYPE} />;
}

export function ConstantAndRightAlias({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...AND_RIGHT_TYPE} />;
}

export function ConstantCommaAlias({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...COMMA_TYPE} />;
}

export function ConstantPropertyDeleted({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...DELETE_PROPERTY_TYPE} />;
}

export function ConstantIndexDeleted({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...DELETE_INDEX_TYPE} />;
}

export function ConstantCastDeleted({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...DELETE_CAST_TYPE} />;
}

export function ConstantInArrayCallback({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...FOREACH_TYPE} />;
}

class Registrar {
  constructor(readonly target: { type: string }) {}
}

function configure(target: { type: string }, hash: string) {
  target.type = hash;
}
