// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTRAINT-SHAPES-REPORTED, GitLab
// #1548), the other half of prop-spread-allowlist-input-type-constraint-shapes.tsx. Every component
// looks like one of the constraint shapes that file clears and every one still lets a caller-chosen
// type reach the <input>: the constant sets no `type`, or its `type` is not a literal, or it is spread
// BEFORE the caller's object (or is a parameter); the positive guard's list is mutated, comes from the
// request, is negated, ORed with another condition, tests a different object, or has the input in its
// else branch or in both ternary slots; the equality chain is ORed or ANDed with another condition,
// compares against a non-literal, has no exit, exits by rendering the input, tests a different object,
// or sits in a try. A clearing arm that matched the SHAPE without these conditions would silence all
// of them, which is the #1066 trade. One finding per input, counted in src/cli/quick-scan.test.ts.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);
const FIXED_TYPE = { type: "text" };
const NO_TYPE = { autoComplete: "off" };
const COMPUTED_TYPE = { type: pickType() };
const SAFE_TYPES = new Set(["text", "email"]);
const REGISTERED_TYPES = new Set(["text"]);
REGISTERED_TYPES.add(new URLSearchParams(window.location.search).get("t") ?? "");

function pickType(): string {
  return "text";
}

export function ConstantSetsNoType({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...NO_TYPE} />;
}

export function ConstantInObjectSetsNoType({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const props = { ...safeProps, ...NO_TYPE };
  return <input {...props} />;
}

export function ConstantTypeNotLiteral({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...COMPUTED_TYPE} />;
}

export function ConstantInObjectTypeNotLiteral({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const props = { ...safeProps, ...COMPUTED_TYPE };
  return <input {...props} />;
}

export function ConstantSpreadBeforeCallers({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...FIXED_TYPE} {...safeProps} />;
}

export function ConstantInObjectBeforeCallers({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const props = { ...FIXED_TYPE, ...safeProps };
  return <input {...props} />;
}

export function SpreadOfParameter({ search, fixed }: { search: URLSearchParams; fixed: { type: string } }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...fixed} />;
}

export function PositiveGuardListMutated({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (REGISTERED_TYPES.has(safeProps.type)) return <input {...safeProps} />;
  return null;
}

export function PositiveGuardListFromRequest({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const permitted = new Set(userInput.permittedTypes);
  if (permitted.has(safeProps.type)) return <input {...safeProps} />;
  return null;
}

export function PositiveGuardNegated({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!SAFE_TYPES.has(safeProps.type)) return <input {...safeProps} />;
  return null;
}

export function PositiveGuardOrAnother({ search, loose }: { search: URLSearchParams; loose: boolean }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (SAFE_TYPES.has(safeProps.type) || loose) return <input {...safeProps} />;
  return null;
}

export function PositiveGuardOtherObject({ search, defaults }: { search: URLSearchParams; defaults: { type: string } }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (SAFE_TYPES.has(defaults.type)) return <input {...safeProps} />;
  return null;
}

export function PositiveGuardElseRendersInput({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (SAFE_TYPES.has(safeProps.type)) {
    return null;
  } else {
    return <input {...safeProps} />;
  }
}

export function PositiveGuardIfElseBothRender({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (SAFE_TYPES.has(safeProps.type)) {
    return <input {...safeProps} />;
  } else {
    return <input {...safeProps} />;
  }
}

export function PositiveGuardTernaryElseRenders({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return SAFE_TYPES.has(safeProps.type) ? null : <input {...safeProps} />;
}

export function PositiveGuardTernaryBothRender({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return SAFE_TYPES.has(safeProps.type) ? <input {...safeProps} /> : <input {...safeProps} />;
}

export function PositiveGuardOnlyLogs({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (SAFE_TYPES.has(safeProps.type)) console.info("known type");
  return <input {...safeProps} />;
}

export function EqualityChainOrOther({ search, strict }: { search: URLSearchParams; strict: boolean }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if ((safeProps.type !== "text" && safeProps.type !== "email") || strict) return null;
  return <input {...safeProps} />;
}

export function EqualityChainAndFlag({ search, strict }: { search: URLSearchParams; strict: boolean }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (safeProps.type !== "text" && strict) return null;
  return <input {...safeProps} />;
}

export function EqualityChainJoinedByOr({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (safeProps.type !== "text" || safeProps.type !== "email") return null;
  return <input {...safeProps} />;
}

export function EqualityChainNonLiteral({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (safeProps.type !== "text" && safeProps.type !== userInput.altType) return null;
  return <input {...safeProps} />;
}

export function EqualityChainNoExit({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (safeProps.type !== "text" && safeProps.type !== "email") console.warn("unexpected type");
  return <input {...safeProps} />;
}

export function EqualityChainExitRendersInput({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (safeProps.type !== "text" && safeProps.type !== "email") return <input {...safeProps} />;
  return null;
}

export function EqualityChainOtherObject({ search, defaults }: { search: URLSearchParams; defaults: { type: string } }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (defaults.type !== "text" && defaults.type !== "email") return null;
  return <input {...safeProps} />;
}

export function EqualityChainInTry({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  try {
    if (safeProps.type !== "text" && safeProps.type !== "email") throw new Error("rejected input type");
  } catch {
    console.warn("ignored");
  }
  return <input {...safeProps} />;
}
