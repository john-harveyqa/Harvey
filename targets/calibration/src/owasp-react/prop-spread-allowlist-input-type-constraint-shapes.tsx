// TRUE NEGATIVE (N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTRAINT-SHAPES, GitLab #1548). Each
// component filters the caller's object through an allow-list that names `type` and spreads it onto a
// native <input>, and each constrains the type in a shape the rule did not read before #1548: a LATER
// spread of a same-file constant whose `type` is a string literal (as an attribute and inside an object
// literal), a POSITIVE guard whose branch holds the input (an if, an if with a block, a ternary, an &&),
// and an equality chain that returns or throws unless the type is one of up to three literals. The
// positives that look like these are in prop-spread-allowlist-input-type-constraint-shapes-reported.tsx.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);
const FIXED_TYPE = { type: "text" };
// Read-only uses do not make the constant mutable: it is frozen and its keys are logged.
Object.freeze(FIXED_TYPE);
console.info(Object.keys(FIXED_TYPE), String(FIXED_TYPE.type));
// A destructure copies a value out, and a property read under `||` or `??` is not the constant itself.
const { type: fixedKind } = FIXED_TYPE;
const fixedLabel = FIXED_TYPE.type || fixedKind || "text";
const fixedFallback = FIXED_TYPE.type ?? "text";
console.info(fixedLabel, fixedFallback);
const SAFE_TYPES = new Set(["text", "email"]);
const SAFE_TYPE_LIST = ["text", "email"];

export function ConstantSpreadAfterAttribute({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...FIXED_TYPE} />;
}

export function ConstantSpreadAfterWithAttribute({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...FIXED_TYPE} placeholder="Name" />;
}

export function ConstantSpreadAfterInObject({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const props = { ...safeProps, ...FIXED_TYPE };
  return <input {...props} />;
}

export function PositiveGuardIf({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (SAFE_TYPES.has(safeProps.type)) return <input {...safeProps} />;
  return null;
}

export function PositiveGuardBlock({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (SAFE_TYPE_LIST.includes(String(safeProps.type))) {
    return <input {...safeProps} />;
  }
  return null;
}

export function PositiveGuardTernary({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return SAFE_TYPES.has(safeProps.type) ? <input {...safeProps} /> : null;
}

export function PositiveGuardAnd({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return SAFE_TYPES.has(safeProps.type) && <input {...safeProps} />;
}

export function PositiveGuardInlineList({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (["text", "email"].includes(safeProps.type)) return <input {...safeProps} />;
  return null;
}

export function EqualityChainReturns({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (safeProps.type !== "text" && safeProps.type !== "email") return null;
  return <input {...safeProps} />;
}

export function EqualityChainSingleBlock({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (safeProps.type !== "text") {
    return null;
  }
  return <input {...safeProps} />;
}

export function EqualityChainThrows({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (safeProps.type !== "text" && safeProps.type !== "email" && safeProps.type !== "search") throw new Error("rejected input type");
  return <input {...safeProps} />;
}

export function EqualityChainLogsThenReturns({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (safeProps.type !== "text" && safeProps.type !== "email") {
    console.warn("rejected input type");
    return null;
  }
  return <input {...safeProps} />;
}
