// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-RAW-AFTER-LITERAL, GitLab #1686 fix
// round 2), the third half of prop-spread-allowlist-input-type-guard-copy-type-fixed.tsx. A literal
// `type` fixes the type only when nothing is written after it. Here the failing exit hands a helper a
// copy whose literal `type` is followed by another object, and that last object carries the caller's own
// `type`, so the caller still chooses it. The first round's exemption read ANY later Object.assign
// argument ending in a literal, which silenced the three Object.assign shapes below. Four components,
// one finding each.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

function renderInput(props: Record<string, unknown>) {
  return <input {...props} />;
}

const RAW_ASSIGN_TYPES = new Set(["text", "email"]);

export function AssignLiteralThenRawCaller({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!RAW_ASSIGN_TYPES.has(safeProps.type)) return renderInput(Object.assign({}, safeProps, { type: "text" }, userInput));
  return <input {...safeProps} />;
}

export function AssignLiteralThenRawCallerBlock({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!RAW_ASSIGN_TYPES.has(safeProps.type)) {
    console.warn("rejected type");
    return renderInput(Object.assign({}, safeProps, { type: "text" }, userInput));
  }
  return <input {...safeProps} />;
}

export function AssignLiteralThenTheFilteredCopyAgain({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!RAW_ASSIGN_TYPES.has(safeProps.type)) return renderInput(Object.assign({}, safeProps, { type: "text" }, safeProps));
  return <input {...safeProps} />;
}

const RAW_SPREAD_TYPES = new Set(["text", "email"]);

export function SpreadLiteralThenRawCaller({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!RAW_SPREAD_TYPES.has(safeProps.type)) return renderInput({ ...safeProps, type: "text", ...userInput });
  return <input {...safeProps} />;
}
