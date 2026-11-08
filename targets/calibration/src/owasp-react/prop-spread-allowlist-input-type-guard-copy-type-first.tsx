// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-TYPE-FIRST, GitLab #1686 fix round 1),
// the other direction of prop-spread-allowlist-input-type-guard-copy-type-fixed.tsx. A literal `type` written
// BEFORE the copy does not fix the type, because the copied object's own `type` key is written after it
// and wins. These four must stay reported, so the benign twins' override exemption cannot widen into
// "any literal `type` anywhere in the copy". One finding each.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

function renderInput(props: Record<string, unknown>) {
  return <input {...props} />;
}

const FIRST_SPREAD_TYPES = new Set(["text", "email"]);

export function TypeThenSpreadCopy({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!FIRST_SPREAD_TYPES.has(safeProps.type)) return renderInput({ type: "text", ...safeProps });
  return <input {...safeProps} />;
}

export function TypeThenSpreadCopyBlock({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!FIRST_SPREAD_TYPES.has(safeProps.type)) {
    console.warn("rejected type");
    return renderInput({ type: "text", ...safeProps });
  }
  return <input {...safeProps} />;
}

const FIRST_ASSIGN_TYPES = new Set(["text", "email"]);

export function TypeThenAssignCopy({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!FIRST_ASSIGN_TYPES.has(safeProps.type)) return renderInput(Object.assign({ type: "text" }, safeProps));
  return <input {...safeProps} />;
}

export function TypeThenAssignCopyBlock({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!FIRST_ASSIGN_TYPES.has(safeProps.type)) {
    console.warn("rejected type");
    return renderInput(Object.assign({ type: "text" }, safeProps));
  }
  return <input {...safeProps} />;
}
