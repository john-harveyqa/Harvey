// BENIGN TWINS (N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-COPY-TYPE-FIXED, GitLab #1686 fix round 1) of
// prop-spread-allowlist-input-type-guard-copy-and-property-alias.tsx. The failing exit still hands a
// helper a copy of the allow-listed object, but writes a string-literal `type` AFTER the copy, and the
// later key wins, so the helper receives a fixed type. The first version of the copy arms read these
// as leaks (the acceptance verifier's probe lines 11 and 18). Five components, no findings (the fifth has
// another argument between the copy and the literal).
//
// Both copy spellings, each as `if (c) return f(...)` and as a block with a statement first, because
// the rule reads them with separate arms.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

function renderInput(props: Record<string, unknown>) {
  return <input {...props} />;
}

const FIXED_SPREAD_TYPES = new Set(["text", "email"]);

export function SpreadCopyThenFixedType({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!FIXED_SPREAD_TYPES.has(safeProps.type)) return renderInput({ ...safeProps, type: "text" });
  return <input {...safeProps} />;
}

export function SpreadCopyBlockThenFixedType({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!FIXED_SPREAD_TYPES.has(safeProps.type)) {
    console.warn("rejected type");
    return renderInput({ ...safeProps, type: "text" });
  }
  return <input {...safeProps} />;
}

const FIXED_ASSIGN_TYPES = new Set(["text", "email"]);

export function AssignCopyThenFixedType({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!FIXED_ASSIGN_TYPES.has(safeProps.type)) return renderInput(Object.assign({}, safeProps, { type: "text" }));
  return <input {...safeProps} />;
}

export function AssignCopyBlockThenFixedType({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!FIXED_ASSIGN_TYPES.has(safeProps.type)) {
    console.warn("rejected type");
    return renderInput(Object.assign({}, safeProps, { type: "text" }));
  }
  return <input {...safeProps} />;
}

export function AssignCopyThenOtherThenFixedType({ search, extra }: { search: URLSearchParams; extra: Record<string, unknown> }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!FIXED_ASSIGN_TYPES.has(safeProps.type)) return renderInput(Object.assign({}, safeProps, extra, { type: "text" }));
  return <input {...safeProps} />;
}
