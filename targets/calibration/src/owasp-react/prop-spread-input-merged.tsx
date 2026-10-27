// POSITIVE for harvey-jsx-prop-spread-injection (P-OWASP-REACT-PROP-SPREAD-INPUT-MERGED, #1517), and
// the control for ONE LOCATION, ONE FINDING. Each spread reaching the <input> below carries the
// caller's UNFILTERED object on at least one path, and also a `type`-admitting allow-listed one, so
// both prop-spread rules match the same line. The unfiltered spread is the more serious defect (the
// caller sets every prop, `type` included), so harvey-jsx-prop-spread-injection's finding is kept and
// harvey-jsx-prop-allowlist-admits-type's is folded into it at the producer (src/scan/semgrep.ts),
// named in the kept finding's evidence. Fallback, Ternary and AssignMerge are the shapes the #1517
// acceptance verifier found reported twice; the rest close the same class.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

export function Fallback({ search, strict }: { search: URLSearchParams; strict: boolean }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  let props = userInput;
  if (strict) props = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...props} />;
}

export function Ternary({ search, strict }: { search: URLSearchParams; strict: boolean }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const props = strict ? safeProps : userInput;
  return <input {...props} />;
}

export function AssignMerge({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const props = Object.assign({}, safeProps, userInput);
  return <input {...props} />;
}

export function LiteralMerge({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const props = { ...safeProps, ...userInput };
  return <input {...props} />;
}

export function BothSpreadOnOneElement({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...userInput} />;
}

// The unfiltered path has its `type` deleted, which the second rule reads as a constraint and the
// first rule does not; the merge still carries the allow-listed path's caller-chosen type.
export function TypeFixedOnUnfilteredPath({ search, strict }: { search: URLSearchParams; strict: boolean }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  const loose = { ...userInput };
  delete loose.type;
  const props = strict ? safeProps : loose;
  return <input {...props} />;
}
