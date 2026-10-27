// TRUE NEGATIVE (N-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-GUARDED, #1517). Each component filters the
// caller's object through an allow-list that names `type` and spreads it onto a native <input>, and
// each first GUARDS the type against a fixed list, leaving the function when it fails. That meets the
// merged OWASP sheet's condition ("unless the permitted values are also constrained") and the
// operator's ruling (report only where `type`'s values are not otherwise constrained), so
// harvey-jsx-prop-allowlist-admits-type must stay silent. The first two are the shapes the #1517
// acceptance verifier found still reported. The guards that look like these but do NOT exit are the
// positives in prop-spread-allowlist-input-type-guard-not-exiting.tsx.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);
const SAFE_TYPES = new Set(["text", "email", "search"]);
const SAFE_TYPE_LIST = ["text", "email", "search"] as const;

export function SwitchDefaultReturns({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case "text":
    case "email":
      break;
    default:
      return null;
  }
  return <input {...safeProps} />;
}

export function SetGuardReturns({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!SAFE_TYPES.has(String(safeProps.type))) return null;
  return <input {...safeProps} />;
}

export function ConstListGuardLogsThenReturns({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!SAFE_TYPE_LIST.includes(safeProps.type)) {
    console.warn("rejected input type");
    return null;
  }
  return <input {...safeProps} />;
}

export function InlineListGuardThrows({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  if (!["text", "email"].includes(safeProps.type)) throw new Error("rejected input type");
  return <input {...safeProps} />;
}

export function SwitchDefaultThrows({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  switch (safeProps.type) {
    case "text":
      break;
    default:
      throw new Error("rejected input type");
  }
  return <input {...safeProps} />;
}
