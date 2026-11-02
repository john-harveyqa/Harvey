// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-VAR-INDEX,
// GitLab #1548). A function expression bound with `var` above the constant writes through an index, the
// index twin of ...-hoisted-var-type.tsx. Its own file because a function above disqualifies the
// constant arms for everything below.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

var setVarKey = function (key: string, value: string) {
  VAR_INDEXED[key] = value;
};

const VAR_INDEXED = { type: "text" };
setVarKey("type", window.location.hash);

export function ConstantIndexAssignedByVarFunctionAbove({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...VAR_INDEXED} />;
}
