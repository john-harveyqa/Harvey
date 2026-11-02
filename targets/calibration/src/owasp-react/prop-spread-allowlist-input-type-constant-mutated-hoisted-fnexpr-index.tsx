// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-FNEXPR-INDEX,
// GitLab #1548). A FUNCTION EXPRESSION bound above the constant writes through an index (`C[key] = v`),
// the index twin of ...-hoisted-fnexpr-type.tsx. Its own file because a function above disqualifies the
// constant arms for everything below.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

const setExprKey = function (key: string, value: string) {
  EXPR_INDEXED[key] = value;
};

const EXPR_INDEXED = { type: "text" };
setExprKey("type", window.location.hash);

export function ConstantIndexAssignedByFunctionExpressionAbove({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...EXPR_INDEXED} />;
}
