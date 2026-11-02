// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-FNEXPR-TYPE,
// GitLab #1548, the MR !128 verifier's probe m02). The constant's `type` is assigned by a FUNCTION
// EXPRESSION bound above it (`const h = function () { C.type = v }`). Its own file because a function
// above disqualifies the constant arms for everything below.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

const setExprType = function (value: string) {
  EXPR_TYPE.type = value;
};

const EXPR_TYPE = { type: "text" };
setExprType(window.location.hash);

export function ConstantTypeAssignedByFunctionExpressionAbove({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...EXPR_TYPE} />;
}
