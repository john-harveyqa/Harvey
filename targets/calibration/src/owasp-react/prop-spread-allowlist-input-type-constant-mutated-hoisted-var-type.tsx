// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-VAR-TYPE,
// GitLab #1548, the MR !128 verifier's probes q01 and q02). The constant's `type` is assigned by a
// function expression bound with `var` above it. Its own file because a function above disqualifies the
// constant arms for everything below.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

var setVarType = function (value: string) {
  VAR_TYPE.type = value;
};

const VAR_TYPE = { type: "text" };
setVarType(window.location.hash);

export function ConstantTypeAssignedByVarFunctionAbove({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...VAR_TYPE} />;
}
