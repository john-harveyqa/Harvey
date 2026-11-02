// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-ARROW-TYPE,
// GitLab #1548, the MR !128 verifier's probe m01). The constant's `type` is assigned by an ARROW function
// bound above it (`const h = () => { C.type = v }`), which the hoisted function-statement arm does not
// read. Its own file because a function above disqualifies the constant arms for everything below.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

const setArrowType = (value: string) => {
  ARROW_TYPE.type = value;
};

const ARROW_TYPE = { type: "text" };
setArrowType(window.location.hash);

export function ConstantTypeAssignedByArrowAbove({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...ARROW_TYPE} />;
}
