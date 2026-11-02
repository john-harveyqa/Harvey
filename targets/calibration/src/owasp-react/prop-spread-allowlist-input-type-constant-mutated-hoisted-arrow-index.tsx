// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-ARROW-INDEX,
// GitLab #1548, the MR !128 verifier's probe m03). An ARROW function bound above the constant writes
// through an index (`C[key] = v`). Its own file because a function above disqualifies the constant arms
// for everything below.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

const setArrowKey = (key: string, value: string) => {
  ARROW_INDEXED[key] = value;
};

const ARROW_INDEXED = { type: "text" };
setArrowKey("type", window.location.hash);

export function ConstantIndexAssignedByArrowAbove({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...ARROW_INDEXED} />;
}
