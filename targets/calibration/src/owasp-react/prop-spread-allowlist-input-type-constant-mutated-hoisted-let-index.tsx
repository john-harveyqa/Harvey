// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-LET-INDEX,
// GitLab #1548, the MR !128 verifier's probe q03). An arrow function bound with `let` above the constant
// writes through an index. Its own file because a function above disqualifies the constant arms for
// everything below.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

let setLetKey = (key: string, value: string) => {
  LET_INDEXED[key] = value;
};

const LET_INDEXED = { type: "text" };
setLetKey("type", window.location.hash);

export function ConstantIndexAssignedByLetArrowAbove({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...LET_INDEXED} />;
}
