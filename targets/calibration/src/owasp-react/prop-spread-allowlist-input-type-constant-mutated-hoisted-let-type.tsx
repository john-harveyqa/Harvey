// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-CONSTANT-MUTATED-HOISTED-LET-TYPE,
// GitLab #1548, the MR !128 verifier's probes p17 and q13). The constant's `type` is assigned by an arrow
// function bound with `let` above it, which the `const`-bound arm does not read. Its own file because a
// function above disqualifies the constant arms for everything below.

const ALLOWED_PROPS = new Set(["placeholder", "disabled", "type", "aria-label"]);

let setLetType = (value: string) => {
  LET_TYPE.type = value;
};

const LET_TYPE = { type: "text" };
setLetType(window.location.hash);

export function ConstantTypeAssignedByLetArrowAbove({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const safeProps = Object.fromEntries(Object.entries(userInput).filter(([key]) => ALLOWED_PROPS.has(key)));
  return <input {...safeProps} {...LET_TYPE} />;
}
