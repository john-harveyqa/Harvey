// POSITIVE for harvey-jsx-prop-spread-injection (P-OWASP-REACT-PROP-SPREAD-TRAILING-SPREAD, #1517).
// The caller's unfiltered object spread into a literal that ENDS with a spread of a constant. The
// caller still chooses every prop the constant does not set, so this is the same defect as a bare
// `{...userInput}`. Semgrep drops taint from a literal whose last member is an untainted spread, so
// the rule was silent here until its spread propagator (MEASURED 2026-10-23, semgrep 1.164.0).

const FIELD_DEFAULTS = { className: "field", autoComplete: "off" };

export function ProfileFieldWithDefaults({ search }: { search: URLSearchParams }) {
  const userInput = JSON.parse(search.get("fieldProps") ?? "{}");
  const props = { ...userInput, ...FIELD_DEFAULTS };
  return <input {...props} />;
}
