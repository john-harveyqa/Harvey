// GitLab #1549 — MEASURED GAP. An unfiltered object spread onto a native <input> inside a switch
// whose `default:` clause is not its last clause. This is the defect harvey-jsx-prop-spread-injection
// reports everywhere else (prop-spread-input-unfiltered.tsx), and here it is silent.
//
// The cause is in Semgrep, not in the rule: MEASURED 2026-10-30, `semgrep-core -dump_il` on a switch
// whose default is not last emits one `FixmeStmt (IL.Impossible, ...)` for the whole statement
// (semgrep 1.164.0; the rule-level silence is identical on the CI-pinned 1.173.0), so no clause of
// that switch reaches taint analysis. The same switch with `default:` last is translated normally.
// Three placements, all silent: a clause after `default:`, the default itself, a clause before it.

export function FieldAfterDefault({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  switch (raw.kind) {
    default:
      console.warn("unknown field kind");
    // falls through
    case "text":
      return <input {...raw} />;
  }
}

export function FieldInDefault({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  switch (raw.kind) {
    default:
      return <input {...raw} />;
    case "hidden":
      return null;
  }
}

export function FieldBeforeDefault({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  switch (raw.kind) {
    case "text":
      return <input {...raw} />;
    default:
      return null;
    case "hidden":
      return null;
  }
}
