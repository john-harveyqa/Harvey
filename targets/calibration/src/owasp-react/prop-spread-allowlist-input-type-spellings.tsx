// POSITIVE (P-OWASP-REACT-PROP-ALLOWLIST-INPUT-TYPE-SPELLINGS, #1517). The allow-list spellings
// harvey-jsx-prop-spread-injection recognises as sanitizers, each with `type` admitted and the
// spread landing on a native <input>. Every one of them is cleared by the first rule, so every one
// is a place the type-admitting list would have gone unreported if the second rule read only the
// spelling the planted positive uses. One finding per component is the contract, asserted by count
// in src/cli/quick-scan.test.ts, because a corpus row is satisfied by any single hit and would
// stay green with all but one of these spellings dropped.

// A local declaration and not a real import of the utility library: the rule matches the call by
// name, and an import (even a mention of the module specifier in text, which the reachability scan
// reads) adds this file to that library's import-reachability evidence in the known-vulnerable-
// dependency rows of the calibration artifacts, for no reason that concerns them.
declare function pick(source: object, ...keys: (string | string[])[]): Record<string, unknown>;

export const NAMED_ARRAY = ["placeholder", "type"];
const NAMED_CONST_ARRAY = ["placeholder", "type"] as const;

export function NamedArrayIncludes({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("p") ?? "{}");
  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => NAMED_ARRAY.includes(k)));
  return <input {...safe} />;
}

export function NamedConstArrayIncludes({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("p") ?? "{}");
  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => NAMED_CONST_ARRAY.includes(k)));
  return <input {...safe} />;
}

export function LocalSetHas({ search }: { search: URLSearchParams }) {
  const local = new Set(["placeholder", "type"]);
  const raw = JSON.parse(search.get("p") ?? "{}");
  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => local.has(k)));
  return <input {...safe} />;
}

export function InlineArrayIncludes({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("p") ?? "{}");
  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => ["placeholder", "type"].includes(k)));
  return <input {...safe} />;
}

export function InlineSetHas({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("p") ?? "{}");
  const safe = Object.fromEntries(Object.entries(raw).filter(([k]) => new Set(["placeholder", "type"]).has(k)));
  return <input {...safe} />;
}

export function PickArray({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("p") ?? "{}");
  return <input {...pick(raw, ["placeholder", "type"])} />;
}

export function PickVariadic({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("p") ?? "{}");
  const safe = pick(raw, "placeholder", "type");
  return <input {...safe} />;
}

export function LoopNamedList({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("p") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of NAMED_ARRAY) {
    if (k in raw) safe[k] = raw[k];
  }
  return <input {...safe} />;
}
