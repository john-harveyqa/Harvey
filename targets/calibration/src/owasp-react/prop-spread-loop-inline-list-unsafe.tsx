// ADVERSARIAL POSITIVE (P-OWASP-REACT-PROP-LOOP-INLINE-LIST-UNSAFE, GitLab #1546), the other half of
// prop-spread-loop-inline-list.tsx. Each loop iterates an array LITERAL, but one whose members are not
// all string literals, so the caller still chooses which props reach the component: a member read off
// the request, a spread of a request field, a template literal that interpolates one, a string
// concatenated with one, and a nested array that holds one. The sanitizer that cleared the all-literal
// list must read every member. The existing `raw.fields` and `Object.keys(raw)` loops
// (prop-spread-loop-tainted-list.tsx, prop-spread-loop-own-keys.tsx) stay reported alongside. One
// finding per component from harvey-jsx-prop-spread-injection, counted in src/cli/quick-scan.test.ts.

import { Field } from "./field";

export function LoopListHoldsRequestMember({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of [raw.extra, "placeholder"]) {
    if (k in raw) safe[k] = raw[k];
  }
  return <Field {...safe} />;
}

export function LoopListSpreadsRequestField({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of [...raw.fields]) safe[k] = raw[k];
  return <Field {...safe} />;
}

export function LoopListInterpolatesRequestValue({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of ["placeholder", `${raw.prefix}${raw.suffix}`]) safe[k] = raw[k];
  return <Field {...safe} />;
}

export function LoopListConcatenatesRequestValue({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of ["placeholder", raw.group + raw.name]) safe[k] = raw[k];
  return <Field {...safe} />;
}

export function LoopListNestsRequestMember({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of ["placeholder", ["disabled", ...raw.more]]) safe[String(k)] = raw[String(k)];
  return <Field {...safe} />;
}
