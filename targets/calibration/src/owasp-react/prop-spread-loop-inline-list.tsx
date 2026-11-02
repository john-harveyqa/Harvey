// TRUE NEGATIVE (N-OWASP-REACT-PROP-LOOP-INLINE-LIST, GitLab #1546), the inline-array spelling of
// prop-spread-loop-allowlist.tsx. A for-of copy over an array LITERAL of string literals is as sound
// as the named-list spelling: the keys are source text, so no attacker-chosen prop name can reach the
// component. harvey-jsx-prop-spread-injection used to report these because its loop sanitizer
// required the list to be a bare identifier. The adversarial siblings, whose literal holds a member
// that is not a string literal, are in prop-spread-loop-inline-list-unsafe.tsx.

import { Field } from "./field";

export function ProfileFormLoopInlineList({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of ["placeholder", "disabled"]) {
    if (k in raw) safe[k] = raw[k];
  }
  return <Field {...safe} />;
}

export function ProfileFormLoopInlineListAsConst({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of ["placeholder", "disabled"] as const) safe[k] = raw[k];
  return <Field {...safe} />;
}

export function ProfileFormLoopInlineListSingleQuoted({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of ['placeholder', 'aria-label']) {
    if (k in raw) safe[k] = raw[k];
  }
  return <Field {...safe} />;
}

// A list that names `type`, spread onto an <input> whose type is then fixed by the later attribute,
// is silent from both prop-spread rules as well.
export function InputTypeFixedAfterInlineLoop({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of ["placeholder", "type"]) {
    if (k in raw) safe[k] = raw[k];
  }
  return <input {...safe} type="text" />;
}

// A list that omits `type`, onto an <input>: nothing to report.
export function InputWithoutTypeInlineLoop({ search }: { search: URLSearchParams }) {
  const raw = JSON.parse(search.get("fieldProps") ?? "{}");
  const safe: Record<string, unknown> = {};
  for (const k of ["placeholder", "disabled"]) {
    if (k in raw) safe[k] = raw[k];
  }
  return <input {...safe} />;
}
