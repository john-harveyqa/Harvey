import { useEffect } from "react";

// TRUE NEGATIVE (N-OPENURL-GUARDED-TWIN, GitLab #1090): the benign twin of components/HashNav.jsx
// for harvey-open-url-sink. The same fragment value drives the same window.location.href
// assignment, but only after an anchored, positive-class path allowlist with an early return —
// the DOM URL guard sanitizer the rule declares, in its hoisted-constant form.
const SAFE_PATH = /^\/[a-z0-9/_-]*$/;

export default function HashNavSafe() {
  useEffect(() => {
    const to = location.hash.slice(1);
    if (!SAFE_PATH.test(to)) return;
    window.location.href = to;
  }, []);
  return null;
}
