// TRUE NEGATIVE (N-HREF-GUARDED-TWIN, GitLab #1090): the benign twin of components/HashAnchor.jsx
// for harvey-href-js-url. The same fragment value reaches the same native <a href>, but only after
// an anchored, positive-class path allowlist with an early return — the DOM URL guard sanitizer the
// rule declares, in its hoisted-constant form. `javascript:` can never match the class.
const SAFE_PATH = /^\/[a-z0-9/_-]*$/;

export default function HashAnchorSafe() {
  const to = location.hash.slice(1);
  if (!SAFE_PATH.test(to)) return null;
  return <a href={to}>continue</a>;
}
