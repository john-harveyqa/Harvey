// TRUE NEGATIVE (N-GLOBAL-REPLACE-TWIN, GitLab #1090): the benign twin of lib/sanitize-bad.js for
// harvey-incomplete-sanitize. The same clean() function, but each replace takes a GLOBAL regex and
// escapes rather than strips, so every occurrence is neutralised. The rule matches a
// `.replace("<"|">"|"&"|'"'|"'", ...)` whose needle is a one-character STRING literal — the form
// that replaces only the first occurrence; a /g regex needle does not match its metavariable-regex.
export function clean(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
