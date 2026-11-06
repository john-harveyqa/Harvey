// TRUE NEGATIVE (N-WEBSTORAGE-PREFERENCE-TWIN, GitLab #1090): the benign twin of
// lib/webstorage-token.js for harvey-token-in-webstorage. The same localStorage.setItem call, but
// what it stores is a UI preference; the session token itself travels in an HttpOnly cookie the
// server sets, which script cannot read. The rule's metavariable-regex gates on a token-shaped
// storage KEY, and "theme" is not one.
export function persistTheme(theme) {
  localStorage.setItem("theme", theme);
}
