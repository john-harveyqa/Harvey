// TRUE NEGATIVE (N-LINEAR-REGEXP-TWIN, GitLab #1090): the benign twin of lib/parse.js for
// harvey-redos. The same `new RegExp(...)` construction, but each pattern is linear: a single
// character class with one quantifier, no quantified group followed by another quantifier. The
// rule's metavariable-regex matches only a nested-quantifier shape: a group that contains a
// quantifier and is itself quantified.
const SLUG = new RegExp("^[a-z0-9-]+$", "i");
const ISO_DATE = new RegExp("^\\d{4}-\\d{2}-\\d{2}$");

export function looksLikeSlug(s) {
  return SLUG.test(s);
}

export function looksLikeIsoDate(s) {
  return ISO_DATE.test(s);
}
