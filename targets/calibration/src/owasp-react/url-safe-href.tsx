// TRUE NEGATIVE — the merged sheet's own safe navigation example, reproduced as written: the URL is
// normalized by `new URL`, checked against a scheme allow-list, and the NORMALIZED href is what is
// rendered, so the value checked is the value rendered. The value arrives as a component prop, so
// the unsafe twin (`<a href={untrustedUrl}>`) is not statically distinguishable from a trusted
// prop and is deliberately not planted as a positive here.

const ALLOWED_SCHEMES = ["https:", "http:"]; // add "mailto:" or "tel:" only if required

// Returns a normalized absolute URL for navigation targets (href), or null if the scheme is not allowed.
function safeHref(untrustedUrl: string, base: string) {
  if (!URL.canParse(untrustedUrl, base)) return null;
  const url = new URL(untrustedUrl, base);
  return ALLOWED_SCHEMES.includes(url.protocol) ? url.href : null;
}

export function SafeLink({ untrustedUrl, label }: { untrustedUrl: string; label: string }) {
  const href = safeHref(untrustedUrl, "https://app.example.com/");
  return href ? <a href={href}>{label}</a> : <span>{label}</span>;
}
