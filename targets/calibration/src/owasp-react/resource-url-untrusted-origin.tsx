'use client';

// OWASP React Security CS (merged, PR #2196), XSS Prevention: "Validate URLs Before Rendering". The
// merged sheet adds that scheme validation is NOT enough for props that load or submit to a
// resource — `script src`, `iframe src`, `object data`, `form action`: an arbitrary `https:` URL
// still loads attacker-controlled code or content, or sends the form to an attacker. Here the value
// comes from the page's own query string and passes the scheme check the sheet's `safeHref` does,
// so only an origin allow-list would stop it.

const ALLOWED_SCHEMES = ["https:", "http:"];

function schemeOk(untrusted: string): string | null {
  if (!URL.canParse(untrusted, document.baseURI)) return null;
  const url = new URL(untrusted, document.baseURI);
  return ALLOWED_SCHEMES.includes(url.protocol) ? url.href : null;
}

export function WidgetFrame() {
  const widget = schemeOk(new URLSearchParams(window.location.search).get("widget") ?? "");
  return widget ? <iframe src={widget} title="widget" /> : null;
}

export function ReportForm() {
  const target = schemeOk(new URLSearchParams(window.location.search).get("submitTo") ?? "");
  return (
    <form action={target ?? undefined} method="post">
      <input name="notes" />
    </form>
  );
}
