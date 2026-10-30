'use client';

// PLANTED BUG (P-OWASP-REACT-RESOURCE-URL-PASSTHROUGH, GitLab #1514): an "allow-list" that is a
// pass-through. It parses the URL and runs the origin membership test, but returns the URL whether
// or not the test passed, so the iframe still loads whatever the query string names. The remedy's
// shape with none of its effect must be reported, not cleared by the look of it.

const ALLOWED_ORIGINS = new Set(["https://widgets.example.com"]);

function allowedOrigin(untrusted: string): string | null {
  if (!URL.canParse(untrusted)) return null;
  const url = new URL(untrusted);
  ALLOWED_ORIGINS.has(url.origin);
  return url.href;
}

export function WidgetFramePassThrough() {
  const widget = allowedOrigin(new URLSearchParams(window.location.search).get("widget") ?? "");
  return widget ? <iframe src={widget} title="widget" /> : null;
}
