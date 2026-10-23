'use client';

// TRUE NEGATIVE for the resource-URL rule — the merged sheet's remedy: the same query-string value,
// but the destination is checked against an allow-list of expected ORIGINS, not just a scheme. Its
// own file so it cannot satisfy the positive's relevance check.

const ALLOWED_ORIGINS = new Set(["https://widgets.example.com", "https://reports.example.com"]);

function allowedOrigin(untrusted: string): string | null {
  if (!URL.canParse(untrusted)) return null;
  const url = new URL(untrusted);
  return ALLOWED_ORIGINS.has(url.origin) ? url.href : null;
}

export function WidgetFrameAllowlisted() {
  const widget = allowedOrigin(new URLSearchParams(window.location.search).get("widget") ?? "");
  return widget ? <iframe src={widget} title="widget" /> : null;
}
