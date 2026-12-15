// Support module for pages/api/xss-template-literal-safe (GitLab #2981): the HTML escaper N-XSS-TEMPLATE-ESCAPED
// relies on.
export function escapeHtml(value: unknown): string {
  return String(value ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}
