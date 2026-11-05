// PLANTED BUG (P-REDIRECT-RESPONSE-STATUS, GitLab #1596): the Fetch-standard static
// `Response.redirect(url, status)` with a request-controlled URL and no host allowlist. Before #1596
// harvey-open-redirect read every two-argument `.redirect(...)` as Express's status-first form and
// watched the STATUS, so this was silent.
export async function POST(request: Request) {
  const { next } = await request.json();
  return Response.redirect(next, 302);
}
