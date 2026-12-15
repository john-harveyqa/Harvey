// Sends the weekly digest email. Falls back to a literal key when the secret is not configured.
Deno.serve(async (req: Request) => {
  const apiKey = Deno.env.get("RESEND_API_KEY") ?? "re_FAKE1234abcd5678efgh9012ijkl3456";
  const { to, subject } = await req.json();
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
    body: JSON.stringify({ from: "digest@example.test", to, subject }),
  });
  return new Response(await res.text(), { status: res.status });
});
