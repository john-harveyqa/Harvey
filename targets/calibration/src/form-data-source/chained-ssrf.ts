// PLANTED BUG (P-FORMDATA-CHAINED-SSRF, GitLab #1093): the form field is read straight off the awaited
// request.formData() call, never bound to a name, and the server fetches it.
export async function POST(request: Request) {
  const target = (await request.formData()).get("webhookUrl") as string;
  const res = await fetch(target, { method: "POST" });
  return new Response(await res.text());
}
