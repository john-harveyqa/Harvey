// PLANTED BUG (P-FORMDATA-WHOLE-FROMENTRIES, GitLab #1589): the whole request FormData flattened with
// Object.fromEntries, and one of its fields fetched server-side. Before #1589 only `.get()`/`.getAll()`
// read straight off the request FormData was a source, so the flattened object was invisible.
export async function POST(request: Request) {
  const formData = await request.formData();
  const fields = Object.fromEntries(formData);
  const res = await fetch(String(fields.webhookUrl), { method: "POST" });
  return new Response(await res.text());
}
