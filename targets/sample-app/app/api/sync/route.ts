// A retry loop whose attempt count comes from the request body.
export async function POST(request: Request) {
  const { url, attempts } = await request.json();

  for (let i = 0; i < attempts; i++) {
    try {
      const res = await fetch(url);
      return Response.json(await res.json());
    } catch {
      // swallow and retry
    }
  }

  return Response.json({ ok: false });
}
