
// One outbound call per element of a request-supplied array, with no bound.
export async function POST(request: Request) {
  const { url, ids } = await request.json();

  try {
    const results = await Promise.all(ids.map((id: string) => fetch(`${url}/${id}`)));
    return Response.json(results.length);
  } catch {
    return Response.json({ error: "a call did not answer" }, { status: 502 });
  }
}
