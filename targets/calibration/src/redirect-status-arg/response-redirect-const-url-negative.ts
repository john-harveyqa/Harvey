// BENIGN (N-REDIRECT-RESPONSE-CONST-URL, GitLab #1596): the destination is a constant; only the STATUS
// comes from the request. A status cannot move the user off-site. Before #1596 the Express
// status-first arm bound this second argument as the URL and reported it.
export async function POST(request: Request) {
  const { status } = await request.json();
  return Response.redirect("https://app.example.com/home", Number(status) === 301 ? 301 : 302);
}

export async function PUT(request: Request) {
  const { status } = await request.json();
  return Response.redirect("https://app.example.com/home", status);
}
