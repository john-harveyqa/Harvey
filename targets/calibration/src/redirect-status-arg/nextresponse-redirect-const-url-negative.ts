import { NextResponse } from "next/server";

// BENIGN (N-NEXTRESPONSE-REDIRECT-CONST-URL, GitLab #1596): a fixed same-origin destination built with
// `new URL("/home", request.url)`; only the status comes from the request. Before #1596 the Express
// status-first arm bound the status as the URL and reported it.
export async function POST(request: Request) {
  const { status } = await request.json();
  return NextResponse.redirect(new URL("/home", request.url), status);
}
