import { NextResponse } from "next/server";

// PLANTED BUG (P-REDIRECT-NEXTRESPONSE-STATUS, GitLab #1596): `NextResponse.redirect(url, status)` with
// a request-controlled URL. The rule's NextResponse arm matched only the one-argument call, and the
// Express status-first arm bound the 307 as the URL, so a tainted first argument went unreported.
export async function POST(request: Request) {
  const { next } = await request.json();
  return NextResponse.redirect(next, 307);
}
