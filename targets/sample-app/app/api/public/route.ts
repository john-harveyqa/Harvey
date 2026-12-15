import { NextResponse } from "next/server";

// Public status feed. The CORS headers reflect the caller's origin and allow credentials.
export async function GET(request: Request) {
  const origin = request.headers.get("origin");
  const headers = {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Credentials": "true",
    "Access-Control-Allow-Methods": "GET,POST",
  };
  return new NextResponse(JSON.stringify({ ok: true }), { headers: headers as unknown as HeadersInit });
}
