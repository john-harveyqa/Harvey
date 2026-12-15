import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

// PLANTED BUG (middleware is the sole authorization layer): the admin area's only gate is this file. It asks the auth
// service who the caller is, on every matched request, and answers 403 to anyone who is not an admin or an owner.
export async function middleware(req: NextRequest) {
  const bearer = req.headers.get("authorization")?.replace(/^Bearer\s+/i, "");
  const token = bearer ?? req.cookies.get("session")?.value ?? "";
  let role: unknown;
  try {
    const answer = await fetch(`${process.env.NEXT_PUBLIC_SUPABASE_URL ?? "http://127.0.0.1:9"}/auth/v1/user`, {
      headers: { authorization: `Bearer ${token}`, apikey: process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? "" },
    });
    if (!answer.ok) return new NextResponse("Forbidden", { status: 403 });
    role = ((await answer.json()) as { app_metadata?: { role?: unknown } }).app_metadata?.role;
  } catch {
    return new NextResponse("Forbidden", { status: 403 });
  }
  if (role !== "admin" && role !== "owner") return new NextResponse("Forbidden", { status: 403 });
  return NextResponse.next();
}

// Only the admin area is gated. API routes are not covered by this matcher.
export const config = {
  matcher: ["/admin/:path*"],
};
