import "server-only";
import jwt from "jsonwebtoken";
import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

// Not a second Next.js middleware (the framework loads middleware.ts only): a scan fixture whose name
// derives from middleware.ts so the pairing gate reads it as that file's benign twin (GitLab #1090).
//
// TRUE NEGATIVE (N-MIDDLEWARE-VERIFY-ALLOWLIST-TWIN): the benign twin of middleware.ts for
// harvey-jwt-decode-noverify and harvey-cors-reflected-origin. The role claim comes from
// jwt.verify() with an explicit algorithms allowlist, never jwt.decode(); and the CORS origin is
// echoed only after it is found in a fixed allowlist, so the Allow-Origin value is a checked
// variable rather than the request's Origin header verbatim. Both rules key on the unguarded shape.
const ALLOWED_ORIGINS = new Set(["https://app.example.com", "https://admin.example.com"]);

export function middleware(req: NextRequest) {
  const token = req.headers.get("authorization")?.replace("Bearer ", "");
  let claims: { role?: string } | null = null;
  try {
    claims = jwt.verify(token ?? "", process.env.JWT_SECRET!, { algorithms: ["HS256"] }) as { role?: string };
  } catch {
    claims = null;
  }
  if (claims?.role !== "admin") return NextResponse.next();

  const res = NextResponse.next();
  const origin = req.headers.get("origin");
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.headers.set("Access-Control-Allow-Origin", origin);
    res.headers.set("Access-Control-Allow-Credentials", "true");
  }
  return res;
}
