import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The prefetch sub-app's middleware is the read-then-deny shape, but its matcher carries the
// prefetch exemption from Next's own docs: Next skips the middleware for any request that sends
// `next-router-prefetch`, and any caller can send it. It is the control
// N-MW-SOLE-AUTHZ-PREFETCH-EXEMPT (GitLab #1001 round 7, verifier probe D1, confirmed on a
// next@16.2.10 server): a `has` or `missing` condition makes the route unresolved, never covered.
export async function middleware(req: NextRequest) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}

export const config = {
  matcher: [{ source: "/reports/:path*", missing: [{ type: "header", key: "next-router-prefetch" }] }],
};
