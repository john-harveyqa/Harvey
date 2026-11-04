import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The beacon sub-app's middleware is the read-then-deny shape, but getToken's secret is a
// NEXT_PUBLIC_ environment value, which Next inlines into the client bundle: every visitor holds
// the key and can sign a session it accepts. It is the control N-MW-SOLE-AUTHZ-PUBLIC-SECRET
// (GitLab #1001 round 8, verifier probe S4).
export async function middleware(req: NextRequest) {
  const token = await getToken({ req, secret: process.env.NEXT_PUBLIC_AUTH_SECRET });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
