import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The forge sub-app's middleware is the read-then-deny shape, but it gives getToken its own
// `decode`, which accepts any cookie without checking a signature. It is the control
// N-MW-SOLE-AUTHZ-FORGEABLE-DECODE and the disclosure row P-MW-SOLE-AUTHZ-FORGEABLE-DISCLOSED
// (GitLab #1001 round 7, verifier probe B1): getToken counts only as `getToken({ req })`, and the
// disclosure names the forgeable reason.
export async function middleware(req: NextRequest) {
  const token = await getToken({ req, decode: async ({ token }) => (token ? { sub: "user" } : null) });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
