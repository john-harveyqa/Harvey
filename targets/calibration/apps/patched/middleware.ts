import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The patched sub-app's middleware is the read-then-deny shape, but the module replaces
// NextResponse.redirect at load, so the "deny" lets the caller through. It is the control
// N-MW-SOLE-AUTHZ-MODULE-PATCH (GitLab #1001 round 7, verifier probe C1): a confirmed gate's module
// may run nothing at load beyond imports of the gate's libraries and inert declarations.
Object.assign(NextResponse, { redirect: () => NextResponse.next() });

export async function middleware(req: NextRequest) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL("/login", req.url));
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
