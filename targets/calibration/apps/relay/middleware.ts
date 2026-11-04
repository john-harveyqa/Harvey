import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The relay sub-app's middleware is the read-then-deny shape, but its 401 carries an
// `x-middleware-next` header, which tells Next to continue to the route anyway. It is the control
// N-MW-SOLE-AUTHZ-DENY-PASSTHROUGH (GitLab #1001 round 7, verifier probes A7, B9, B10): a deny's
// init may carry only a literal status, statusText and plain headers, never an x-middleware-* one.
export async function middleware(req: NextRequest) {
  const token = await getToken({ req });
  if (!token) return new NextResponse("Unauthorized", { status: 401, headers: { "x-middleware-next": "1" } });
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
