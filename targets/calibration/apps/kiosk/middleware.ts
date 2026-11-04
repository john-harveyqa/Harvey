import { NextResponse, type NextRequest } from "next/server";
import { getToken } from "next-auth/jwt";

// The kiosk sub-app's middleware has the read-then-deny SHAPE (a next-auth token read immediately
// followed by `if (!token) return …`), but its "deny" is a local function merely NAMED unauthorized
// that logs and lets the request through. It is the control N-MW-SOLE-AUTHZ-DENY-BY-NAME (GitLab
// #1001) relies on: a deny is recognized by structure (a redirect or a 401/403 response),
// never by a function's name, so this middleware must not count as a gate.
function unauthorized(req: NextRequest) {
  console.warn("kiosk request without a session", req.nextUrl.pathname);
  return NextResponse.next();
}

export async function middleware(req: NextRequest) {
  const token = await getToken({ req });
  if (!token) return unauthorized(req);
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
