import "server-only";
import jwt from "jsonwebtoken";
import { NextResponse, type NextRequest } from "next/server";

// The bypass sub-app's middleware is a real gate (it verifies the session token's signature and
// returns 401 to anyone without one), but this app pins next 15.1.0 in its own package.json, and
// CVE-2025-29927 let a request carrying `x-middleware-subrequest` skip middleware entirely on every
// Next before 15.2.3. The middleware is therefore not provably the layer it looks like, so the page
// it fronts must not be claimed as middleware-sole authz on a Next that does not carry the fix: it is
// the control N-MW-SOLE-AUTHZ-CVE-2025-29927 (GitLab #1712, from GitLab #1001 round 9).
export function middleware(req: NextRequest) {
  const token = req.cookies.get("bypass_session")?.value ?? "";
  try {
    jwt.verify(token, process.env.JWT_SECRET!, { algorithms: ["HS256"] });
  } catch {
    return new NextResponse("Unauthorized", { status: 401 });
  }
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
