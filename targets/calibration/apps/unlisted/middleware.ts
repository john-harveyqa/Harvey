import "server-only";
import { NextResponse, type NextRequest } from "next/server";
import { jwtVerify } from "jose";

// The unlisted sub-app's middleware is the verify-or-deny shape, but no package.json at or above
// it lists jose (this sub-app has none, and the calibration root's does not), so the import may
// resolve to a hoisted transitive copy or nothing at all. It is the control
// N-MW-SOLE-AUTHZ-UNLISTED-LIBRARY (GitLab #1001 round 10, operator ruling 2026-11-03).
export async function middleware(req: NextRequest) {
  const token = req.cookies.get("session")?.value ?? "";
  try {
    await jwtVerify(token, new TextEncoder().encode(process.env.JWT_SECRET));
  } catch {
    return new NextResponse("Unauthorized", { status: 401 });
  }
  return NextResponse.next();
}

export const config = {
  matcher: ["/reports/:path*"],
};
