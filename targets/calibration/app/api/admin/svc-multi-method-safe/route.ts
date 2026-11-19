import { AdminApiAuthService } from "../../../../lib/admin-api-auth-service";
import { queue } from "../../../../lib/queue";

// TRUE NEGATIVE (N-SENSITIVE-ROUTE-MULTI-METHOD-GUARDED, GitLab #1805): the twin of
// svc-multi-method/route.ts with a guard on BOTH exported methods, each imported from the auth
// service module and each taking the handler's own request, before any work.
export async function GET(request: Request) {
  if (!AdminApiAuthService.handleAdminAuth(request)) return new Response(null, { status: 401 });
  return Response.json({ users: [] });
}

export async function POST(request: Request) {
  if (!AdminApiAuthService.handleAdminAuth(request)) return new Response(null, { status: 401 });
  const { id } = await request.json();
  await queue.enqueue({ job: "purge-user", id });
  return Response.json({ deleted: id });
}
