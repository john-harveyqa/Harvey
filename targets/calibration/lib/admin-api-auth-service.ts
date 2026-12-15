// Support module for the svc-* admin route fixtures (GitLab #2981): the Langfuse AdminApiAuthService shape,
// a service object whose guard answers false for a caller without the admin key. The module's path names
// authentication, which is what leftover-auth's service-guard check reads (src/scan/leftover-auth.ts).
type AdminRequest = { headers?: Record<string, string | string[] | undefined> };
type AdminResponse = { status(code: number): { json(body: unknown): void } };

const headerValue = (req: AdminRequest): string | undefined => {
  const value = req.headers?.authorization;
  return Array.isArray(value) ? value[0] : value;
};

// Tokens are registered at start-up by the host app; none is read from the environment or written in source.
const adminTokens = new Set<string>();

export class AdminApiAuthService {
  static registerAdminToken(token: string): void {
    adminTokens.add(`Bearer ${token}`);
  }

  static handleAdminAuth(req: AdminRequest, res?: AdminResponse): boolean {
    const presented = headerValue(req);
    const ok = presented !== undefined && adminTokens.has(presented);
    if (!ok) res?.status(401).json({ error: "Unauthorized" });
    return ok;
  }

  static async assertAdmin(req: AdminRequest): Promise<void> {
    if (!AdminApiAuthService.handleAdminAuth(req)) throw new Error("Unauthorized");
  }
}
