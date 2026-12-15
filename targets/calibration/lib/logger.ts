// Support module for pages/api/admin/svc-verb-only (GitLab #2981): a logger whose method name reads like an auth
// check but only writes a log line, so it throws for no caller.
export const logger = {
  async requireAdmin(req: { url?: string }): Promise<void> {
    console.info("admin route reached", req.url);
  },
};
