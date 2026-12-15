// Support module for pages/api/admin/svc-verb-only (GitLab #2981): a seeding helper whose name reads like an admin
// check; it creates a row and answers nobody.
export const db = { admins: new Set<string>() };

export const Seed = {
  async ensureAdminExists(target: { admins: Set<string> }): Promise<void> {
    target.admins.add("seed-admin");
  },
};
