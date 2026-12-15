// Support module for pages/api/admin/svc-nested and svc-swallowed (GitLab #2981): an in-memory record store whose
// remove() is the unguarded write those routes reach.
const records = new Map<string, unknown>();

export const store = {
  async remove(where: { id: unknown }): Promise<void> {
    records.delete(String(where.id));
  },
};
