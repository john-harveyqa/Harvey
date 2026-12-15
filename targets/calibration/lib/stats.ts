// Support module for pages/api/admin/svc-name-only (GitLab #2981): a row count, which says nothing about the caller.
export const db = { rows: [] as unknown[] };

export const Stats = {
  adminCount(source: { rows: unknown[] }): number {
    return source.rows.length;
  },
};
