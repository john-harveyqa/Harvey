// Support module for the GitLab #1891 alias-scope rows: the `shop` project's `~/utils/path`, shaped like
// carbon's apps/erp/app/utils/path.ts. Its builder is same-origin. The `admin` project imports a module
// through the same alias, but admin's own `~/utils/path` is not in the scan, so this file is not the one it
// reaches.
export const path = {
  to: {
    order: (id: string) => `/orders/${id}`,
  },
};
