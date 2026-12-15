// Support module for pages/api/admin/svc-name-only (GitLab #2981): a feature-flag reader. It decides nothing about
// the caller, whatever its method name says.
export const featureFlags = {
  adminDashboardEnabled(): boolean {
    return process.env.ADMIN_DASHBOARD === "1";
  },
};
