// Support module for pages/api/admin/svc-helper-* (GitLab #2981): a helper whose name carries no write verb and
// whose effect is a write, the shape P-SENSITIVE-ROUTE-HELPER-WRITE (GitLab #1981) is about.
const tenants = new Map<string, { seeded: boolean }>([["demo", { seeded: true }]]);

export async function resetDemoTenant(): Promise<void> {
  tenants.set("demo", { seeded: true });
}
