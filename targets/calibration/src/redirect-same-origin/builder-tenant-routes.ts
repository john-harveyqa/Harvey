// Support module for P-REDIRECT-BUILDER-MUTATED-HEAD (GitLab #1891): the builder's head is read through a
// module object whose member is replaced after its declaration, so `/orders` is only the initial value.
export const tenant = { base: "/orders" };

export const tenantRoutes = {
  to: {
    order: (id: string) => `${tenant.base}/${id}`,
  },
};

export function useTenantBase(base: string) {
  tenant.base = base;
}
