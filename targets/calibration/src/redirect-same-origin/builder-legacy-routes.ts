// Support module for P-REDIRECT-BUILDER-MUTATED-MEMBER (GitLab #1891): the builder is declared same-origin
// and then replaced, in its own module, by one that hands its argument straight back.
export const legacyRoutes = {
  to: {
    back: (id: string) => `/back/${id}`,
  },
};

export function enableLegacyLinks() {
  legacyRoutes.to.back = (target: string) => target;
}
