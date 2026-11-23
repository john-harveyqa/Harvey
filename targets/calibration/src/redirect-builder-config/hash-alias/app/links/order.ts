// Support module for N-REDIRECT-BUILDER-HASH-ALIAS (GitLab #2086): a same-origin builder that routes/go.ts
// imports through the project's `#links/*` path alias.
export const orderLinks = {
  to: {
    order: (id: string) => `/orders/${id}`,
  },
};
