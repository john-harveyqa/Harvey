// Support module for N-REDIRECT-BUILDER-BASEURL (GitLab #2086): a same-origin builder that routes/go.ts
// imports through the project's tsconfig `baseUrl` ("app"), as `utils/links`.
export const links = {
  to: {
    order: (id: string) => `/orders/${id}`,
  },
};
