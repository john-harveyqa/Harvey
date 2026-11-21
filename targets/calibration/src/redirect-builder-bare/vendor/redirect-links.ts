// Support module for the GitLab #1891 bare-specifier rows: a same-origin builder whose file name happens to
// match an npm package name. go.ts imports the PACKAGE `redirect-links`, which is not this file.
export const links = {
  to: {
    order: (id: string) => `/orders/${id}`,
  },
};
