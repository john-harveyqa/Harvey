// Support module for P-REDIRECT-PATH-BUILDER-TAINTED-HEAD (GitLab #1588): a `path.to.*` builder shaped
// like carbon's, except that `returnTo` puts its argument FIRST. Read from another file, a builder's
// name says nothing about which of these two it is.
export const path = {
  to: {
    stockTransfer: (id: string) => `/x/stock-transfer/${id}`,
    returnTo: (target: string) => `${target}?from=checkout`,
  },
};
