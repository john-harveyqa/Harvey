// GitLab #1900. The Server Actions options are built as a module object first and assigned to
// experimental.serverActions afterwards. Named off the `next.config.*` pattern, as insecure.config.js is.
//
// PLANTED BUG (P-SERVERACTIONS-ORIGIN-WILD-ASSIGNED): allowedOrigins ['*'] disables the Server Actions
// origin allowlist (CSRF). The serverActions scope added for GitLab #1900 must still read an object that
// reaches serverActions through a binding in the same file.
const serverActions = {
  bodySizeLimit: "2mb",
  allowedOrigins: ["app.example.com", "*"],
};

module.exports = {
  experimental: {
    serverActions: serverActions,
  },
};
