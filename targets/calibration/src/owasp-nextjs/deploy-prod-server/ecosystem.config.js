// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": the benign twin of
// ../deploy-dev-server/ecosystem.config.js. The process manager starts the optimized production
// server (`next start`, after a `next build` in the deploy step).
module.exports = {
  apps: [
    {
      name: "web",
      script: "node_modules/next/dist/bin/next",
      args: "start -H 0.0.0.0 -p 3000",
      env: { NODE_ENV: "production" },
    },
  ],
};
