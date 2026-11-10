// OWASP Next.js Security CS, "Treat Next.js Configuration as Security Code": "Do not expose `next dev`
// ... as the production service." This process manager config starts the development server, which
// enables hot reloading and development-mode error pages and is not built for hostile traffic.
module.exports = {
  apps: [
    {
      name: "web",
      script: "node_modules/next/dist/bin/next",
      args: "dev -H 0.0.0.0 -p 3000",
      env: { NODE_ENV: "production" },
    },
  ],
};
