// GitLab #1900, MR !287 fix round 2 (287-R1-1). TRUE NEGATIVE (N-SERVERACTIONS-ORIGIN-WILD-CORS-CALL): CORS
// options passed straight to a CORS middleware factory. They are not a Server Actions setting.
export function corsMiddleware(createCorsHandler) {
  return createCorsHandler({ allowedOrigins: ["*"] });
}
