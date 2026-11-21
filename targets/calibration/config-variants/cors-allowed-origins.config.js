// GitLab #1900. A CORS options object that happens to use the property name allowedOrigins. It is not a
// Next.js Server Actions setting, so harvey-serveractions-origin-wild (scoped to the value of serverActions)
// must not read it.
//
// TRUE NEGATIVE (N-SERVERACTIONS-ORIGIN-WILD-CORS-OBJECT): allowedOrigins ['*'] outside serverActions.
const corsOptions = { allowedOrigins: ["*"], allowCredentials: false };

module.exports = corsOptions;
