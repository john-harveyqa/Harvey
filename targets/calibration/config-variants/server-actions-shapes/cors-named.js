// GitLab #1900, MR !287 fix round 2 (287-R1-1). TRUE NEGATIVE (N-SERVERACTIONS-ORIGIN-WILD-CORS-NAMED): the
// issue's own example, a CORS options object with no other key, recognised by its binding name. It is not a
// Server Actions setting.
const cors = { allowedOrigins: ["*"] };

module.exports = cors;
