// Which TruffleHog detectors the FREE scan may verify (GitLab #2909, operator ruling 2026-12-13: "stop testing
// database-style credentials and report them as 'found, not tested' for free tier").
//
// TruffleHog verifies a credential by using it. For most detectors that means one call to the issuing vendor's
// own API host, fixed in the detector's source. For the detectors below it means connecting to a host taken
// from the scanned text, or opening a database session: a PostgreSQL URL in a client's code makes the
// verifier start a login against the server that URL names, which can be the client's production database
// (measured on GitHub PR 102, finding 102-S1-1). The free scan promises no contact with a client's production
// environment, so it runs these detectors with --no-verification and reports what they find as "found, not
// tested". Paid engagements keep verifying them.
//
// Each entry was classified by reading the detector's verification code in TruffleHog 3.97.0's source
// (pkg/detectors/<name>), the version src/scan/trufflehog-detectors.ts lists. The rule:
//   - connect-to-host: the verification destination is read from the scanned text and the pattern that
//     captures it does not confine it to a host the vendor owns. A pattern with an unescaped `.`, or one that
//     admits `#`, `?`, `/` or `@` before the vendor's domain, counts: the URL it builds is sent to whatever
//     host precedes those characters.
//   - database login: verification opens a database or data-warehouse session, even on a vendor-run host:
//     the ruling's "database-style credentials", whose test is a login to the client's data.
// Everything else in the list verifies against a fixed vendor host or a subdomain the pattern confines to the
// vendor's domain (`<tenant>.okta.com`, `<shop>.myshopify.com`, `*.jfrog.io`), and stays verified in the free scan.
//
// The free scan's verified pass names the vendor detectors with --include-detectors rather than excluding the
// ones below, so a detector that a newer TruffleHog adds is not run in the free scan at all until this file
// classifies it; src/scan/trufflehog-verification-policy.test.ts pins the SHA-256 of the list this classification
// was reviewed against, and fails when the generated list changes until each added detector is read and classified.
// The same test holds the two free runs to the detectors the pinned binary itself reports on a probe corpus, so a
// default detector the generated list misses fails there too (security review 108-S1-1: AWS was missed once).
// AWS and AWSSessionKey verify against the fixed https://sts.amazonaws.com (pkg/detectors/aws/access_keys,
// session_keys), so they stay verified.
//
// The values below are plain literals: the environment census evaluates a module's top-level initializers, and
// accepts data, not calls such as Object.freeze.

import { TRUFFLEHOG_DETECTOR_LIST } from "./trufflehog-detectors.js";

type UntestedKind = "database" | "message-queue" | "file-transfer" | "directory" | "url-login" | "self-hosted-service" | "address-in-credential" | "loose-vendor-pattern";

interface ConnectToHostDetector {
  kind: UntestedKind;
  reason: string;
}

export const CONNECT_TO_HOST_DETECTORS: Readonly<Record<string, Readonly<ConnectToHostDetector>>> = {
  Postgres: { kind: "database", reason: "pkg/detectors/postgres opens a PostgreSQL session (lib/pq sql.Open) to the host in the connection string; loopback hosts are skipped, any other host is dialled." },
  MongoDB: { kind: "database", reason: "pkg/detectors/mongodb calls mongo.Connect with the parsed mongodb:// or mongodb+srv:// URL, so the driver logs in to the hosts it names." },
  SQLServer: { kind: "database", reason: "pkg/detectors/sqlserver dials the Server= host of the connection string over TCP and opens an mssql session." },
  JDBC: { kind: "database", reason: "pkg/detectors/jdbc opens a MySQL, PostgreSQL or SQL Server session (sql.Open) to the host in the jdbc: URL." },
  Redis: { kind: "database", reason: "pkg/detectors/redis connects to the host of a redis:// URL (and an Azure Cache host string) and authenticates with the password found." },
  Couchbase: { kind: "database", reason: "pkg/detectors/couchbase calls gocb.Connect to the cb.<id>.cloud.couchbase.com cluster the code names and logs in: a database session." },
  PlanetScaleDb: { kind: "database", reason: "pkg/detectors/planetscaledb opens a MySQL session (sql.Open) to the aws|gcp.connect.psdb.cloud host found beside the password: a database login to the client's data." },
  Snowflake: { kind: "database", reason: "pkg/detectors/snowflake posts a login request to https://<account>.snowflakecomputing.com; the account pattern's optional `(.privatelink)` group has an unescaped dot, so a `#` or `/` there moves the request to the host before it." },
  AzureCosmosDBKeyIdentifiable: { kind: "database", reason: "pkg/detectors/azure_cosmosdb lists the databases (GET /dbs, /Tables) of the account URL found beside the key: a database-account login." },
  RabbitMQ: { kind: "message-queue", reason: "pkg/detectors/rabbitmq calls amqp.DialConfig on the amqp:// URL found, a broker login to the host it names." },
  FTP: { kind: "file-transfer", reason: "pkg/detectors/ftp dials the host of the ftp:// URL (port 21 by default) and logs in with the user and password in it." },
  LDAP: { kind: "directory", reason: "pkg/detectors/ldap calls ldap.DialURL on the ldap:// or ldaps:// URI found and binds with the user and password found." },
  URI: { kind: "url-login", reason: "pkg/detectors/uri requests the http(s) URL found, with its embedded user and password, at whatever host it names." },
  Docker: { kind: "self-hosted-service", reason: "pkg/detectors/docker requests https://<registry>/v2/ for every registry named in a Docker auths config, then the realm that registry's challenge names." },
  BitbucketDataCenter: { kind: "self-hosted-service", reason: "pkg/detectors/atlassiandatacenter/bitbucketdatacenter verifies against any base URL its URL pattern finds in the text (Data Center is self-hosted)." },
  ConfluenceDataCenter: { kind: "self-hosted-service", reason: "pkg/detectors/atlassiandatacenter/confluencedatacenter verifies against any base URL its URL pattern finds in the text (Data Center is self-hosted)." },
  JiraDataCenterPAT: { kind: "self-hosted-service", reason: "pkg/detectors/atlassiandatacenter/jiradatacenterpat verifies against any base URL its URL pattern finds in the text (Data Center is self-hosted)." },
  JiraToken: { kind: "self-hosted-service", reason: "pkg/detectors/jiratoken (v1, v2): the domain pattern accepts any dotted host name, and VerificationHosts sends https://<host>/gateway/api/graphql to every one found." },
  HashiCorpVaultAuth: { kind: "self-hosted-service", reason: "pkg/detectors/hashicorpvaultauth: the vault URL pattern `[^\\s/]*\\.hashicorp\\.cloud` admits `#` and `?`, so the request goes to whatever host precedes them." },
  HashiCorpVaultBatchToken: { kind: "self-hosted-service", reason: "pkg/detectors/hashicorpvault/hashicorpvaultbatchtoken uses the same vault URL pattern, which admits `#` and `?` before the vendor domain." },
  HashiCorpVaultToken: { kind: "self-hosted-service", reason: "pkg/detectors/hashicorpvault/hashicorpvaulttoken uses the same vault URL pattern, which admits `#` and `?` before the vendor domain." },
  Portainer: { kind: "self-hosted-service", reason: "pkg/detectors/portainer requests /api/endpoints on any http(s) URL found after the portainer keyword (Portainer is self-hosted)." },
  PortainerToken: { kind: "self-hosted-service", reason: "pkg/detectors/portainertoken requests any http(s) URL found after the portainer keyword (Portainer is self-hosted)." },
  Metabase: { kind: "self-hosted-service", reason: "pkg/detectors/metabase requests any http(s) base URL found after the metabase keyword (Metabase is usually self-hosted)." },
  JWT: { kind: "address-in-credential", reason: "pkg/detectors/jwt fetches <iss>/.well-known/openid-configuration and the JWKS it names, where iss is read from the token itself." },
  GCP: { kind: "address-in-credential", reason: "pkg/detectors/gcp fetches client_x509_cert_url from the service-account JSON, and golang.org/x/oauth2/google (v0.34.0) posts to its token_uri." },
  GCPApplicationDefaultCredentials: { kind: "address-in-credential", reason: "pkg/detectors/gcpapplicationdefaultcredentials passes the JSON to google.CredentialsFromJSON, which (golang.org/x/oauth2 v0.34.0) refreshes at the token_uri the JSON names." },
  AzureBatch: { kind: "loose-vendor-pattern", reason: "pkg/detectors/azure_batch: the URL pattern `https://(.{1,50})\\.(.{1,50})\\.batch\\.azure\\.com` admits any characters, so the request can go to any host." },
  Auth0oauth: { kind: "loose-vendor-pattern", reason: "pkg/detectors/auth0oauth: the domain pattern `[a-zA-Z0-9][a-zA-Z0-9._-]*auth0\\.com` needs no dot before auth0.com, so it matches hosts outside Auth0's domain." },
  Repairshopr: { kind: "loose-vendor-pattern", reason: "pkg/detectors/repairshopr: the subdomain capture admits `#`, `!` and `$`, so https://<capture>.repairshopr.com can name another host." },
  Sugester: { kind: "loose-vendor-pattern", reason: "pkg/detectors/sugester: the subdomain capture admits `#`, `%` and `!`, so https://<capture>.sugester.com can name another host." },
  Vouchery: { kind: "loose-vendor-pattern", reason: "pkg/detectors/vouchery: the subdomain capture admits any non-space character (\\S), so https://<capture>.vouchery.io can name another host." },
  MattermostPersonalToken: { kind: "loose-vendor-pattern", reason: "pkg/detectors/mattermostpersonaltoken: the server pattern `...{1,}.cloud.mattermost.com` has unescaped dots, so the request can go to another host." },
  Mite: { kind: "loose-vendor-pattern", reason: "pkg/detectors/mite: the URL pattern `[0-9a-z-]{1,}.mite.yo.lk` has unescaped dots, so the request can go to another host." },
  SauceLabs: { kind: "loose-vendor-pattern", reason: "pkg/detectors/saucelabs: the base URL pattern `...-[0-9].saucelabs\\.com` has an unescaped dot, so the request can go to another host." },
  RingCentral: { kind: "loose-vendor-pattern", reason: "pkg/detectors/ringcentral sends the https://www.<x>.com URL found as the OAuth redirect_uri with a client that follows redirects, so the vendor's answer can send the request on to that host." },
};

// GitLab#3519 (operator ruling 2026-12-25): the detectors whose live test is itself checked with a made-up credential
// before a run trusts it (checkCredentialTesting, src/scan/secrets.ts), each with the shape of the value generated. They
// are the two whose test was measured accepting made-up strings: a cloud session's proxy attaches its own credential to
// requests to gitlab.com and api.github.com (MEASURED 2026-12-25). In the same measurement the NpmToken and
// Anthropic tests refused theirs. A detector not listed here is disclosed as not checked.
export const CANARY_CREDENTIALS: Readonly<Record<string, { readonly prefix: string; readonly length: number }>> = {
  Github: { prefix: "ghp_", length: 36 },
  Gitlab: { prefix: "glpat-", length: 20 },
};

const KIND_LABELS: Readonly<Record<UntestedKind, string>> = {
  "database": "database connection strings and logins",
  "message-queue": "message-queue (AMQP) logins",
  "file-transfer": "FTP logins",
  "directory": "LDAP directory logins",
  "url-login": "web addresses that carry a username and password",
  "self-hosted-service": "tokens for a server whose address your code names (self-hosted Atlassian, Vault, Portainer, Metabase, container registries)",
  "address-in-credential": "credentials whose test fetches an address written inside them (JSON Web Tokens, Google Cloud credential files)",
  "loose-vendor-pattern": "vendor keys whose address pattern also accepts a host outside the vendor's domain",
};

/** The detectors the free scan runs only with --no-verification, sorted. */
export function connectToHostDetectors(): string[] {
  return Object.keys(CONNECT_TO_HOST_DETECTORS).sort();
}

/** The detectors the free scan verifies: every listed type the policy does not hold back, sorted. */
export function vendorVerifiedDetectors(): string[] {
  return TRUFFLEHOG_DETECTOR_LIST.detectorTypes.filter((type) => !Object.hasOwn(CONNECT_TO_HOST_DETECTORS, type));
}

/**
 * What the free scan does with credentials, for any text that describes it to a client (the site's
 * production-contact wording, GitLab #2909). Derived from the same policy the free scan's TruffleHog
 * argv is built from, so the description and the argv stay in step. The free scan's own scope row
 * (SEC-SCOPE-00, src/scan/secrets.ts) names the untested kinds from it too.
 */
export function freeScanCredentialTesting(): FreeScanCredentialTesting {
  return {
    trufflehogVersion: TRUFFLEHOG_DETECTOR_LIST.trufflehogVersion,
    tested: "API keys and tokens, tested against the service that issued them, once you agree to credential testing",
    testedDetectorCount: vendorVerifiedDetectors().length,
    reportedFoundNotTested: (Object.keys(KIND_LABELS) as UntestedKind[]).map((kind) => ({
      kind,
      label: KIND_LABELS[kind],
      detectors: connectToHostDetectors().filter((name) => CONNECT_TO_HOST_DETECTORS[name]!.kind === kind),
    })),
    paidEngagements: "once you agree to credential testing, test every credential found, including these, which means connecting to the host the code names",
  };
}

interface FreeScanCredentialTesting {
  readonly trufflehogVersion: string;
  readonly tested: string;
  readonly testedDetectorCount: number;
  readonly reportedFoundNotTested: readonly { readonly kind: UntestedKind; readonly label: string; readonly detectors: readonly string[] }[];
  readonly paidEngagements: string;
}
