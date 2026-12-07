import type { Severity } from "./scanner";

export type Rule = {
  title: string;
  severity: Severity;
  pattern: RegExp;
  remediation: string;
  applies?: RegExp;
  group?: string;
};

type Check = [title: string, severity: Severity, pattern: RegExp, remediation: string];

const js = /\.[cm]?[jt]sx?$/i;
const python = /\.py$/i;
const web = /\.(?:html?|[cm]?[jt]sx?)$/i;
const yaml = /\.ya?ml$/i;
const docker = /(?:^|\/)Dockerfile(?:\.[^/]+)?$|\.Dockerfile$/i;
const terraform = /\.tf(?:vars)?$/i;
const actions = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;
const config = /\.(?:conf|ini|json|ya?ml|toml|properties|sh)$|(?:^|\/)(?:\.npmrc|\.gitconfig)$|(?:^|\/)\.env(?:\.[^/]+)?$/i;

function category(group: string, applies: RegExp | undefined, checks: Check[]): Rule[] {
  return checks.map(([title, severity, pattern, remediation]) => ({ group, applies, title, severity, pattern, remediation }));
}

export const additionalRules = [
  ...category("Secrets", undefined, [
    ["AWS access key identifier", "medium", /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/, "Check whether this identifier is paired with a stored secret. Rotate exposed credentials and use short-lived role credentials."],
    ["Stripe live secret key", "high", /\bsk_live_[A-Za-z0-9]{16,}\b/, "Rotate the live key and retrieve its replacement from a secret manager at runtime."],
    ["SendGrid API key", "high", /\bSG\.[\w-]{22}\.[\w-]{43}\b/, "Rotate the API key, review account activity, and scope the replacement to required permissions."],
    ["Database URL with embedded credentials", "high", /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s:@/]+:[^\s@/]+@/i, "Inject database credentials at runtime and rotate credentials that were committed or shared."],
    ["npm access token", "high", /\bnpm_[A-Za-z0-9]{36}\b/, "Revoke the token and use short-lived publishing credentials with narrow permissions."],
  ]),
  ...category("JavaScript and TypeScript", js, [
    ["Potential process execution through execSync", "medium", /\bexecSync\s*\(/, "Check command construction and use execFile with a fixed executable and separate arguments."],
    ["Child process shell enabled", "medium", /\bshell\s*:\s*true\b/, "Disable shell interpretation and validate arguments passed to child processes."],
    ["DOM document.write", "medium", /\bdocument\.write(?:ln)?\s*\(/, "Create DOM elements and assign text content through safe APIs."],
    ["Raw HTML via insertAdjacentHTML", "medium", /\.insertAdjacentHTML\s*\(/, "Use DOM nodes or sanitize rich HTML before insertion."],
    ["Unrestricted postMessage target", "medium", /\.postMessage\s*\([^,\n]+,\s*["']\*["']/, "Specify the recipient's exact origin and validate origins when handling messages."],
    ["Node weak hash algorithm", "medium", /\bcreateHash\s*\(\s*["'](?:md5|sha1)["']/i, "Use SHA-256 or a stronger algorithm for security-sensitive integrity checks."],
    ["Possible sensitive data in localStorage", "medium", /\blocalStorage\.setItem\s*\(\s*["'][\w-]*(?:token|password|secret)[\w-]*["']/i, "Keep session credentials in appropriately scoped HttpOnly cookies or server-side storage."],
    ["Helmet content security policy disabled", "medium", /\bcontentSecurityPolicy\s*:\s*false\b/, "Configure a Content Security Policy for the actual resource origins the application needs."],
    ["Express proxy trust unrestricted", "medium", /\.set\s*\(\s*["']trust proxy["']\s*,\s*true\s*\)/, "Configure trusted proxy addresses or a fixed hop count that matches the deployment."],
    ["Next.js production browser source maps enabled", "review", /\bproductionBrowserSourceMaps\s*:\s*true\b/, "Review public source map exposure and publish maps to a private error-reporting service when needed."],
  ]),
  ...category("Python", python, [
    ["Unsafe pickle deserialization", "medium", /\b(?:pickle|cPickle)\.loads?\s*\(/, "Use a data-only format when reading content from outside the trust boundary."],
    ["Unsafe YAML loading", "medium", /\byaml\.unsafe_load(?:_all)?\s*\(|\bLoader\s*=\s*yaml\.(?:UnsafeLoader|Loader)\b/, "Load untrusted YAML with safe_load and validate its structure."],
    ["SQL string interpolation with an f-string", "medium", /\.executemany?\s*\(\s*f["']|\.execute\s*\(\s*f["']/, "Pass values as bound parameters and allowlist any SQL identifiers chosen dynamically."],
    ["Django CSRF exemption", "medium", /@(?:[\w.]+\.)?csrf_exempt\b/, "Review the route's authentication and re-enable CSRF protection for cookie-authenticated requests."],
    ["Django session cookie Secure disabled", "medium", /\bSESSION_COOKIE_SECURE\s*=\s*False\b/, "Enable Secure for production session cookies served over HTTPS."],
    ["Django session cookie HttpOnly disabled", "medium", /\bSESSION_COOKIE_HTTPONLY\s*=\s*False\b/, "Enable HttpOnly on session cookies unless a documented deployment requirement requires otherwise."],
    ["Django wildcard allowed host", "medium", /\bALLOWED_HOSTS\s*=\s*\[[^\]]*["']\*["']/, "List the allowed production hostnames and verify proxy host handling."],
    ["Python weak hash algorithm", "medium", /\bhashlib\.(?:md5|sha1)\s*\(/, "Use SHA-256 or stronger for security-sensitive integrity and a password KDF for password storage."],
    ["Unrestricted archive extraction", "medium", /\.extractall\s*\(/, "Verify archive entries and use a safe extraction filter for archives that cross a trust boundary."],
    ["Python process execution via os.system", "medium", /\bos\.system\s*\(/, "Use subprocess with an argument list and disabled shell execution."],
    ["JWT signature verification disabled", "high", /["']verify_signature["']\s*:\s*False\b/, "Verify JWT signatures with a trusted key and an explicit set of accepted algorithms."],
  ]),
  ...category("Browser security", web, [
    ["HTTP resource embedded in markup", "medium", /\b(?:src|action)\s*=\s*["']http:\/\//i, "Use HTTPS for resources and form actions."],
    ["Permissive CSP unsafe-eval", "medium", /["']unsafe-eval["']/i, "Remove unsafe-eval and replace the runtime code generation that needs it."],
    ["Permissive CSP unsafe-inline", "medium", /["']unsafe-inline["']/i, "Use external scripts, CSP nonces, or hashes to authorize the scripts you control."],
    ["Iframe sandbox grants script and same-origin privileges", "medium", /\bsandbox\s*=\s*["'](?=[^"']*\ballow-scripts\b)(?=[^"']*\ballow-same-origin\b)[^"']+["']/i, "Review the iframe origin and grant only the sandbox capabilities it requires."],
  ]),
  ...category("Dockerfiles", docker, [
    ["Unpinned latest base image tag", "review", /^\s*FROM\s+\S+:latest(?:\s|$)/i, "Pin the base image to an immutable digest and update it through reviewed changes."],
    ["Dockerfile explicitly selects root", "medium", /^\s*USER\s+(?:root|0)(?::\S+)?\s*$/i, "Run the final application stage as a non-root user where possible."],
    ["Remote ADD in Dockerfile", "medium", /^\s*ADD\s+https?:\/\//i, "Fetch artifacts from trusted origins and verify their expected digest before including them."],
    ["Docker build argument may hold a credential", "medium", /^\s*ARG\s+[\w-]*(?:TOKEN|PASSWORD|SECRET|API_KEY)\b/i, "Use BuildKit secret mounts so credentials stay out of image history and provenance."],
  ]),
  ...category("Deployment YAML", yaml, [
    ["Privileged container enabled", "high", /^\s*privileged\s*:\s*true\b/i, "Remove privileged mode and grant only the capabilities the container needs."],
    ["Container shares host network", "medium", /^\s*(?:hostNetwork\s*:\s*true|network_mode\s*:\s*["']?host\b)/i, "Use isolated networking and expose only required services."],
    ["Container shares host process namespace", "high", /^\s*(?:hostPID\s*:\s*true|pid\s*:\s*["']?host\b)/i, "Use a private PID namespace to isolate container processes."],
    ["Docker socket mounted into container", "high", /\/var\/run\/docker\.sock\b/, "Remove direct Docker socket access and use a narrowly scoped build or deployment service."],
    ["Container explicitly allows privilege escalation", "medium", /^\s*allowPrivilegeEscalation\s*:\s*true\b/i, "Set allowPrivilegeEscalation to false unless the workload has a reviewed requirement."],
    ["Kubernetes hostPath volume", "medium", /^\s*hostPath\s*:/, "Prefer a managed volume and restrict any necessary host mounts to narrow, read-only paths."],
  ]),
  ...category("GitHub Actions", actions, [
    ["GitHub Actions token write-all permissions", "high", /^\s*permissions\s*:\s*write-all\b/i, "Grant each job only the GitHub token permissions it requires."],
    ["Privileged pull request workflow trigger", "medium", /(?:^\s*(?:on\s*:\s*)?|[,\[])\s*["']?pull_request_target\b/, "Review the workflow's trust boundary and keep contributor-controlled code outside privileged jobs."],
    ["Third-party GitHub Action uses a mutable reference", "medium", /^\s*-?\s*uses:\s*["']?(?!actions\/)[\w.-]+\/[\w./-]+@(?![a-f0-9]{40}(?=[\s"'#]|$))[\w./-]+/i, "Pin third-party actions to a verified full-length commit SHA."],
  ]),
  ...category("Terraform", terraform, [
    ["Cloud storage explicitly marked public", "high", /^\s*acl\s*=\s*["']public-(?:read|read-write)["']/, "Use private storage by default and review any intentional public access with explicit controls."],
    ["Public CIDR in Terraform configuration", "medium", /\b(?:cidr_blocks|ipv6_cidr_blocks|cidr_ipv4|cidr_ipv6)\s*=.*["'](?:0\.0\.0\.0\/0|::\/0)["']/, "Review the rule's direction and service, then restrict broad access to required networks."],
    ["Public database accessibility enabled", "high", /^\s*publicly_accessible\s*=\s*true\b/, "Place databases on private networks and limit access to authorized clients."],
  ]),
  ...category("Configuration", config, [
    ["Package registry strict TLS disabled", "high", /^\s*(?:strict-ssl|sslVerify)\s*[:=]\s*false\b/i, "Restore TLS certificate validation and configure the appropriate CA trust chain."],
    ["NGINX server version disclosure enabled", "review", /^\s*server_tokens\s+on\s*;/i, "Disable server_tokens to reduce public version disclosure."],
    ["NGINX directory listing enabled", "medium", /^\s*autoindex\s+on\s*;/i, "Disable automatic directory listings unless the contents are intentionally public."],
  ]),
];
