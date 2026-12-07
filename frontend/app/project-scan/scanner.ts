export type Severity = "high" | "medium" | "review";
export type Finding = {
  title: string;
  severity: Severity;
  file: string;
  line?: number;
  remediation: string;
  advisory?: string;
};
export type Dependency = { ecosystem: "npm" | "PyPI"; name: string; version: string; file: string };
export const FILE_LIMIT = 2500;
export const DEPENDENCY_LIMIT = 3000;

const excluded = /(?:^|\/)(?:\.git|node_modules|\.next|\.venv|venv|vendor|dist|build|coverage|__pycache__)(?:\/|$)/;
const supported = /(?:\.(?:[cm]?[jt]sx?|py|json|toml|ya?ml|ini|cfg|conf|properties|pem|key|sh|tf|tfvars|html)$|(?:^|\/)(?:\.env(?:\.[^/]+)?|Dockerfile(?:\.[^/]+)?|requirements[^/]*\.txt)$)/i;
const rules: { title: string; severity: Severity; pattern: RegExp; remediation: string; applies?: RegExp }[] = [
  {
    title: "Private key material", severity: "high",
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
    remediation: "Remove the key from the project and rotate it if it has been exposed. Load replacement keys from a secret manager.",
  },
  {
    title: "Possible hardcoded credential", severity: "high",
    pattern: /\b(?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|jwt[_-]?secret)["']?\s*[:=]\s*["']?([\w/+.-]{12,})["'\s,;]*(?:#.*)?$/i,
    remediation: "Confirm whether this value grants access. Move real credentials to runtime secrets and rotate any exposed value.",
  },
  {
    title: "TLS certificate validation disabled", severity: "high",
    pattern: /\b(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0\b|verify\s*=\s*False\b)/,
    remediation: "Enable certificate validation and configure a trusted CA bundle for private certificates.",
    applies: /\.(?:[cm]?[jt]sx?|py)$|(?:^|\/)\.env(?:\.[^/]+)?$/,
  },
  {
    title: "Dynamic code execution", severity: "medium",
    pattern: /\b(?:eval|exec)\s*\(|\bnew\s+Function\s*\(/,
    remediation: "Review data flowing into this call. Replace dynamic execution with explicit operations on validated data.",
    applies: /\.(?:[cm]?[jt]sx?|py)$/,
  },
  {
    title: "Raw HTML insertion", severity: "medium",
    pattern: /\b(?:dangerouslySetInnerHTML\s*=|(?:innerHTML|outerHTML)\s*=(?!=))/,
    remediation: "Render text through the framework or use a maintained HTML sanitizer when rich HTML is required.",
    applies: /\.(?:[cm]?[jt]sx?|html)$/,
  },
  {
    title: "Python shell invocation", severity: "medium",
    pattern: /\bshell\s*=\s*True\b/,
    remediation: "Pass an argument list to the subprocess with shell execution disabled. Validate input used as arguments.",
    applies: /\.py$/,
  },
  {
    title: "Debug mode enabled", severity: "medium",
    pattern: /\b(?:DEBUG|debug)\s*=\s*True\b/,
    remediation: "Disable debug mode in production and use structured logs for diagnostics.",
    applies: /\.py$/,
  },
];

export function classify(path: string, size: number) {
  return !excluded.test(path) && size <= 2_000_000 && supported.test(path);
}

function dependenciesIn(file: string, source: string): Dependency[] {
  if (/(^|\/)package-lock\.json$/.test(file)) {
    const lock = JSON.parse(source);
    const dependencies: Dependency[] = [];
    function add(path: string, entry: { name?: string; version?: string; link?: boolean }, legacy = false) {
      if (!entry || entry.link) return;
      const name = projectPackageName(path, legacy, entry.name);
      if (name && typeof entry.version === "string" && /^\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$/.test(entry.version)) {
        dependencies.push({ ecosystem: "npm", name, version: entry.version, file });
      }
    }
    if (lock?.packages && typeof lock.packages === "object") {
      for (const [path, entry] of Object.entries(lock.packages)) add(path, entry as Parameters<typeof add>[1]);
    } else if (lock?.lockfileVersion === 1 && lock.dependencies && typeof lock.dependencies === "object") {
      const pending = [lock.dependencies];
      while (pending.length) {
        for (const [name, value] of Object.entries(pending.pop())) {
          const entry = value as Parameters<typeof add>[1] & { dependencies?: object };
          add(name, entry, true);
          if (entry?.dependencies && typeof entry.dependencies === "object") pending.push(entry.dependencies);
        }
      }
    } else {
      throw new Error("Unsupported npm lockfile");
    }
    return dependencies;
  }
  if (/(^|\/)requirements[^/]*\.txt$/.test(file)) {
    return source.split(/\r?\n/).flatMap(text => {
      const pin = text.match(/^\s*([a-z\d][\w.-]*)(?:\[[\w, .-]+\])?\s*==\s*([\w.+!-]+)(?=\s|;|#|$)/i);
      return pin ? [{ ecosystem: "PyPI", name: pin[1].toLowerCase().replace(/[-_.]+/g, "-"), version: pin[2], file }] : [];
    });
  }
  return [];
}

function projectPackageName(path: string, legacy: boolean, explicitName?: string) {
  if (!legacy && !path.startsWith("node_modules/") && !path.includes("/node_modules/")) return null;
  const name = explicitName ?? (legacy ? path : path.split("node_modules/").pop());
  return typeof name === "string" && /^(?:@[\w.-]+\/)?[\w.-]+$/.test(name) ? name : null;
}

export function inspect(file: string, source: string) {
  const findings: Finding[] = [];
  let dependencies: Dependency[] = [];
  let warning: string | undefined;
  try {
    dependencies = dependenciesIn(file, source);
  } catch {
    warning = `Could not read dependencies from ${file}.`;
  }
  if (!/(^|\/)package-lock\.json$/.test(file)) {
    for (const [index, line] of source.split(/\r?\n/).entries()) {
      for (const rule of rules) {
        const match = (!rule.applies || rule.applies.test(file)) && rule.pattern.exec(line);
        if (!match || (match[1] && /^(?:example|placeholder|change[_-]?me|your[_-]|replace[_-]?me)/i.test(match[1]))) continue;
        findings.push({ title: rule.title, severity: rule.severity, file, line: index + 1, remediation: rule.remediation });
      }
    }
  }
  return { findings, dependencies, warning };
}

export async function checkAdvisories(dependencies: Dependency[]) {
  const findings: Finding[] = [];
  const grouped = new Map<string, Dependency[]>();
  for (const dependency of dependencies) {
    const key = JSON.stringify([dependency.ecosystem, dependency.name, dependency.version]);
    const locations = grouped.get(key) ?? [];
    if (!locations.some(location => location.file === dependency.file)) locations.push(dependency);
    grouped.set(key, locations);
  }

  const packages = [...grouped.values()];
  const queried = packages.slice(0, DEPENDENCY_LIMIT);
  let checked = 0;
  for (let offset = 0; offset < queried.length; offset += 250) {
    const batch = queried.slice(offset, offset + 250);
    try {
      const response = await fetch("https://api.osv.dev/v1/querybatch", {
        method: "POST",
        credentials: "omit",
        referrerPolicy: "no-referrer",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ queries: batch.map(([{ ecosystem, name, version }]) => ({ package: { ecosystem, name }, version })) }),
        signal: AbortSignal.timeout(12_000),
      });
      if (!response.ok) break;
      const { results } = await response.json();
      if (!Array.isArray(results) || results.length !== batch.length) break;
      if (results.some(result => result?.next_page_token)) break;
      for (const [index, locations] of batch.entries()) {
        const ids = new Set<string>();
        for (const advisory of results[index]?.vulns ?? []) {
          if (typeof advisory.id === "string" && /^[\w.-]+$/.test(advisory.id)) ids.add(advisory.id);
        }
        for (const id of ids) {
          for (const { name, version, file } of locations) {
            findings.push({ title: `${name}@${version} has an advisory`, severity: "review", file, advisory: id,
              remediation: "Check the advisory for a fixed release, upgrade the dependency, regenerate its lockfile, and rescan." });
          }
        }
      }
      checked += batch.length;
    } catch {
      break;
    }
  }
  return { findings, checked, total: packages.length };
}
