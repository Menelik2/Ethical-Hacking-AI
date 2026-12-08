import { parse as parseYaml } from "yaml";
import { additionalRules, type Rule } from "./checks";

export type Severity = "high" | "medium" | "review";
export type Finding = {
  title: string;
  severity: Severity;
  file: string;
  line?: number;
  remediation: string;
  advisory?: string;
  component?: Pick<Dependency, "ecosystem" | "name" | "version">;
  check?: string;
};
export type Dependency = { ecosystem: "npm" | "PyPI"; name: string; version: string; file: string };
export const FILE_LIMIT = 2500;
export const DEPENDENCY_LIMIT = 3000;

const npmLock = /(?:^|\/)(?:package-lock|npm-shrinkwrap)\.json$/;
const pnpmLock = /(?:^|\/)pnpm-lock\.yaml$/;
const npmVersion = /^\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/;
const excluded = /(?:^|\/)(?:\.git|node_modules|\.next|\.venv|venv|vendor|dist|build|coverage|__pycache__)(?:\/|$)/;
const supported = /(?:\.(?:[cm]?[jt]sx?|py|json|toml|ya?ml|ini|cfg|conf|properties|pem|key|sh|tf|tfvars|html?|Dockerfile)$|(?:^|\/)(?:\.env(?:\.[^/]+)?|Dockerfile(?:\.[^/]+)?|\.npmrc|\.gitconfig|requirements[^/]*\.txt)$)/i;
export const rules: Rule[] = [
  {
    title: "Private key material", severity: "high",
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/,
    remediation: "Remove the key from the project and rotate it if it has been exposed. Load replacement keys from a secret manager.",
  },
  {
    title: "Possible hardcoded credential", severity: "high",
    pattern: /\b(?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|jwt[_-]?secret)["']?\s*[:=]\s*(?:["']([^"'\r\n]{8,})["']|([\w/+.-]{12,})(?=\s*(?:#|$)))/i,
    remediation: "Confirm whether this value grants access. Move real credentials to runtime secrets and rotate any exposed value.",
  },
  {
    title: "Possible service access token", severity: "high",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9-]{15,})\b/,
    remediation: "Revoke or rotate the token, remove it from version control, and load its replacement from runtime secrets.",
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
    applies: /\.(?:[cm]?[jt]sx?|html?|Dockerfile)$/,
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
  ...additionalRules,
];

export function fileExclusion(path: string, size: number) {
  if (excluded.test(path)) return "excludedDirectory";
  if (!supported.test(path)) return "unsupportedType";
  if (size > 2_000_000) return "fileTooLarge";
  return null;
}

function dependenciesIn(file: string, source: string): Dependency[] {
  if (pnpmLock.test(file)) {
    const lock = parseYaml(source, { maxAliasCount: 0 });
    if (!lock || typeof lock !== "object" || !/^(?:5|6|9)(?:\.\d+)?$/.test(String(lock.lockfileVersion))) {
      throw new Error("Unsupported pnpm lockfile");
    }
    if (lock.packages == null) return [];
    if (typeof lock.packages !== "object" || Array.isArray(lock.packages)) throw new Error("Invalid pnpm packages");
    return Object.keys(lock.packages).flatMap(key => {
      // pnpm 5 uses slash separators, while 6 and 9 use @ before the version.
      const match = key.match(/^\/?((?:@[\w.-]+\/)?[\w.-]+)[@/](\d+\.\d+\.\d+(?:[-+][\w.+-]+)?)(?=$|[(_])/);
      return match ? [{ ecosystem: "npm", name: match[1], version: match[2], file }] : [];
    });
  }
  if (npmLock.test(file)) {
    const lock = JSON.parse(source);
    const dependencies: Dependency[] = [];
    function add(path: string, entry: { name?: string; version?: string; link?: boolean }, legacy = false) {
      if (!entry || entry.link) return;
      const alias = legacy && typeof entry.version === "string"
        ? entry.version.match(/^npm:((?:@[\w.-]+\/)?[\w.-]+)@(.+)$/)
        : null;
      const name = projectPackageName(path, legacy, alias?.[1] ?? entry.name);
      const version = alias?.[2] ?? entry.version;
      if (name && typeof version === "string" && npmVersion.test(version)) {
        dependencies.push({ ecosystem: "npm", name, version, file });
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

export function inspect(file: string, source: string, selected?: ReadonlySet<string>) {
  const findings: Finding[] = [];
  let dependencies: Dependency[] = [];
  let warning: string | undefined;
  try {
    dependencies = dependenciesIn(file, source);
  } catch {
    warning = `Could not read dependencies from ${file}.`;
  }
  const applicable = npmLock.test(file) || pnpmLock.test(file) ? [] : rules.filter(rule =>
    (!selected || selected.has(rule.title)) && (!rule.applies || rule.applies.test(file))
  );
  if (applicable.length) {
    for (const [index, line] of source.split(/\r?\n/).entries()) {
      if (/^\s*(?:#|\/\/|<!--)/.test(line)) continue;
      for (const rule of applicable) {
        const match = rule.pattern.exec(line);
        if (!match) continue;
        const value = match[1] ?? match[2];
        if (value && /^(?:example|placeholder|change[_-]?me|your[_-]|replace[_-]?me|process\.env\.|\$\{|<)/i.test(value)) continue;
        findings.push({ title: rule.title, severity: rule.severity, check: rule.title, file, line: index + 1, remediation: rule.remediation });
      }
    }
  }
  return { findings, dependencies, warning, appliedChecks: applicable.map(rule => rule.title) };
}

type OsvResult = { vulns?: { id?: string }[]; next_page_token?: string };

export async function checkAdvisories(dependencies: Dependency[], signal?: AbortSignal) {
  const findings: Finding[] = [];
  const grouped = new Map<string, Map<string, Dependency>>();
  for (const dependency of dependencies) {
    const key = JSON.stringify([dependency.ecosystem, dependency.name, dependency.version]);
    const locations = grouped.get(key) ?? new Map<string, Dependency>();
    locations.set(dependency.file, dependency);
    grouped.set(key, locations);
  }

  const packages = [...grouped.values()].slice(0, DEPENDENCY_LIMIT).map(locations => {
    const files = [...locations.values()];
    const [{ ecosystem, name, version }] = files;
    return { files, query: { package: { ecosystem, name }, version }, seen: new Set<string>(), pageToken: undefined as string | undefined };
  });
  let checked = 0;
  let interrupted = false;

  for (let offset = 0; offset < packages.length && !signal?.aborted && !interrupted; offset += 250) {
    let pending = packages.slice(offset, offset + 250);
    for (let page = 0; pending.length && page < 5; page++) {
      try {
        const timeout = AbortSignal.timeout(12_000);
        const response = await fetch("https://api.osv.dev/v1/querybatch", {
          method: "POST",
          credentials: "omit",
          referrerPolicy: "no-referrer",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ queries: pending.map(item => ({ ...item.query, page_token: item.pageToken })) }),
          signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
        });
        if (!response.ok) throw new Error("OSV request failed");
        const { results } = await response.json() as { results: OsvResult[] };
        if (!Array.isArray(results) || results.length !== pending.length || results.some(result =>
          !result || typeof result !== "object" || (result.vulns !== undefined && !Array.isArray(result.vulns)) ||
          (result.next_page_token !== undefined && typeof result.next_page_token !== "string")
        )) throw new Error("Invalid OSV response");

        const next: typeof pending = [];
        for (const [index, item] of pending.entries()) {
          const result = results[index];
          for (const advisory of result.vulns ?? []) {
            const id = advisory?.id;
            if (typeof id !== "string" || !/^[\w.-]+$/.test(id) || item.seen.has(id)) continue;
            item.seen.add(id);
            for (const { ecosystem, name, version, file } of item.files) {
              findings.push({ title: `${name}@${version} has an advisory`, severity: "review", file, advisory: id,
                component: { ecosystem, name, version },
                remediation: "Check the advisory for a fixed release, upgrade the dependency, regenerate its lockfile, and rescan." });
            }
          }
          if (result.next_page_token) {
            item.pageToken = result.next_page_token;
            next.push(item);
          } else {
            checked++;
          }
        }
        pending = next;
      } catch {
        interrupted = true;
        break;
      }
    }
  }
  return { findings, checked, total: grouped.size };
}
