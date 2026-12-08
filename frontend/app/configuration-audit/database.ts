import { check, type Check } from "./model";

export type DatabaseProfile = "postgres" | "postgres-hba" | "mysql" | "redis";
type Setting = { line: number; value: string };

const on = new Set(["on", "true", "yes", "1"]);
const off = new Set(["off", "false", "no", "0"]);
const broad = new Set(["*", "0.0.0.0", "::", "[::]"]);

function assignmentValue(raw: string) {
  const value = raw.trim();
  if (value.startsWith("'")) return (value.match(/^'((?:''|[^'])*)'/)?.[1] ?? value).toLowerCase();
  if (value.startsWith('"')) return (value.match(/^"((?:\\.|[^"])*)"/)?.[1] ?? value).toLowerCase();
  return value.split(/[ \t]+[#;]/, 1)[0].trim().toLowerCase();
}

function settings(source: string, profile: Exclude<DatabaseProfile, "postgres-hba">) {
  const values = new Map<string, Setting>();
  let serverSection = true;
  for (const [index, line] of source.split(/\r?\n/).entries()) {
    const clean = line.trim();
    if (!clean || /^[#;]/.test(clean)) continue;
    if (profile === "mysql" && /^\[.*\]$/.test(clean)) {
      serverSection = /^\[(?:mysqld(?:-[\d.]+)?|server|mariadb(?:-[\d.]+)?)\]$/i.test(clean);
      continue;
    }
    if (!serverSection) continue;
    const match = profile === "redis" ? clean.match(/^([\w-]+)\s+(.+)$/) : clean.match(/^([\w.-]+)(?:\s*=\s*(.*))?$/);
    if (!match) continue;
    values.set(match[1].toLowerCase().replaceAll("_", "-"), {
      line: index + 1, value: match[2] === undefined ? "on" : assignmentValue(match[2]),
    });
  }
  if (!values.size) throw new Error("Supply supported server settings in the selected configuration format.");
  return values;
}

function postgresAccess(source: string) {
  const rows = source.split(/\r?\n/).flatMap((line, index) => {
    const fields = line.split("#", 1)[0].trim().split(/\s+/);
    const type = fields[0].toLowerCase();
    if (type === "local" && fields.length >= 4) return [{ type, address: "", method: fields[3].toLowerCase(), line: index + 1 }];
    if (!/^(?:host|hostssl|hostnossl|hostgssenc|hostnogssenc)$/.test(type) || fields.length < 5) return [];
    const usesNetmask = /^\d+(?:\.\d+){3}$/.test(fields[4]);
    const method = fields[usesNetmask ? 5 : 4];
    return method ? [{ type, address: fields[3].toLowerCase(), method: method.toLowerCase(), line: index + 1 }] : [];
  });
  if (!rows.length) throw new Error("Supply pg_hba.conf access records.");
  const at = (predicate: (row: typeof rows[number]) => boolean) => rows.filter(predicate).map(row => `Line ${row.line}`);
  return [
    check("DB-HBA-01", "Database access rule uses trust authentication", "Require an authenticated method appropriate to each client.",
      at(row => row.method === "trust")),
    check("DB-HBA-02", "Database access rule matches an unrestricted source range", "Limit source ranges to the application and administration networks.",
      at(row => row.method !== "reject" && ["0.0.0.0/0", "::/0", "all"].includes(row.address))),
    check("DB-HBA-03", "Database access rule explicitly matches non-TLS connections", "Review when cleartext transport is permitted and require encrypted remote connections where needed.",
      at(row => row.type === "hostnossl" && row.method !== "reject")),
    check("DB-HBA-04", "Database access rule uses legacy MD5 authentication", "Migrate password hashes and access rules to SCRAM-SHA-256.",
      at(row => row.method === "md5")),
  ];
}

export function auditDatabase(source: string, profile: DatabaseProfile): Check[] {
  if (profile === "postgres-hba") return postgresAccess(source);
  const config = settings(source, profile);
  const at = (name: string, predicate: (value: string) => boolean) => {
    const setting = config.get(name);
    return setting && predicate(setting.value) ? [`Line ${setting.line} · ${name}`] : [];
  };
  const broadBind = (value: string) => value.split(/[,\s]+/).some(address => broad.has(address));

  if (profile === "postgres") return [
    check("DB-PG-01", "PostgreSQL listens on wildcard addresses", "Bind to intended interfaces and enforce network and pg_hba rules.",
      at("listen-addresses", broadBind)),
    check("DB-PG-02", "PostgreSQL TLS is explicitly disabled", "Enable TLS for remote clients and configure certificate verification.",
      at("ssl", value => off.has(value))),
    check("DB-PG-03", "PostgreSQL uses legacy MD5 for new password hashes", "Set password_encryption to scram-sha-256 and rotate existing password hashes.",
      at("password-encryption", value => value === "md5")),
    check("DB-PG-04", "PostgreSQL logs all statements", "Review log access and data retention because full statements may contain sensitive values.",
      at("log-statement", value => value === "all")),
    check("DB-PG-05", "Idle transaction timeout is explicitly disabled", "Set an idle transaction timeout that suits the application's transaction lifecycle.",
      at("idle-in-transaction-session-timeout", value => /^0(?:\s*(?:ms|s|min|h|d))?$/.test(value))),
  ];
  if (profile === "mysql") return [
    check("DB-MYSQL-01", "MySQL listens on wildcard addresses", "Use an intended bind address and restrict access at the network layer.",
      at("bind-address", broadBind)),
    check("DB-MYSQL-02", "MySQL secure transport enforcement is disabled", "Require encrypted connections for remote clients.",
      at("require-secure-transport", value => off.has(value))),
    check("DB-MYSQL-03", "MySQL grant tables are bypassed", "Enable normal grant checks before serving application traffic.",
      at("skip-grant-tables", value => on.has(value))),
    check("DB-MYSQL-04", "MySQL local file import is enabled", "Keep local data import disabled unless the application requires it and both client and server are trusted.",
      at("local-infile", value => on.has(value))),
    check("DB-MYSQL-05", "MySQL file operations have an explicitly unrestricted directory", "Limit file operations to a designated directory or disable them with secure_file_priv.",
      at("secure-file-priv", value => value === "")),
  ];
  return [
    check("DB-REDIS-01", "Redis protected mode is disabled", "Enable protected mode and limit network access.",
      at("protected-mode", value => off.has(value))),
    check("DB-REDIS-02", "Redis explicitly binds to wildcard addresses", "Bind to intended interfaces and restrict access with ACLs and network policy.",
      at("bind", broadBind)),
    check("DB-REDIS-03", "Redis enables a plaintext TCP listener", "Configure TLS for remote traffic and restrict any plaintext port to trusted local callers.",
      at("port", value => /^\d+$/.test(value) && Number(value) > 0)),
    check("DB-REDIS-04", "Redis uses an explicitly disabled idle timeout", "Consider an idle timeout suited to the workload and connection budget.",
      at("timeout", value => /^0+$/.test(value))),
  ];
}
