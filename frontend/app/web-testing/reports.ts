export type WebFinding = { title: string; host: string; severity: string; reference: string };
type Report = { tool: string; findings: WebFinding[]; skipped: number };

export const maxReportBytes = 4_000_000;

function clean(value: unknown) {
  return typeof value === "string" ? value.replace(/[\u0000-\u001f]+/g, " ").trim().slice(0, 500) : "";
}

function hostName(value: unknown) {
  const address = clean(value);
  if (!address) return "";
  try {
    const url = new URL(address.includes("://") ? address : "https://" + address);
    return ["https:", "http:"].includes(url.protocol) ? url.hostname : "";
  } catch { return ""; }
}

function add(report: Report, finding: WebFinding) {
  if (!finding.title) { report.skipped++; return; }
  if (report.findings.length >= 5000) throw new Error("Choose a report with at most 5,000 findings.");
  report.findings.push(finding);
}

function burp(source: string): Report {
  if (/<!ENTITY\b|<!DOCTYPE\s+[^>\[]*\b(?:SYSTEM|PUBLIC)\b/i.test(source)) {
    throw new Error("Choose XML without entity declarations or external document types.");
  }
  const xml = new DOMParser().parseFromString(source, "application/xml");
  const root = xml.documentElement;
  if (root.tagName !== "issues" || xml.getElementsByTagName("parsererror").length) {
    throw new Error("Choose a valid Burp Suite issues XML export.");
  }
  const report: Report = { tool: "Burp Suite", findings: [], skipped: 0 };
  for (const issue of root.children) {
    if (issue.tagName !== "issue") { report.skipped++; continue; }
    const field = (name: string) => clean(issue.querySelector(":scope > " + name)?.textContent);
    add(report, { title: field("name"), host: hostName(field("host")), severity: field("severity"), reference: field("serialNumber") });
  }
  return report;
}

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function nikto(source: string): Report {
  let payload: unknown;
  try { payload = JSON.parse(source); } catch { throw new Error("The JSON report could not be read."); }
  const hosts = Array.isArray(payload) ? payload : [payload];
  const report: Report = { tool: "Nikto", findings: [], skipped: 0 };
  if (!hosts.length) throw new Error("Choose a Nikto JSON export containing a host record.");
  for (const entry of hosts) {
    const target = record(entry);
    if (!Array.isArray(target.vulnerabilities)) throw new Error("Choose a Nikto JSON export with a vulnerabilities list for each host.");
    const host = hostName(target.host) || hostName(target.ip);
    for (const row of target.vulnerabilities) {
      const finding = record(row);
      add(report, { title: clean(finding.msg), host, severity: "", reference: clean(String(finding.id ?? "")) });
    }
  }
  return report;
}

// Read the CSV one record at a time, including quoted commas and embedded newlines.
function* csv(source: string) {
  let row: string[] = [], field = "", quoted = false, closed = false;
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (quoted) {
      if (ch !== '"') field += ch;
      else if (source[i + 1] === '"') { field += '"'; i++; }
      else { quoted = false; closed = true; }
      continue;
    }
    if (ch === "," || ch === "\n" || ch === "\r") {
      row.push(field);
      field = ""; closed = false;
      if (ch === ",") continue;
      if (ch === "\r" && source[i + 1] === "\n") i++;
      yield row;
      row = [];
    } else if (!field && !closed && ch === '"') quoted = true;
    else if (closed || ch === '"') throw new Error("The CSV contains an invalid quoted field.");
    else field += ch;
  }
  if (quoted) throw new Error("The CSV contains an unfinished quoted field.");
  if (row.length || field || closed) yield [...row, field];
}

function sqlmap(source: string): Report {
  const rows = csv(source);
  const header = rows.next().value as string[] | undefined;
  const names = header?.map(name => name.trim().toLowerCase()) ?? [];
  const [target, place, parameter, techniques] = ["target url", "place", "parameter", "technique(s)"].map(name => names.indexOf(name));
  if ([target, place, parameter, techniques].includes(-1)) throw new Error("Choose a SQLmap results CSV with its original header row.");
  const report: Report = { tool: "SQLmap", findings: [], skipped: 0 };
  for (const row of rows) {
    if (!row.some(value => value.trim())) continue;
    const host = hostName(row[target]);
    if (row.length !== names.length || !host || !clean(row[techniques])) { report.skipped++; continue; }
    add(report, { title: "Reported SQL injection", host, severity: "", reference: [clean(row[place]), clean(row[parameter])].filter(Boolean).join(" · ") });
  }
  return report;
}

export function parseWebReport(text: string) {
  const source = text.trim();
  if (!source) throw new Error("The selected report is empty.");
  if (source.startsWith("<")) return burp(source);
  if (/^[{\[]/.test(source)) return nikto(source);
  return sqlmap(source);
}
