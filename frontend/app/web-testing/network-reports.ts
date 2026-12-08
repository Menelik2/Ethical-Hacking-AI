type Row = { title: string; detail: string; count: number };
type NetworkReview = { format: string; unit: string; skipped: number; rows: Row[] };

function add(rows: Map<string, Row>, title: string, detail: string) {
  const key = JSON.stringify([title, detail]);
  const existing = rows.get(key);
  if (existing) existing.count++;
  else rows.set(key, { title, detail, count: 1 });
}

function finish(format: string, unit: string, skipped: number, groups: Map<string, Row>): NetworkReview {
  const rows = [...groups.values()].sort((a, b) => b.count - a.count || a.title.localeCompare(b.title));
  return { format, unit, skipped, rows };
}

function validPort(value: string) {
  return /^\d{1,5}$/.test(value) && Number(value) <= 65535;
}

function reviewConnections(source: string) {
  const rows = new Map<string, Row>();
  let skipped = 0, count = 0;
  for (const line of source.split("\n")) {
    if (!line.trim()) continue;
    if (++count > 20_000) throw new Error("Choose a log with at most 20,000 records.");
    let entry;
    try { entry = JSON.parse(line); } catch { skipped++; continue; }
    const port = entry?.["id.resp_p"];
    const proto = entry?.proto;
    if (!Number.isInteger(port) || !validPort(String(port)) || !["tcp", "udp", "icmp"].includes(proto) ||
        typeof entry["id.orig_h"] !== "string" || typeof entry["id.resp_h"] !== "string") { skipped++; continue; }
    const service = typeof entry.service === "string" && /^[a-z0-9_,.-]{1,60}$/i.test(entry.service) ? entry.service : "unspecified";
    const title = proto === "icmp" ? "ICMP" : `${proto.toUpperCase()} responder port ${port}`;
    add(rows, title, `Reported service: ${service}`);
  }
  if (!rows.size) throw new Error("Choose a Zeek conn.log in JSON Lines format with connection records.");
  return finish("Zeek connection log", "connections", skipped, rows);
}

export function reviewNetworkReport(source: string): NetworkReview {
  if (!source.trimStart().startsWith("<")) return reviewConnections(source);
  // Nmap commonly includes a bare DOCTYPE. Reject DTD subsets and external identifiers.
  if (/<!ENTITY\b/i.test(source) || /<!DOCTYPE\b/i.test(source.replace(/<!DOCTYPE\s+nmaprun\s*>/gi, ""))) {
    throw new Error("Choose XML without entity declarations or an external document type.");
  }
  const doc = new DOMParser().parseFromString(source, "application/xml");
  if (doc.querySelector("parsererror")) throw new Error("The report contains invalid XML.");
  const rows = new Map<string, Row>();
  let skipped = 0;
  if (doc.documentElement.tagName === "nmaprun") {
    const ports = doc.querySelectorAll("nmaprun > host > ports > port");
    if (ports.length > 20_000) throw new Error("Choose a report with at most 20,000 port observations.");
    for (const port of ports) {
      if (port.querySelector(":scope > state")?.getAttribute("state") !== "open") { skipped++; continue; }
      const number = port.getAttribute("portid") ?? "";
      const proto = port.getAttribute("protocol") ?? "";
      if (!validPort(number) || !["tcp", "udp", "sctp"].includes(proto)) { skipped++; continue; }
      const service = port.querySelector(":scope > service")?.getAttribute("name")?.slice(0, 100) || "unspecified";
      add(rows, `${proto.toUpperCase()} port ${number}`, `Reported service: ${service}`);
    }
    return finish("Nmap port inventory", "open port observations", skipped, rows);
  }
  if (doc.documentElement.tagName === "NessusClientData_v2" && doc.querySelector("NessusClientData_v2 > Report")) {
    const items = doc.querySelectorAll("Report > ReportHost > ReportItem");
    if (items.length > 20_000) throw new Error("Choose a report with at most 20,000 finding records.");
    const levels = ["Informational", "Low", "Medium", "High", "Critical"];
    for (const item of items) {
      const name = item.getAttribute("pluginName")?.trim();
      if (!name) { skipped++; continue; }
      const severity = item.getAttribute("severity") ?? "";
      const level = /^[0-4]$/.test(severity) ? levels[Number(severity)] : "Severity unspecified";
      const solution = item.querySelector(":scope > solution")?.textContent?.trim().slice(0, 1200);
      add(rows, name.slice(0, 300), level + " · " + (solution || "No remediation supplied."));
    }
    return finish("Nessus remediation report", "finding records", skipped, rows);
  }
  throw new Error("Choose Nmap XML, Nessus v2 XML, or a Zeek JSON Lines connection log.");
}
