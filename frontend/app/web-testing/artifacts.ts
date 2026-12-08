type TrafficCounts = { host: string; requests: number; http: number; https: number; ws: number; wss: number; serverErrors: number; noResponse: number };

export function reviewHar(source: string) {
  let input;
  try { input = JSON.parse(source); } catch { throw new Error("Choose a valid HAR JSON file."); }
  const entries = input?.log?.entries;
  if (!Array.isArray(entries)) throw new Error("The HAR file must contain a log.entries array.");
  if (entries.length > 20_000) throw new Error("Export a capture with at most 20,000 entries.");
  const hosts = new Map<string, TrafficCounts>();
  let skipped = 0;
  for (const entry of entries) {
    let url: URL;
    try { url = new URL(entry?.request?.url); } catch { skipped++; continue; }
    if (!["https:", "http:", "ws:", "wss:"].includes(url.protocol)) { skipped++; continue; }
    const counts = hosts.get(url.hostname) ?? { host: url.hostname, requests: 0, http: 0, https: 0, ws: 0, wss: 0, serverErrors: 0, noResponse: 0 };
    counts.requests++;
    if (url.protocol === "http:") counts.http++;
    else if (url.protocol === "https:") counts.https++;
    else if (url.protocol === "wss:") counts.wss++;
    else counts.ws++;
    const status = entry?.response?.status;
    if (!Number.isInteger(status) || status < 100 || status > 599) counts.noResponse++;
    else if (status >= 500) counts.serverErrors++;
    hosts.set(url.hostname, counts);
  }
  return { reviewed: entries.length - skipped, skipped, hosts: [...hosts.values()].sort((a, b) =>
    b.http - a.http || b.serverErrors - a.serverErrors || a.host.localeCompare(b.host)) };
}

function expiryTime(value: string) {
  const match = /^(\d{4})-(\d{2})-(\d{2})T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.exec(value);
  if (!match || /T(?:2[4-9]|[3-9]\d):/i.test(value)) return NaN;
  const lastDay = new Date(Date.UTC(Number(match[1]), Number(match[2]), 0)).getUTCDate();
  return Number(match[3]) > lastDay ? NaN : Date.parse(value);
}

export function reviewSecurityTxt(source: string, now = Date.now()) {
  if (/^-----BEGIN PGP SIGNED MESSAGE-----/m.test(source)) throw new Error("Choose the unsigned field text. Signature verification is outside this review.");
  const notes: string[] = [];
  const expiries: string[] = [];
  let contacts = 0;
  let malformed = 0;
  let invalidContacts = 0;
  for (const line of source.split(/\r?\n/)) {
    const content = line.trim();
    if (!content || content.startsWith("#")) continue;
    const field = /^([a-z\d-]+):\s*(.*)$/i.exec(content);
    if (!field) { malformed++; continue; }
    const key = field[1].toLowerCase();
    const value = field[2];
    if (key === "expires") expiries.push(value);
    if (key !== "contact") continue;
    contacts++;
    try {
      if (/\s/.test(value) || !/^[a-z][a-z\d+.-]*:.+/i.test(value)) throw new Error();
      const uri = new URL(value);
      const insecureWeb = uri.protocol === "http:" || (uri.protocol === "https:" && !/^https:\/\/[^/]/i.test(value));
      const invalidEmail = uri.protocol === "mailto:" && !/^[^@]+@[^@]+$/.test(uri.pathname);
      if (insecureWeb || invalidEmail) invalidContacts++;
    } catch { invalidContacts++; }
  }
  if (malformed) notes.push(`Correct ${malformed} malformed field lines.`);
  if (!contacts) notes.push("Add a Contact field with a reporting address, such as mailto:security@example.org.");
  if (invalidContacts) notes.push(`Review ${invalidContacts} Contact values. Use an absolute URI and HTTPS for web contacts.`);
  if (expiries.length !== 1) notes.push("Include exactly one Expires field.");
  else {
    const expiry = expiryTime(expiries[0]);
    if (!Number.isFinite(expiry)) notes.push("Use a complete Expires timestamp with a date, time, and timezone.");
    else if (expiry <= now) notes.push("The policy has expired. Confirm the contact still works and update Expires.");
  }
  return { contacts, notes };
}
