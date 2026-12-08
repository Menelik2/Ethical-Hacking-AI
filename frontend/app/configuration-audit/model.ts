export type RecordValue = Record<string, unknown>;
export type Check = {
  id: string;
  title: string;
  remediation: string;
  count: number;
  locations: string[];
};
export type RecordAt = { location: string; value: RecordValue };

export function record(value: unknown): RecordValue {
  return value && typeof value === "object" && !Array.isArray(value) ? value as RecordValue : {};
}

export function list(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

export function text(value: unknown): string {
  return typeof value === "string" || typeof value === "number" || typeof value === "boolean" ? String(value).trim() : "";
}

export function token(value: unknown) {
  return text(value).toLowerCase();
}

export function locationName(value: unknown, fallback: string) {
  const name = text(value);
  return /^[a-z\d._-]{1,80}$/i.test(name) ? name : fallback;
}

export function check(id: string, title: string, remediation: string, matches: string[]): Check {
  const locations = [...new Set(matches)];
  return { id, title, remediation, count: locations.length, locations: locations.slice(0, 40) };
}

export function find(rows: RecordAt[], predicate: (value: RecordValue) => boolean) {
  return rows.filter(row => predicate(row.value)).map(row => row.location);
}
