import { parseAllDocuments } from "yaml";
import { auditDatabase } from "./database";
import { auditCompose, auditKubernetes } from "./network";
import { auditOpenApi } from "./openapi";
import type { AuditProfile } from "./profiles";

export function auditConfiguration(profile: AuditProfile, source: string) {
  if (profile !== "compose" && profile !== "kubernetes" && profile !== "openapi") {
    return auditDatabase(source, profile);
  }
  const documents = parseAllDocuments(source);
  const error = documents.flatMap(document => document.errors)[0];
  if (error) {
    const line = error.linePos?.[0]?.line;
    throw new Error(line ? `Could not parse YAML or JSON near line ${line}.` : "Could not parse YAML or JSON.");
  }
  let values: unknown[];
  try {
    values = documents.map(document => document.toJS({ maxAliasCount: 50 })).filter(value => value != null);
  } catch {
    throw new Error("Could not read the configuration. Try expanding YAML aliases or reviewing a smaller section.");
  }
  if (profile === "kubernetes") return auditKubernetes(values);
  if (values.length !== 1) throw new Error("Supply one configuration document for this profile.");
  return profile === "compose" ? auditCompose(values[0]) : auditOpenApi(values[0]);
}
