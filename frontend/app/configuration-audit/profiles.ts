export const profiles = {
  compose: { name: "Docker Compose", group: "Network", checks: 10 },
  kubernetes: { name: "Kubernetes manifests", group: "Network", checks: 8 },
  postgres: { name: "postgresql.conf", group: "Database", checks: 5 },
  "postgres-hba": { name: "pg_hba.conf", group: "Database", checks: 4 },
  mysql: { name: "MySQL server configuration", group: "Database", checks: 5 },
  redis: { name: "redis.conf", group: "Database", checks: 4 },
  openapi: { name: "OpenAPI 3 specification", group: "API", checks: 21 },
} as const;

export type AuditProfile = keyof typeof profiles;
