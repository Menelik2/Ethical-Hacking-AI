"use client";

import { useState } from "react";

export type WebsiteCheck = {
  id: string;
  group: string;
  title: string;
  status: "observed" | "clear" | "not_applicable";
  remediation: string;
};

const labels: Record<WebsiteCheck["status"], string> = {
  observed: "Observed",
  clear: "No matching issue",
  not_applicable: "Not evaluated",
};

export default function WebsiteChecks({ checks }: { checks: WebsiteCheck[] }) {
  const [filter, setFilter] = useState<WebsiteCheck["status"] | "all">("all");
  const observed = checks.filter(check => check.status === "observed").length;
  const notEvaluated = checks.filter(check => check.status === "not_applicable").length;
  const groups = new Map<string, WebsiteCheck[]>();
  for (const check of checks) {
    if (filter !== "all" && check.status !== filter) continue;
    const rows = groups.get(check.group) ?? [];
    rows.push(check);
    groups.set(check.group, rows);
  }

  return (
    <details className="website-checks">
      <summary>{checks.length} website checks on the initial response</summary>
      <p>{observed} observed · {checks.length - observed - notEvaluated} no matching issue · {notEvaluated} not evaluated</p>
      <label>Filter website checks
        <select value={filter} onChange={event => setFilter(event.target.value as typeof filter)}>
          <option value="all">All checks</option>
          {Object.entries(labels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select>
      </label>
      {!groups.size && <p>No checks match this filter.</p>}
      {[...groups].map(([group, rows]) => (
        <section key={group} className="website-check-group">
          <h4>{group}</h4>
          <ul>
            {rows.map(check => (
              <li key={check.id}>
                <div>
                  <strong>{check.title}</strong>
                  {check.status === "observed" && <p>{check.remediation}</p>}
                </div>
                <span className={`website-check-status ${check.status}`}>{labels[check.status]}</span>
              </li>
            ))}
          </ul>
        </section>
      ))}
    </details>
  );
}
