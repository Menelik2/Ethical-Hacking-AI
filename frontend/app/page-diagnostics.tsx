"use client";

import { useState } from "react";
import { ArrowUpRight, ChevronRight } from "lucide-react";
import type { ReportSource } from "./bug-report/report-workspace";

type HeaderIssue = { title: string; remediation: string };
export type PageDiagnostic = {
  path: string;
  status: number | null;
  header_issues?: HeaderIssue[];
  linked_from?: string[];
};

function responseIssue(status: number | null) {
  if (status === null) return "No HTTP response";
  if (status === 404 || status === 410) return "Page unavailable";
  if (status >= 500) return "Server error";
  if (status >= 400 && ![401, 403].includes(status)) return "HTTP client error";
  return null;
}

const filters = ["Needs review", "Response issues", "Header issues", "All pages"] as const;
type Filter = typeof filters[number];

export default function PageDiagnostics({ hostname, pages, onDraft }: {
  hostname: string;
  pages: PageDiagnostic[];
  onDraft: (source: ReportSource) => void;
}) {
  const [filter, setFilter] = useState<Filter>("Needs review");
  const rows = pages.map(page => ({ page, issue: responseIssue(page.status), headers: page.header_issues ?? [] }));
  const visible = rows.filter(({ issue, headers }) => {
    switch (filter) {
      case "Response issues": return Boolean(issue);
      case "Header issues": return Boolean(headers.length);
      case "Needs review": return Boolean(issue || headers.length);
      case "All pages": return true;
    }
  });

  function draft(page: PageDiagnostic, issue: string | null, headers: HeaderIssue[]) {
    const evidence = [
      page.status === null ? "The assessment could not obtain an HTTP response." : `The assessment observed HTTP ${page.status} at ${page.path}.`,
      ...(page.linked_from?.length ? ["Linked from inspected pages: " + page.linked_from.join(", ")] : []),
      ...headers.map(header => header.title + "."),
    ].join("\n");
    onDraft({
      title: issue ? `${issue} on ${page.path}` : `Security header observations on ${page.path}`,
      asset: "https://" + hostname + page.path,
      evidence,
      remediation: [
        ...(issue ? ["Review the route, referencing links, and application or proxy logs."] : []),
        ...headers.map(header => header.remediation),
      ].join("\n"),
    });
  }

  return (
    <section className="panel history-panel page-diagnostics" aria-labelledby="page-diagnostics-heading">
      <div className="panel-heading">
        <div>
          <h3 id="page-diagnostics-heading">Page diagnostics</h3>
          <p>Review HTTP status, incoming links from inspected pages, and security header observations.</p>
        </div>
      </div>
      {pages.some(page => page.header_issues === undefined) && (
        <p className="triage-count">Run a new assessment to collect header and link details for these pages.</p>
      )}
      <div className="triage-controls">
        <label>Show pages
          <select value={filter} onChange={event => setFilter(event.target.value as Filter)}>
            {filters.map(value => <option key={value}>{value}</option>)}
          </select>
        </label>
      </div>
      <p className="triage-count" role="status">{visible.length} of {pages.length} pages</p>
      {!visible.length && <p className="triage-count">No pages match this filter.</p>}
      {visible.map(({ page, issue, headers }) => {
        const status = page.status === null ? "No response" : `HTTP ${page.status}`;
        return (
          <details key={page.path} className="page-diagnostic">
            <summary>
              <code>{page.path}</code>
              <span>{status}</span>
              <ChevronRight size={15}/>
            </summary>
            <div className="website-finding-body">
              {issue && <p><strong>{issue}</strong></p>}
              {!!page.linked_from?.length && <p>Linked from {page.linked_from.map((path, index) => (
                <span key={path}>{index ? ", " : ""}<code>{path}</code></span>
              ))}</p>}
              {headers.length > 0 && <ul>{headers.map(header => (
                <li key={header.title}><strong>{header.title}</strong> {header.remediation}</li>
              ))}</ul>}
              {(issue || headers.length > 0) && (
                <button type="button" className="text-action" onClick={() => draft(page, issue, headers)}>
                  Draft page report <ArrowUpRight size={15}/>
                </button>
              )}
            </div>
          </details>
        );
      })}
    </section>
  );
}
