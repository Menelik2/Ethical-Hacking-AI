"use client";

import Link from "next/link";
import { ArrowLeft, FileSearch } from "lucide-react";
import { useState, type ChangeEvent } from "react";
import layout from "../project-scan/project.module.css";
import styles from "../cve-review/review.module.css";
import NetworkReview from "./NetworkReview";
import { ArtifactReviews } from "./ArtifactReviews";
import { maxReportBytes, parseWebReport } from "./reports";

export default function WebTesting() {
  const [report, setReport] = useState<ReturnType<typeof parseWebReport> | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [limit, setLimit] = useState(50);

  async function choose(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || busy) return;
    setReport(null);
    setBusy(true);
    setError("");
    try {
      if (file.size > maxReportBytes) throw new Error("Choose a report of 4 MB or less.");
      setReport(parseWebReport(await file.text()));
      setLimit(50);
      setSearch("");
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : "Could not read this report.");
    } finally {
      setBusy(false);
    }
  }

  const query = search.trim().toLowerCase();
  const visible = report?.findings.filter(finding => Object.values(finding).some(value => value.toLowerCase().includes(query))) ?? [];
  return <main className={layout.workspace}>
    <header className={layout.topbar}><Link href="/"><ArrowLeft size={16}/> Security dashboard</Link><Link href="/bug-report">Report draft</Link></header>
    <div className={layout.content}>
      <section className={layout.hero}><div><div className={layout.symbol}><FileSearch size={26}/></div>
        <h1>Web Application Testing</h1><p>Review assessment reports, browser traffic, and disclosure contacts. Files stay in your browser.</p>
      </div></section>
      <section className={`${layout.card} ${styles.importer}`}>
        <h2>Import a web testing report</h2>
        <p>Choose Burp Suite issues XML, Nikto JSON, or SQLmap results CSV. Each import replaces the current review. The limit is 4 MB and 5,000 findings.</p>
        <label>Report file<input type="file" accept=".xml,.json,.csv" disabled={busy} onChange={choose}/></label>
        <p role="status">{busy ? "Reading report…" : report && `${report.tool} · ${report.findings.length} findings · ${report.skipped} entries skipped`}</p>
        {error && <p role="alert">{error}</p>}
      </section>
      {report && <section className={`${layout.card} ${styles.importer}`}><h2>Reported findings</h2>
        {report.tool === "SQLmap" && <p>Trace the reported input to its database query. Bind values using prepared statements and add a regression test for the affected code path.</p>}
        <div className={styles.filters}><label>Search findings<input type="search" value={search} onChange={event => { setSearch(event.target.value); setLimit(50); }}/></label></div>
        <p>Showing {Math.min(visible.length, limit)} of {visible.length} matching findings.</p>
        <ul className={layout.findings}>{visible.slice(0, limit).map((item, index) => <li key={index}><div>
          <h3>{item.title}</h3><p>{[item.host || "Host unspecified", item.severity || "Severity unspecified", item.reference].filter(Boolean).join(" · ")}</p>
        </div></li>)}</ul>
        {visible.length > limit && <button type="button" onClick={() => setLimit(limit + 50)}>Show more findings</button>}
      </section>}
      <NetworkReview/>
      <ArtifactReviews/>
    </div>
  </main>;
}
