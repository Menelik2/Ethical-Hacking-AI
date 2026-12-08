"use client";

import { useState, type ChangeEvent } from "react";
import layout from "../project-scan/project.module.css";
import styles from "../cve-review/review.module.css";
import { reviewNetworkReport } from "./network-reports";

export default function NetworkReview() {
  const [result, setResult] = useState<ReturnType<typeof reviewNetworkReport> | null>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [limit, setLimit] = useState(50);

  async function choose(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || busy) return;
    setResult(null); setMessage(""); setBusy(true); setLimit(50);
    try {
      if (file.size > 8_000_000) throw new Error("Choose a file of at most 8 MB.");
      setResult(reviewNetworkReport(await file.text()));
    } catch (error) { setMessage(error instanceof Error ? error.message : "Could not read this file."); }
    finally { setBusy(false); }
  }

  return <section className={`${layout.card} ${styles.importer}`} aria-labelledby="network-heading">
    <h2 id="network-heading">Network and vulnerability reports</h2>
    <p>Choose Nmap XML to inventory observed open ports, Nessus v2 XML to review suggested fixes, or a Zeek connection log in JSON Lines format to count flows by protocol, responder port, and service.</p>
    <label>Network report file<input type="file" accept=".xml,.nessus,.log,.jsonl,.ndjson,.json" disabled={busy} onChange={choose}/></label>
    <p role="status">{busy ? "Reading report…" : result && `${result.format} · ${result.rows.reduce((sum, row) => sum + row.count, 0)} ${result.unit} · ${result.skipped} records skipped`}</p>
    {message && <p role="alert">{message}</p>}
    {result && <>
      <ul className={layout.findings}>{result.rows.slice(0, limit).map((row, index) => <li key={index}><div>
        <strong>{row.title}</strong><p>{row.detail}</p><p>Count: {row.count}</p>
      </div></li>)}</ul>
      {result.rows.length > limit && <button type="button" onClick={() => setLimit(limit + 50)}>Show more groups</button>}
    </>}
  </section>;
}
