"use client";

import { useState, type ChangeEvent } from "react";
import layout from "../project-scan/project.module.css";
import styles from "../cve-review/review.module.css";
import { reviewHar, reviewSecurityTxt } from "./artifacts";

async function readFile(event: ChangeEvent<HTMLInputElement>, maxBytes: number) {
  const file = event.target.files?.[0];
  event.target.value = "";
  if (!file) return;
  if (file.size > maxBytes) throw new Error(`Choose a file of at most ${maxBytes.toLocaleString()} bytes.`);
  return file.text();
}

export function ArtifactReviews() {
  const [har, setHar] = useState<ReturnType<typeof reviewHar> | null>(null);
  const [policy, setPolicy] = useState<ReturnType<typeof reviewSecurityTxt> | null>(null);
  const [harMessage, setHarMessage] = useState("");
  const [policyMessage, setPolicyMessage] = useState("");
  const [readingHar, setReadingHar] = useState(false);
  const [readingPolicy, setReadingPolicy] = useState(false);
  const [limit, setLimit] = useState(30);

  async function importHar(event: ChangeEvent<HTMLInputElement>) {
    if (!event.target.files?.length) return;
    setHar(null); setHarMessage(""); setReadingHar(true); setLimit(30);
    try {
      const source = await readFile(event, 8_000_000);
      if (source !== undefined) setHar(reviewHar(source));
    } catch (error) { setHarMessage(error instanceof Error ? error.message : "Could not read the capture."); }
    finally { setReadingHar(false); }
  }

  async function importPolicy(event: ChangeEvent<HTMLInputElement>) {
    if (!event.target.files?.length) return;
    setPolicy(null); setPolicyMessage(""); setReadingPolicy(true);
    try {
      const source = await readFile(event, 128_000);
      if (source !== undefined) setPolicy(reviewSecurityTxt(source));
    } catch (error) { setPolicyMessage(error instanceof Error ? error.message : "Could not read the policy."); }
    finally { setReadingPolicy(false); }
  }

  return <>
    <section className={`${layout.card} ${styles.importer}`} aria-labelledby="har-heading">
      <h2 id="har-heading">HAR traffic review</h2>
      <p>Import a HAR from your browser or web proxy to review URL schemes, server errors, and missing response statuses by hostname. Only hostnames and counts appear in the review.</p>
      <label>HAR capture<input type="file" accept=".har,.json" disabled={readingHar} onChange={importHar}/></label>
      {harMessage && <p role="alert">{harMessage}</p>}
      <p role="status">{readingHar ? "Reading capture…" : har && `${har.reviewed} web entries reviewed · ${har.skipped} skipped`}</p>
      {har && <>
        <ul className={layout.findings}>{har.hosts.slice(0, limit).map(row => <li key={row.host}><div>
          <strong>{row.host}</strong><p>{row.requests} requests · {row.http} over HTTP · {row.serverErrors} server errors · {row.noResponse} without a valid status</p>
          <p>{row.https} HTTPS · {row.ws} WS · {row.wss} WSS</p>
        </div></li>)}</ul>
        {har.hosts.length > limit && <button type="button" onClick={() => setLimit(limit + 30)}>Show more hosts</button>}
      </>}
    </section>
    <section className={`${layout.card} ${styles.importer}`} aria-labelledby="policy-heading">
      <h2 id="policy-heading">security.txt contact check</h2>
      <p>Import the unsigned text of your disclosure policy to check its Contact fields and expiry date.</p>
      <label>security.txt file<input type="file" accept=".txt,text/plain" disabled={readingPolicy} onChange={importPolicy}/></label>
      {policyMessage && <p role="alert">{policyMessage}</p>}
      <p role="status">{readingPolicy ? "Reading policy…" : policy && `${policy.contacts} Contact fields · ${policy.notes.length} review notes`}</p>
      {policy && (policy.notes.length ? <ul>{policy.notes.map(note => <li key={note}>{note}</li>)}</ul>
        : <p>Contact and expiry passed the local checks. Confirm the reporting address reaches your team.</p>)}
    </section>
  </>;
}
