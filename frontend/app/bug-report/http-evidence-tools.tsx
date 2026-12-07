"use client";

import { useState } from "react";
import { reviewHttpResponse, summarizeHttpEvidence } from "./http-evidence";
import styles from "./report.module.css";

export default function HttpEvidenceTools({ onAppend }: { onAppend: (evidence: string) => string }) {
  const [first, setFirst] = useState("");
  const [second, setSecond] = useState("");
  const [summary, setSummary] = useState("");
  const [status, setStatus] = useState("");

  function clearResult() {
    setSummary("");
    setStatus("");
  }

  function review() {
    clearResult();
    try {
      const firstReview = reviewHttpResponse(first);
      const secondReview = second.trim() ? reviewHttpResponse(second) : undefined;
      setSummary(summarizeHttpEvidence(firstReview, secondReview));
    } catch (error) {
      setStatus(error instanceof Error ? error.message : "Could not review the supplied headers.");
    }
  }

  return (
    <details className={styles.evidenceTools}>
      <summary>HTTP response evidence tools</summary>
      <div className={styles.evidenceInputs}>
        <p>Paste headers from a response you already captured. Add a second response to compare observations. Summaries omit raw header values and response bodies.</p>
        <label>First HTTP response
          <textarea value={first} onChange={event => { setFirst(event.target.value); clearResult(); }} spellCheck={false} rows={4} maxLength={16000}/>
        </label>
        <label>Second HTTP response (optional)
          <textarea value={second} onChange={event => { setSecond(event.target.value); clearResult(); }} spellCheck={false} rows={4} maxLength={16000}/>
        </label>
        <div className={styles.actions}>
          <button type="button" disabled={!first.trim()} onClick={review}>{second.trim() ? "Compare responses" : "Review headers"}</button>
          {summary && <button type="button" onClick={() => setStatus(onAppend(summary))}>Add summary to draft</button>}
        </div>
        <p className={styles.status} role="status">{status}</p>
        {summary && <pre className={styles.evidenceSummary}>{summary}</pre>}
      </div>
    </details>
  );
}
