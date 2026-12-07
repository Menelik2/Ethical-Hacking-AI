"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { Clipboard, Download, X } from "lucide-react";
import { formatBugReport, redactCommonSecrets, type BugReportDraft } from "./report";
import HttpEvidenceTools from "./http-evidence-tools";
import styles from "./report.module.css";

export type ReportSource = {
  title: string;
  asset: string;
  evidence: string;
  remediation?: string;
};

const EVIDENCE_LIMIT = 12000;

type Props = { source: ReportSource | null; onClose?: () => void };

export default function ReportWorkspace({ source, onClose }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [draft, setDraft] = useState<BugReportDraft>(() => ({
    title: source?.title ?? "",
    program: "",
    asset: source?.asset ?? "",
    evidence: redactCommonSecrets(source?.evidence ?? ""),
    validation: "",
    impact: "",
    remediation: source?.remediation ?? "",
  }));
  const [scopeReviewed, setScopeReviewed] = useState(false);
  const [privacyReviewed, setPrivacyReviewed] = useState(false);
  const [status, setStatus] = useState("");
  const requiredFields: (keyof BugReportDraft)[] = ["title", "program", "asset", "evidence", "validation", "impact"];
  const requiredComplete = requiredFields.every(field => draft[field].trim());
  const reviewed = requiredComplete && scopeReviewed && privacyReviewed;
  const markdown = formatBugReport(draft, Boolean(source), reviewed);

  useEffect(() => {
    dialog.current?.showModal();
  }, []);

  function edit(field: keyof BugReportDraft, value: string) {
    setDraft(current => ({ ...current, [field]: value }));
    setPrivacyReviewed(false);
    if (field === "program" || field === "asset") setScopeReviewed(false);
    setStatus("");
  }

  function appendEvidence(summary: string) {
    const existing = draft.evidence.trimEnd();
    const entry = "Review of supplied HTTP responses\n" + summary;
    if (existing.includes(entry)) return "This summary is already in the draft.";
    const next = existing ? existing + "\n\n" + entry : entry;
    if (next.length > EVIDENCE_LIMIT) return "The evidence field is full. Shorten it before adding the summary.";
    edit("evidence", next);
    return "Summary added to observed evidence.";
  }

  function redact() {
    const next = { ...draft };
    for (const field of Object.keys(next) as (keyof BugReportDraft)[]) {
      const value = redactCommonSecrets(next[field]);
      if ((field === "asset" || field === "program") && next[field] !== value) setScopeReviewed(false);
      next[field] = value;
    }
    setDraft(next);
    setPrivacyReviewed(false);
    setStatus("Common secret patterns redacted. Review the draft for remaining sensitive data.");
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(markdown);
      setStatus("Markdown copied.");
    } catch {
      setStatus("Clipboard unavailable. Select the preview text or download the Markdown file.");
    }
  }

  function download() {
    const url = URL.createObjectURL(new Blob([markdown], { type: "text/markdown;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "hackerone-report-draft.md";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setStatus("Markdown downloaded.");
  }

  const contents = (
    <>
      <header className={styles.header}>
        <div>
          <h2 id="bug-report-title">HackerOne report draft</h2>
          <p>Document your evidence and review it before submitting it to the program.</p>
        </div>
        {onClose
          ? <button type="button" onClick={() => dialog.current?.close()} aria-label="Close report draft"><X size={20}/></button>
          : <Link className={styles.back} href="/">Security dashboard</Link>}
      </header>

      <div className={styles.columns}>
        <div className={styles.editor}>
          <label>Report title<input value={draft.title} onChange={event => edit("title", event.target.value)} maxLength={200}/></label>
          <label>Program name<input value={draft.program} onChange={event => edit("program", event.target.value)} maxLength={200}/></label>
          <label>Affected asset<input value={draft.asset} onChange={event => edit("asset", event.target.value)} maxLength={500}/></label>
          <label>Observed behavior and evidence
            <textarea value={draft.evidence} onChange={event => edit("evidence", event.target.value)} rows={4} maxLength={EVIDENCE_LIMIT}/>
          </label>
          <HttpEvidenceTools onAppend={appendEvidence}/>
          <label>Steps you performed
            <textarea value={draft.validation} onChange={event => edit("validation", event.target.value)} rows={4} maxLength={8000}/>
          </label>
          <label>Confirmed impact
            <textarea value={draft.impact} onChange={event => edit("impact", event.target.value)} rows={3} maxLength={6000}/>
          </label>
          <label>Suggested remediation (optional)
            <textarea value={draft.remediation} onChange={event => edit("remediation", event.target.value)} rows={3} maxLength={6000}/>
          </label>
        </div>

        <div className={styles.review}>
          <fieldset>
            <legend>Before submission</legend>
            <label className={styles.checkbox}>
              <input type="checkbox" checked={scopeReviewed} onChange={event => setScopeReviewed(event.target.checked)}/>
              I checked the program’s current scope and rules for this asset and activity.
            </label>
            <label className={styles.checkbox}>
              <input type="checkbox" checked={privacyReviewed} onChange={event => setPrivacyReviewed(event.target.checked)}/>
              I reviewed the report and removed sensitive data.
            </label>
            <button type="button" onClick={redact}>Redact common secrets</button>
            <p className={styles.readiness}>{reviewed ? "Review checklist complete." : "Draft review pending."}</p>
          </fieldset>
          <label>Markdown preview<textarea readOnly value={markdown} rows={16} spellCheck={false}/></label>
          <div className={styles.actions}>
            <button type="button" onClick={copy}><Clipboard size={15}/> Copy Markdown</button>
            <button type="button" onClick={download}><Download size={15}/> Download draft</button>
          </div>
          <p className={styles.status} role="status">{status}</p>
          <p className={styles.storage}>Download or copy your draft before leaving the editor.</p>
        </div>
      </div>
    </>
  );

  return onClose ? (
    <dialog ref={dialog} onClose={onClose} className={styles.dialog} aria-labelledby="bug-report-title">
      {contents}
    </dialog>
  ) : (
    <main className={styles.workspace} aria-labelledby="bug-report-title">
      {contents}
    </main>
  );
}
