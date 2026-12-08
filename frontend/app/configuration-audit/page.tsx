"use client";

import Link from "next/link";
import { ArrowLeft, Download, FileSearch, Settings2 } from "lucide-react";
import { useState, type ChangeEvent, type FormEvent } from "react";
import type { Check } from "./model";
import { profiles, type AuditProfile } from "./profiles";
import layout from "../project-scan/project.module.css";
import editor from "../code-review/review.module.css";
import styles from "./configuration.module.css";

const LIMIT = 150_000;
const entries = Object.entries(profiles);
const groups = ["Network", "Database", "API"] as const;
const total = entries.reduce((count, [, profile]) => count + profile.checks, 0);

export default function ConfigurationAudit() {
  const [profile, setProfile] = useState<AuditProfile>("compose");
  const [source, setSource] = useState("");
  const [results, setResults] = useState<Check[] | null>(null);
  const [showAll, setShowAll] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");

  function edit(value: string) {
    setSource(value);
    setResults(null);
    setNotice("");
  }

  async function openFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || busy) return;
    if (file.size > LIMIT * 4) {
      setNotice("Choose a smaller file or paste a section of the configuration.");
      return;
    }
    setBusy(true);
    try {
      const contents = await file.text();
      if (contents.length > LIMIT) throw new Error("Choose a smaller file or paste a section of the configuration.");
      edit(contents);
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Could not open the file.");
    } finally {
      setBusy(false);
    }
  }

  async function review(event: FormEvent) {
    event.preventDefault();
    if (busy || !source.trim()) return;
    setBusy(true);
    setResults(null);
    setNotice("");
    setShowAll(false);
    try {
      const { auditConfiguration } = await import("./audit");
      setResults(auditConfiguration(profile, source));
    } catch (error) {
      setNotice(error instanceof Error ? error.message : "Could not review this configuration.");
    } finally {
      setBusy(false);
    }
  }

  function download() {
    if (!results) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify({ profile, checks: results }, null, 2)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "configuration-audit.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const flagged = results?.filter(check => check.count) ?? [];
  const visible = showAll ? results ?? [] : flagged;

  return (
    <main className={layout.workspace}>
      <header className={layout.topbar}>
        <Link href="/"><ArrowLeft size={16}/> Security dashboard</Link>
        <Link href="/project-scan">Project Scanner</Link>
      </header>
      <div className={layout.content}>
        <section className={layout.hero}>
          <div>
            <div className={layout.symbol}><Settings2 size={26}/></div>
            <h1>Configuration Auditor</h1>
            <p>{total} checks across seven network, database, and API formats. Files and pasted text stay in your browser.</p>
          </div>
        </section>
        <form className={`${layout.card} ${editor.editor}`} onSubmit={review}>
          <div className={styles.inputs}>
            <label>Configuration format
              <select value={profile} disabled={busy} onChange={event => {
                setProfile(event.target.value as AuditProfile);
                setResults(null);
                setNotice("");
              }}>
                {groups.map(group => <optgroup key={group} label={group}>
                  {entries.filter(([, details]) => details.group === group).map(([id, details]) => (
                    <option key={id} value={id}>{details.name} ({details.checks} checks)</option>
                  ))}
                </optgroup>)}
              </select>
            </label>
            <label>Open a local file
              <input type="file" accept=".yaml,.yml,.json,.conf,.cnf,.ini,.txt" disabled={busy} onChange={openFile}/>
            </label>
          </div>
          <label>Configuration text
            <textarea rows={12} spellCheck={false} value={source} maxLength={LIMIT} disabled={busy}
              onChange={event => edit(event.target.value)}/>
          </label>
          <div className={editor.controls}>
            <button className={layout.primary} type="submit" disabled={busy || !source.trim()}><FileSearch size={16}/> Review configuration</button>
            <span>{source.length.toLocaleString()} / {LIMIT.toLocaleString()} characters</span>
          </div>
          <p className={editor.status} role="status">{busy ? "Working…" : notice}</p>
        </form>

        {results && (
          <section className={layout.card} aria-labelledby="configuration-findings">
            <div className={layout.resultsHeader}>
              <div><h2 id="configuration-findings">Audit findings</h2><p>{flagged.length} of {results.length} checks flagged something to review.</p></div>
              <button type="button" onClick={download}><Download size={16}/> Export JSON</button>
            </div>
            <p>Review findings against your deployment. The checks evaluate the supplied configuration.</p>
            <label className={styles.toggle}>
              <input type="checkbox" checked={showAll} onChange={event => setShowAll(event.target.checked)}/> Show all checks
            </label>
            {!visible.length && <p>No matching issues were found in the supplied configuration.</p>}
            <ul className={layout.findings}>
              {visible.map(check => (
                <li key={check.id}>
                  <span className={check.count ? layout.medium : layout.review}>{check.count ? "Review" : "No match"}</span>
                  <div className={styles.result}>
                    <h3>{check.title}</h3>
                    {check.count > 0 && <>
                      <p><code>{check.locations.join(" · ")}</code>{check.count > check.locations.length && ` · +${check.count - check.locations.length} more`}</p>
                      <p>{check.remediation}</p>
                    </>}
                  </div>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </main>
  );
}
