"use client";

import Link from "next/link";
import { ArrowLeft, Code2, Download, ScanSearch } from "lucide-react";
import { useRef, useState, type FormEvent } from "react";
import type { CodeFinding, Language } from "./analyze";
import layout from "../project-scan/project.module.css";
import styles from "./review.module.css";

const LIMIT = 100_000;
const languages: Record<Language, string> = { ts: "TypeScript", tsx: "TypeScript with JSX", js: "JavaScript", jsx: "JavaScript with JSX" };

export default function CodeReview() {
  const editor = useRef<HTMLTextAreaElement>(null);
  const [code, setCode] = useState("");
  const [language, setLanguage] = useState<Language>("ts");
  const [findings, setFindings] = useState<CodeFinding[] | null>(null);
  const [filter, setFilter] = useState<"All" | CodeFinding["category"]>("All");
  const [running, setRunning] = useState(false);
  const [message, setMessage] = useState("");

  async function analyze(event: FormEvent) {
    event.preventDefault();
    if (!code.trim() || running) return;
    setRunning(true);
    setFindings(null);
    setFilter("All");
    setMessage("");
    try {
      const { reviewCode } = await import("./analyze");
      setFindings(reviewCode(code, language));
    } catch (error) {
      if (error instanceof SyntaxError) {
        const line = (error as SyntaxError & { loc?: { line: number } }).loc?.line;
        setMessage(line
          ? `Could not parse ${languages[language]} near line ${line}. Check the language and syntax.`
          : `Could not parse ${languages[language]}. Check the language and syntax.`);
      } else {
        setMessage("Could not review this snippet. Try a smaller section.");
      }
    } finally {
      setRunning(false);
    }
  }

  function jump(finding: CodeFinding) {
    const input = editor.current;
    if (!input) return;
    const lines = input.value.split("\n");
    const line = lines[finding.line - 1];
    if (line === undefined) return;
    const start = lines.slice(0, finding.line - 1).reduce((offset, text) => offset + text.length + 1, 0);
    input.focus();
    input.setSelectionRange(start, start + line.length);
  }

  function exportFindings() {
    if (!findings) return;
    const data = new Blob([JSON.stringify({ language, findings }, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(data);
    const link = document.createElement("a");
    link.href = url;
    link.download = "code-review-findings.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const visible = findings?.filter(finding => filter === "All" || filter === finding.category) ?? [];

  return (
    <main className={layout.workspace}>
      <header className={layout.topbar}>
        <Link href="/project-scan"><ArrowLeft size={16}/> Project Scanner</Link>
        <span>Local code review</span>
      </header>
      <div className={layout.content}>
        <section className={layout.hero}>
          <div>
            <div className={layout.symbol}><Code2 size={26}/></div>
            <h1>Function Reviewer</h1>
            <p>Check JavaScript and TypeScript for selected security risks and logic errors. The source stays in your browser.</p>
          </div>
        </section>

        <form className={`${layout.card} ${styles.editor}`} onSubmit={analyze}>
          <label className={styles.language}>Language
            <select value={language} disabled={running} onChange={event => { setLanguage(event.target.value as Language); setFindings(null); setMessage(""); }}>
              {Object.entries(languages).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
            </select>
          </label>
          <label>Source code
            <textarea ref={editor} value={code} disabled={running} spellCheck={false} rows={12} maxLength={LIMIT}
              onChange={event => { setCode(event.target.value); setFindings(null); setMessage(""); }}/>
          </label>
          <div className={styles.controls}>
            <button type="submit" className={layout.primary} disabled={!code.trim() || running}><ScanSearch size={16}/> Review code</button>
            <span>{code.length.toLocaleString()} / {LIMIT.toLocaleString()} characters</span>
          </div>
          <p className={styles.status} role="status">{running ? "Reviewing code…" : message}</p>
        </form>

        {findings && (
          <section className={layout.card} aria-labelledby="code-review-results">
            <div className={layout.resultsHeader}>
              <div>
                <h2 id="code-review-results">Review findings</h2>
                <p>{findings.length} {findings.length === 1 ? "finding" : "findings"} from the supported checks. Review each in context.</p>
              </div>
              {findings.length > 0 && <button type="button" onClick={exportFindings}><Download size={16}/> Export JSON</button>}
            </div>
            {findings.length > 0 && (
              <label className={layout.filter}>Show
                <select value={filter} onChange={event => setFilter(event.target.value as typeof filter)}>
                  <option value="All">All findings</option>
                  <option value="Security">Security</option>
                  <option value="Correctness">Correctness</option>
                </select>
              </label>
            )}
            {visible.length === 0 && <p>{findings.length ? "No findings in this category." : "None of the supported patterns were found."}</p>}
            <ul className={layout.findings}>
              {visible.map(finding => (
                <li key={`${finding.id}-${finding.line}-${finding.column}`}>
                  <span className={finding.category === "Security" ? layout.high : layout.review}>{finding.category}</span>
                  <div className={styles.finding}>
                    <h3>{finding.title}</h3>
                    <p>{finding.functionName ?? "Top level"}</p>
                    <button type="button" onClick={() => jump(finding)}>Line {finding.line}, column {finding.column}</button>
                    <p>{finding.remediation}</p>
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
