"use client";

import Link from "next/link";
import { ArrowLeft, Code2, Download, FileSearch, FolderOpen, LockKeyhole, PackageSearch, ShieldCheck } from "lucide-react";
import { useRef, useState, type InputHTMLAttributes } from "react";
import { checkAdvisories, classify, FILE_LIMIT, inspect, type Dependency, type Finding } from "./scanner";
import styles from "./project.module.css";

type Report = {
  scanned: number;
  skipped: number;
  checked: number;
  totalDependencies: number;
  advisoryLookup: boolean;
  findings: Finding[];
  warnings: string[];
};
const directoryInput = { webkitdirectory: "" } as InputHTMLAttributes<HTMLInputElement>;
const ranking = { high: 0, medium: 1, review: 2 };
const labels = { high: "High", medium: "Medium", review: "Advisory" };

export default function ProjectScan() {
  const folderInput = useRef<HTMLInputElement>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [advisories, setAdvisories] = useState(false);
  const [report, setReport] = useState<Report | null>(null);
  const [filter, setFilter] = useState("all");
  const [limit, setLimit] = useState(50);
  const [progress, setProgress] = useState("");

  function choose(list: FileList | null) {
    if (!list?.length) return;
    setFiles(Array.from(list));
    setReport(null);
  }

  async function scan() {
    const results: Report = { scanned: 0, skipped: 0, checked: 0, totalDependencies: 0, advisoryLookup: advisories, findings: [], warnings: [] };
    const dependencies: Dependency[] = [];
    setReport(null);
    setProgress("Reading project files…");
    setFilter("all");
    setLimit(50);
    for (const file of files) {
      const path = file.webkitRelativePath || file.name;
      if (results.scanned >= FILE_LIMIT || !classify(path, file.size)) {
        results.skipped++;
        continue;
      }
      try {
        const result = inspect(path, await file.text());
        for (const finding of result.findings) results.findings.push(finding);
        for (const dependency of result.dependencies) dependencies.push(dependency);
        if (result.warning) results.warnings.push(result.warning);
        results.scanned++;
        if (results.scanned % 25 === 0) setProgress(`Read ${results.scanned} files…`);
      } catch {
        results.skipped++;
        results.warnings.push(`Could not read ${path}.`);
      }
    }
    if (advisories && dependencies.length) {
      setProgress("Checking dependency advisories…");
      const result = await checkAdvisories(dependencies);
      results.checked = result.checked;
      results.totalDependencies = result.total;
      for (const finding of result.findings) results.findings.push(finding);
      if (result.checked < result.total) {
        results.warnings.push("Advisory coverage is incomplete due to a lookup limit or an unavailable response from OSV.");
      }
    }
    results.findings.sort((a, b) => ranking[a.severity] - ranking[b.severity]);
    setReport(results);
    setProgress("");
  }

  function download() {
    if (!report) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "project-security-report.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const visible = report?.findings.filter(finding => filter === "all" || finding.severity === filter) ?? [];
  return (
    <main className={styles.workspace}>
      <header className={styles.topbar}>
        <Link href="/" className={styles.back}><ArrowLeft size={16}/> Security dashboard</Link>
        <span><LockKeyhole size={14}/> Local file analysis</span>
      </header>

      <div className={styles.content}>
        <section className={styles.hero}>
          <div>
            <div className={styles.symbol}><ShieldCheck size={26}/></div>
            <h1>Project Scanner</h1>
            <p>Review source code for risky patterns and check pinned dependencies for published vulnerabilities.</p>
          </div>
          <div className={styles.illustration}><FileSearch size={86} strokeWidth={1}/></div>
        </section>

        <div className={styles.grid}>
          <section className={styles.card}>
            <h2>Select a project</h2>
            <p>Choose a folder or individual files. Source files are read in your browser.</p>
            <div className={styles.picker}>
              <FolderOpen size={25}/>
              <strong>{files.length ? `${files.length.toLocaleString()} files selected` : "Choose project files"}</strong>
              <div className={styles.actions}>
                <button type="button" disabled={!!progress} onClick={() => folderInput.current?.click()}>Choose folder</button>
                <button type="button" disabled={!!progress} onClick={() => fileInput.current?.click()}>Choose files</button>
              </div>
              <input hidden type="file" multiple ref={folderInput} {...directoryInput} onChange={event => { choose(event.target.files); event.target.value = ""; }}/>
              <input hidden type="file" multiple ref={fileInput} onChange={event => { choose(event.target.files); event.target.value = ""; }}/>
            </div>
            <label className={styles.checkbox}>
              <input type="checkbox" checked={advisories} disabled={!!progress} onChange={event => setAdvisories(event.target.checked)}/>
              <span><strong>Check published dependency advisories</strong><small>Sends package names and versions to OSV.</small></span>
            </label>
            <button className={styles.primary} type="button" disabled={!files.length || !!progress} onClick={scan}><FileSearch size={16}/> Run scan</button>
            <div className={styles.progress} role="status">{progress}</div>
          </section>

          <aside className={styles.card}>
            <h2>Scan coverage</h2>
            <div className={styles.coverage}><Code2 size={20}/><div><strong>Source and configuration</strong><p>Common credential patterns, disabled TLS verification, and selected risky JavaScript and Python calls.</p></div></div>
            <div className={styles.coverage}><PackageSearch size={20}/><div><strong>Dependency advisories</strong><p>npm package-lock.json and exact pins in Python requirements files. Review flagged patterns in context.</p></div></div>
            <p className={styles.note}>Up to 2,500 supported files per scan and 2 MB per file. Generated and vendor directories are skipped.</p>
          </aside>
        </div>

        {report && (
          <section className={styles.card} aria-labelledby="results-title">
            <div className={styles.resultsHeader}>
              <div><h2 id="results-title">Scan results</h2><p>{report.scanned} files scanned · {report.skipped} skipped · {report.findings.length} findings</p></div>
              <button type="button" onClick={download}><Download size={16}/> Export JSON</button>
            </div>
            <p>{report.advisoryLookup ? (report.totalDependencies ? `${report.checked} of ${report.totalDependencies} unique dependency versions checked against OSV.` : "No supported pinned dependencies found.") : "Dependency advisory lookup was off."}</p>
            {report.warnings.length > 0 && <details className={styles.warnings}><summary>{report.warnings.length} coverage notes</summary><ul>{report.warnings.map((warning, i) => <li key={i}>{warning}</li>)}</ul></details>}
            {!report.findings.length && <p className={styles.note}>{report.scanned ? "No findings from the checks completed." : "No supported files could be scanned."}</p>}
            {!!report.findings.length && <>
              <label className={styles.filter}>Show <select value={filter} onChange={event => { setFilter(event.target.value); setLimit(50); }}><option value="all">All findings</option><option value="high">High</option><option value="medium">Medium</option><option value="review">Advisory</option></select></label>
              {!visible.length && <p>No findings match this filter.</p>}
              <ul className={styles.findings}>
                {visible.slice(0, limit).map((finding, index) => (
                  <li key={index}>
                    <span className={styles[finding.severity]}>{labels[finding.severity]}</span>
                    <div>
                      <h3>{finding.title}</h3>
                      <code>{finding.file}{finding.line ? `:${finding.line}` : ""}</code>
                      <p>{finding.remediation}</p>
                      {finding.advisory && <a href={`https://osv.dev/vulnerability/${encodeURIComponent(finding.advisory)}`} target="_blank" rel="noreferrer">{finding.advisory} ↗</a>}
                    </div>
                  </li>
                ))}
              </ul>
              {visible.length > limit && <button type="button" onClick={() => setLimit(limit + 50)}>Show more findings</button>}
            </>}
          </section>
        )}
      </div>
    </main>
  );
}
