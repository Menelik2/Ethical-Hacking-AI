"use client";

import Link from "next/link";
import { ArrowLeft, Code2, Download, FileSearch, FolderOpen, LockKeyhole, PackageSearch, ShieldCheck } from "lucide-react";
import { useRef, useState, type InputHTMLAttributes } from "react";
import { checkAdvisories, fileExclusion, FILE_LIMIT, inspect, rules, type Dependency, type Finding } from "./scanner";
import { toSarif } from "./sarif";
import styles from "./project.module.css";

const skipLabels = {
  excludedDirectory: "Excluded directory",
  unsupportedType: "Unsupported file type",
  fileTooLarge: "Over the per-file size limit",
  scanLimit: "Scan file or size limit",
  readError: "Could not read or inspect",
  cancelled: "Unprocessed after cancellation",
};

type Report = {
  scanned: number;
  projectFolder?: string;
  cancelled: boolean;
  skipped: number;
  checked: number;
  totalDependencies: number;
  advisoryLookup: boolean;
  enabledChecks: string[];
  checkCoverage: Record<string, number>;
  skippedByReason: Record<keyof typeof skipLabels, number>;
  findings: Finding[];
  warnings: string[];
};
const BYTE_LIMIT = 100_000_000;
const directoryInput = { webkitdirectory: "" } as InputHTMLAttributes<HTMLInputElement>;
const allChecks = rules.map(rule => rule.title);
const checkGroups = new Map<string, typeof rules>();
for (const rule of rules) {
  const group = rule.group ?? "Core source checks";
  const checks = checkGroups.get(group) ?? [];
  checks.push(rule);
  checkGroups.set(group, checks);
}
const ranking = { high: 0, medium: 1, review: 2 };
const labels = { high: "High", medium: "Medium", review: "Review" };

function dependencyCoverage(report: Report) {
  if (!report.advisoryLookup) return "Dependency advisory lookup was off.";
  if (report.totalDependencies) {
    return `${report.checked} of ${report.totalDependencies} unique dependency versions checked against OSV.`;
  }
  return report.cancelled ? "Dependency lookup did not complete." : "No supported pinned dependencies found.";
}

export default function ProjectScan() {
  const controller = useRef<AbortController | null>(null);
  const folderInput = useRef<HTMLInputElement>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [checkSearch, setCheckSearch] = useState("");
  const [checks, setChecks] = useState(() => new Set(allChecks));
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

  function setCheckSelection(titles: string[], enabled: boolean) {
    setChecks(current => {
      const next = new Set(current);
      for (const title of titles) {
        if (enabled) next.add(title);
        else next.delete(title);
      }
      return next;
    });
  }

  async function scan() {
    if (controller.current) return;
    const run = new AbortController();
    controller.current = run;
    const enabledChecks = allChecks.filter(title => checks.has(title));
    const projectFolder = files[0]?.webkitRelativePath.split("/")[0] || undefined;
    const results: Report = {
      projectFolder,
      scanned: 0, cancelled: false, skipped: 0, checked: 0, totalDependencies: 0,
      advisoryLookup: advisories, enabledChecks, findings: [], warnings: [],
      checkCoverage: Object.fromEntries(enabledChecks.map(title => [title, 0])),
      skippedByReason: { excludedDirectory: 0, unsupportedType: 0, fileTooLarge: 0, scanLimit: 0, readError: 0, cancelled: 0 },
    };
    const dependencies: Dependency[] = [];
    setReport(null);
    setProgress("Reading project files…");
    setFilter("all");
    setLimit(50);
    let bytesRead = 0;
    for (const file of files) {
      if (run.signal.aborted) break;
      const path = file.webkitRelativePath || file.name;
      const exclusion = fileExclusion(path, file.size);
      if (exclusion) {
        results.skippedByReason[exclusion]++;
        continue;
      }
      if (results.scanned >= FILE_LIMIT || bytesRead + file.size > BYTE_LIMIT) {
        results.skippedByReason.scanLimit++;
        continue;
      }
      try {
        bytesRead += file.size;
        const source = await file.text();
        if (run.signal.aborted) break;
        const result = inspect(path, source, checks);
        for (const title of result.appliedChecks) results.checkCoverage[title]++;
        for (const finding of result.findings) results.findings.push(finding);
        for (const dependency of result.dependencies) dependencies.push(dependency);
        if (result.warning) results.warnings.push(result.warning);
        results.scanned++;
        if (results.scanned % 25 === 0) setProgress(`Read ${results.scanned} files…`);
      } catch {
        results.skippedByReason.readError++;
        results.warnings.push(`Could not read ${path}.`);
      }
    }
    results.skipped = files.length - results.scanned;
    results.skippedByReason.cancelled = results.skipped - Object.values(results.skippedByReason).reduce((total, count) => total + count, 0);
    if (advisories && dependencies.length && !run.signal.aborted) {
      setProgress("Checking dependency advisories…");
      const result = await checkAdvisories(dependencies, run.signal);
      results.checked = result.checked;
      results.totalDependencies = result.total;
      for (const finding of result.findings) results.findings.push(finding);
      if (result.checked < result.total && !run.signal.aborted) {
        results.warnings.push("Advisory coverage is incomplete due to a lookup limit or an unavailable response from OSV.");
      }
    }
    results.cancelled = run.signal.aborted;
    if (results.cancelled) results.warnings.push("Scan cancelled. This report covers checks completed before cancellation.");
    controller.current = null;
    results.findings.sort((a, b) => ranking[a.severity] - ranking[b.severity]);
    setReport(results);
    setProgress("");
  }

  function download(format: "json" | "sarif") {
    if (!report) return;
    const data = format === "sarif" ? toSarif(report) : report;
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `project-security-report.${format}`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const query = checkSearch.trim().toLowerCase();
  const matchingGroups = [...checkGroups].map(([group, groupRules]) => ({
    group,
    rules: groupRules.filter(rule => `${group} ${rule.title}`.toLowerCase().includes(query)),
  })).filter(group => group.rules.length);
  const visible = report?.findings.filter(finding => filter === "all" || (filter === "advisory" ? Boolean(finding.advisory) : finding.severity === filter && !finding.advisory)) ?? [];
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
            <div className={styles.actions} style={{ justifyContent: "flex-start" }}>
              <button className={styles.primary} type="button" disabled={!files.length || !!progress || (!checks.size && !advisories)} onClick={scan}><FileSearch size={16}/> Run scan</button>
              {progress && <button type="button" onClick={() => controller.current?.abort()}>Cancel scan</button>}
            </div>
            <div className={styles.progress} role="status">{progress}</div>
          </section>

          <aside className={styles.card}>
            <h2>Scan coverage</h2>
            <div className={styles.coverage}><Code2 size={20}/><div><strong>Source and configuration</strong><p>Review source, secrets, browser settings, containers, CI, and infrastructure configuration.</p></div></div>
            <div className={styles.coverage}><PackageSearch size={20}/><div><strong>Dependency advisories</strong><p>npm lockfiles and shrinkwrap, pnpm lockfiles, and exact pins in Python requirements files. Review flagged patterns in context.</p></div></div>
            <p className={styles.note}>Up to 2,500 supported files, 2 MB per file, and 100 MB total per scan. Generated and vendor directories are skipped.</p>
          </aside>
        </div>

        <details className={`${styles.card} ${styles.checks}`}>
          <summary>Scan checks <span>{checks.size} of {allChecks.length} enabled</span></summary>
          <label className={styles.checkSearch}>
            Search checks
            <input type="search" value={checkSearch} onChange={event => setCheckSearch(event.target.value)} placeholder="Try Docker, credentials, or TLS"/>
          </label>
          <div className={styles.checkActions}>
            <button type="button" disabled={!!progress || checks.size === allChecks.length} onClick={() => setChecks(new Set(allChecks))}>Select all</button>
            <button type="button" disabled={!!progress || !checks.size} onClick={() => setChecks(new Set())}>Clear selection</button>
          </div>
          {!matchingGroups.length && <p role="status">No checks match this search.</p>}
          <div className={styles.checkGrid}>
            {matchingGroups.map(({ group, rules }) => {
              const matchingTitles = rules.map(rule => rule.title);
              const selectedCount = matchingTitles.filter(title => checks.has(title)).length;
              return (
                <fieldset key={group} disabled={!!progress}>
                  <legend>{group}</legend>
                  <div className={styles.groupControl}>
                    <span>{selectedCount} of {matchingTitles.length} enabled</span>
                    <button type="button" onClick={() => setCheckSelection(matchingTitles, selectedCount !== matchingTitles.length)}>
                      {selectedCount === matchingTitles.length ? "Clear shown" : "Select shown"}
                    </button>
                  </div>
                  {rules.map(rule => (
                    <label key={rule.title}>
                      <input type="checkbox" checked={checks.has(rule.title)} onChange={event => setCheckSelection([rule.title], event.target.checked)}/>
                      {rule.title}
                    </label>
                  ))}
                </fieldset>
              );
            })}
          </div>
        </details>

        {report && (
          <section className={styles.card} aria-labelledby="results-title">
            <div className={styles.resultsHeader}>
              <div><h2 id="results-title">Scan results</h2><p>{report.scanned} files scanned · {report.skipped} skipped · {report.findings.length} findings</p></div>
              <div className={styles.actions}>
                <button type="button" onClick={() => download("json")}><Download size={16}/> Export JSON</button>
                <button type="button" onClick={() => download("sarif")}><Download size={16}/> Export SARIF</button>
              </div>
            </div>
            <p>{report.enabledChecks.length} source checks enabled. {dependencyCoverage(report)}</p>
            {(report.enabledChecks.length > 0 || report.skipped > 0) && (
              <details className={styles.reportCoverage}>
                <summary>File and check coverage</summary>
                {report.skipped > 0 && (
                  <table>
                    <thead><tr><th scope="col">Skip reason</th><th scope="col">Files</th></tr></thead>
                    <tbody>
                      {(Object.keys(skipLabels) as (keyof typeof skipLabels)[]).filter(reason => report.skippedByReason[reason] > 0).map(reason => (
                        <tr key={reason}><th scope="row">{skipLabels[reason]}</th><td>{report.skippedByReason[reason]}</td></tr>
                      ))}
                    </tbody>
                  </table>
                )}
                {report.enabledChecks.length > 0 && (
                  <table>
                    <thead><tr><th scope="col">Enabled check</th><th scope="col">Files inspected</th></tr></thead>
                    <tbody>
                      {report.enabledChecks.map(title => <tr key={title}><th scope="row">{title}</th><td>{report.checkCoverage[title]}</td></tr>)}
                    </tbody>
                  </table>
                )}
              </details>
            )}
            {report.warnings.length > 0 && <details className={styles.warnings}><summary>{report.warnings.length} coverage notes</summary><ul>{report.warnings.map((warning, i) => <li key={i}>{warning}</li>)}</ul></details>}
            {!report.findings.length && <p className={styles.note}>{report.scanned ? "No findings from the checks completed." : "No supported files could be scanned."}</p>}
            {!!report.findings.length && <>
              <label className={styles.filter}>Show <select value={filter} onChange={event => { setFilter(event.target.value); setLimit(50); }}><option value="all">All findings</option><option value="high">High</option><option value="medium">Medium</option><option value="review">Review</option><option value="advisory">Advisory</option></select></label>
              {!visible.length && <p>No findings match this filter.</p>}
              <ul className={styles.findings}>
                {visible.slice(0, limit).map((finding, index) => (
                  <li key={index}>
                    <span className={styles[finding.severity]}>{finding.advisory ? "Advisory" : labels[finding.severity]}</span>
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
