"use client";

import Link from "next/link";
import WebsiteChecks, { type WebsiteCheck } from "./website-checks";
import FindingTriage from "./finding-triage";
import PageDiagnostics, { type PageDiagnostic } from "./page-diagnostics";
import AssessmentComparison from "./assessment-comparison";
import { findingTitle, sameTarget, type AssessmentSnapshot } from "./assessment-findings";
import ReportWorkspace, { type ReportSource } from "./bug-report/report-workspace";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import {
  Activity, ArrowUpRight, Shield, ShieldCheck, Globe2, ScanSearch,
  BrainCircuit, BookOpen, Clock3, CircleAlert, CheckCircle2, LockKeyhole,
  ChevronRight, Bell, TerminalSquare, Zap
} from "lucide-react";

const API = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

type ScanResult = AssessmentSnapshot & { page_diagnostics?: PageDiagnostic[]; website_checks?: WebsiteCheck[]; api_inventory?: { path_count:number; operation_count:number; security_scheme_names:string[]; operations_without_declared_security_count:number; external_or_non_https_servers:string[] } | null; api_spec_path?: string | null; crawl?: { pages_inspected:number; page_limit:number; forms_observed:number; password_forms_observed:number; mixed_content_references:number; crawl_truncated:boolean }; summary: { total: number; critical: number; high: number; medium: number; low: number }; tls?: Record<string, string | number | null> };
type ScanHistoryItem = { id: string; hostname: string; entry_path?: string | null; status: string; created_at: string | null; completed_at: string | null; summary?: { total?: number; high?: number } | null };
type AuditItem = { id:number; event_type:string; resource_type:string|null; resource_id:string|null; created_at:string|null };

const navigation = [
  { label: "Overview", Icon: Activity },
  { label: "Asset inventory", Icon: Globe2 },
  { label: "Security scans", Icon: ScanSearch },
  { label: "AI Security Copilot", Icon: BrainCircuit },
  { label: "Learning center", Icon: BookOpen },
] as const;

const demoFindings = [
  { name: "Content Security Policy", host: "demo.acme.test", severity: "High", detail: "Content-Security-Policy header was not detected." },
  { name: "HTTP Strict Transport Security", host: "demo.acme.test", severity: "High", detail: "HSTS header was not detected." },
  { name: "Referrer Policy", host: "demo.acme.test", severity: "Low", detail: "Referrer-Policy header was not detected." }
];

function scanInput(input: string) {
  const value = input.trim();
  const isUrl = value.includes("://");
  if (!value || /[\s?#\\]/.test(value) || (!isUrl && /[/:@]/.test(value))) {
    throw new Error("Enter a hostname or an HTTPS page URL without query parameters or a fragment.");
  }
  const parsed = new URL(isUrl ? value : "https://" + value);
  if (parsed.protocol !== "https:" || parsed.port || parsed.username || parsed.password) {
    throw new Error("Use HTTPS on port 443 without embedded credentials.");
  }
  const hostname = parsed.hostname.replace(/\.$/, "");
  return { hostname, payload: isUrl ? { url: value } : { hostname } };
}

export default function Home() {
  const [target, setTarget] = useState("");
  const [challenge, setChallenge] = useState<{record_name:string;record_value:string;instructions:string}|null>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [reportSource, setReportSource] = useState<ReportSource | null>();
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [active, setActive] = useState("Overview");
  const [copilotQuestion, setCopilotQuestion] = useState("");
  const [copilotAnswer, setCopilotAnswer] = useState("");
  const [copilotBusy, setCopilotBusy] = useState(false);
  const [copilotConfigured, setCopilotConfigured] = useState<boolean | null>(null);
  const [authUser, setAuthUser] = useState<{id:number;email:string;workspace_mode:"beginner"|"professional"}|null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [authMode, setAuthMode] = useState<"login"|"register">("register");
  const [authEmail, setAuthEmail] = useState("");
  const [authPassword, setAuthPassword] = useState("");
  const [workspaceMode, setWorkspaceMode] = useState<"beginner"|"professional">("beginner");
  const [signingOut, setSigningOut] = useState(false);
  const [logoutMessage, setLogoutMessage] = useState("");
  const [authMessage, setAuthMessage] = useState("");
  const [latestScanId, setLatestScanId] = useState<string|null>(null);
  const [scanHistory, setScanHistory] = useState<ScanHistoryItem[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditItem[]>([]);

  useEffect(() => {
    fetch(API + "/api/auth/me", { credentials: "include" })
      .then(async response => { if (!response.ok) throw new Error("Not signed in"); return response.json(); })
      .then(setAuthUser)
      .catch(() => setAuthUser(null))
      .finally(() => setAuthLoading(false));
  }, []);

  useEffect(() => {
    if (!authUser) return;
    fetch(API + "/api/copilot/status", { credentials: "include" })
      .then(response => response.json())
      .then(data => setCopilotConfigured(Boolean(data.configured)))
      .catch(() => setCopilotConfigured(false));
  }, [authUser]);

  useEffect(() => {
    if (!authUser) return;
    let ignore = false;
    setLoadingHistory(true);
    request("/api/scans").then(async (rows: ScanHistoryItem[]) => {
      if (ignore) return;
      setScanHistory(rows);
      const first = rows[0];
      if (first?.status === "completed") {
        const detail = await request("/api/scans/" + first.id);
        if (!ignore && detail.result) {
          setLatestScanId(first.id);
          setScanResult(detail.result);
        }
      }
    }).catch(() => { if (!ignore) setScanHistory([]); })
      .finally(() => { if (!ignore) setLoadingHistory(false); });
    return () => { ignore = true; };
  }, [authUser]);

  useEffect(() => {
    if (!authUser) return;
    request("/api/audit/me").then(setAuditEvents).catch(() => setAuditEvents([]));
  }, [authUser]);

  async function submitAuth(event: FormEvent) {
    event.preventDefault();
    setAuthMessage("");
    try {
      const path = authMode === "register" ? "/api/auth/register" : "/api/auth/login";
      const body = authMode === "register"
        ? { email: authEmail, password: authPassword, workspace_mode: workspaceMode }
        : { email: authEmail, password: authPassword };
      const result = await request(path, body);
      setAuthUser(result.user);
      setAuthPassword("");
    } catch (error) {
      setAuthMessage(error instanceof Error ? error.message : "Could not authenticate.");
    }
  }

  async function signOut() {
    setSigningOut(true);
    setLogoutMessage("");
    try {
      const response = await fetch(API + "/api/auth/logout", { method: "POST", credentials: "include" });
      if (!response.ok && response.status !== 401) throw new Error();
      setAuthUser(null);
      setScanResult(null);
      setLatestScanId(null);
      setScanHistory([]);
      setAuditEvents([]);
    } catch {
      setLogoutMessage("Could not complete sign-out. Try again.");
    } finally {
      setSigningOut(false);
    }
  }

  async function askCopilot(question?: string) {
    const prompt = (question || copilotQuestion).trim();
    if (!prompt || copilotBusy) return;
    setCopilotBusy(true); setCopilotAnswer("");
    try {
      const data = await request("/api/copilot/chat", { question: prompt, scan_id: latestScanId });
      setCopilotAnswer(data.answer || "The AI returned no answer.");
      setCopilotQuestion("");
    } catch (error) {
      setCopilotAnswer(error instanceof Error ? error.message : "Could not contact the AI provider.");
    } finally { setCopilotBusy(false); }
  }

  async function request(path: string, body?: object) {
    const response = await fetch(API + path, {
      method: body ? "POST" : "GET",
      credentials: "include",
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || "Request failed");
    return data;
  }

  async function queueAssessment(payload: { url: string } | { hostname: string }) {
    const queued = await request("/api/scans", payload);
    setLatestScanId(queued.id);
    const item: ScanHistoryItem = {
      id: queued.id, hostname: queued.hostname, entry_path: queued.entry_path, status: queued.status,
      created_at: new Date().toISOString(), completed_at: null,
    };
    setScanHistory(items => [item, ...items]);
    setMessage(queued.entry_path ? "Inspecting the verified page…" : "Running passive site assessment…");
    let result = await request("/api/scans/" + queued.id);
    for (let i = 0; i < 12 && ["queued", "running"].includes(result.status); i++) {
      await new Promise(resolve => setTimeout(resolve, 1000));
      result = await request("/api/scans/" + queued.id);
    }
    setScanHistory(items => items.map(row => row.id === queued.id
      ? { ...row, status: result.status, completed_at: result.completed_at, summary: result.result?.summary }
      : row));
    if (result.status === "completed") { setScanResult(result.result); setMessage("Assessment completed."); }
    else if (result.status === "cancelled") setMessage("Assessment cancelled.");
    else if (result.status === "failed") setMessage(result.error || "Assessment failed. Try again later.");
    else setMessage("Assessment is still processing. Check the assessment history for updates.");
  }

  async function assessTarget(event: FormEvent) {
    event.preventDefault();
    if (busy || loadingHistory) return;
    setBusy(true);
    setMessage("");
    setScanResult(null);
    setLatestScanId(null);
    try {
      const { hostname, payload } = scanInput(target);
      if (challenge) {
        await request("/api/targets/verify", { hostname });
      } else {
        const verified: { hostname: string }[] = await request("/api/targets");
        if (!verified.some(item => item.hostname === hostname)) {
          setChallenge(await request("/api/targets/challenge", { hostname }));
          setMessage("Publish the TXT record, then verify ownership and run the assessment.");
          return;
        }
      }
      setChallenge(null);
      await queueAssessment(payload);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not start the assessment.");
    } finally {
      setBusy(false);
    }
  }

  async function openHistory(item: ScanHistoryItem) {
    if (loadingHistory || busy) return;
    setLoadingHistory(true);
    setMessage("");
    try {
      const detail = await request("/api/scans/" + item.id);
      setLatestScanId(item.id);
      setScanResult(detail.result || null);
      setScanHistory(rows => rows.map(row => row.id === item.id
        ? { ...row, status: detail.status, completed_at: detail.completed_at, summary: detail.result?.summary }
        : row));
      setMessage(detail.result ? "Loaded saved assessment." : `Assessment status: ${detail.status}.`);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not load assessment.");
    } finally {
      setLoadingHistory(false);
    }
  }

  async function loadComparison(scanId: string): Promise<ScanResult> {
    const detail = await request("/api/scans/" + scanId);
    if (detail.status !== "completed" || !detail.result) throw new Error("That assessment has no completed findings to compare.");
    return detail.result;
  }

  if (authLoading) return <main className="auth-shell"><div className="auth-card"><div className="brand-mark"><ShieldCheck size={22}/></div><h1>Loading your workspace…</h1></div></main>;

  if (!authUser) return <main className="auth-shell"><section className="auth-card"><div className="brand-mark"><ShieldCheck size={22}/></div><div className="eyebrow"><span className="pulse"/> DEFENSIVE SECURITY WORKSPACE</div><h1>{authMode === "register" ? "Create your account" : "Welcome back"}</h1><p className="subtitle">Secure your web applications with evidence-based security assessments.</p><form onSubmit={submitAuth} className="auth-form"><label htmlFor="auth-email">Email address</label><input id="auth-email" type="email" autoComplete="email" required value={authEmail} onChange={e=>setAuthEmail(e.target.value)} placeholder="you@example.com"/><label htmlFor="auth-password">Password</label><input id="auth-password" type="password" autoComplete={authMode === "register" ? "new-password" : "current-password"} minLength={authMode === "register" ? 12 : 1} required value={authPassword} onChange={e=>setAuthPassword(e.target.value)} placeholder={authMode === "register" ? "At least 12 characters" : "Your password"}/>{authMode === "register"&&<><label htmlFor="workspace-mode">Workspace experience</label><select id="workspace-mode" value={workspaceMode} onChange={e=>setWorkspaceMode(e.target.value as "beginner"|"professional")}><option value="beginner">Beginner — guided explanations</option><option value="professional">Professional — concise technical view</option></select></>}<button type="submit">{authMode === "register" ? "Create secure account" : "Sign in"}</button>{authMessage&&<p className="message">{authMessage}</p>}</form><p className="auth-switch">{authMode === "register" ? "Already have an account?" : "New to Ethical Hacking AI?"} <button onClick={()=>{setAuthMode(authMode === "register" ? "login" : "register");setAuthMessage("");}}>{authMode === "register" ? "Sign in" : "Create account"}</button></p><p className="helper">Sessions use HttpOnly cookies. Use a unique password and only assess domains you are authorized to test.</p><Link href="/project-scan" className="text-action project-entry">Open Project Scanner <ArrowUpRight size={14}/></Link><Link href="/bug-report" className="text-action project-entry">Draft a HackerOne report <ArrowUpRight size={14}/></Link><Link href="/configuration-audit" className="text-action project-entry">Open Configuration Auditor <ArrowUpRight size={14}/></Link><Link href="/web-testing" className="text-action project-entry">Open Web Application Testing <ArrowUpRight size={14}/></Link><Link href="/cve-review" className="text-action project-entry">Open CVE Review <ArrowUpRight size={14}/></Link></section></main>;

  const findings = scanResult?.findings || demoFindings;
  const diagnosticPages = scanResult?.page_diagnostics ?? scanResult?.pages ?? [];
  const historyIndex = scanHistory.findIndex(item => item.id === latestScanId);
  const earlierScans = scanResult && historyIndex >= 0
    ? scanHistory.slice(historyIndex + 1).filter(item => item.status === "completed" && sameTarget(item, scanResult))
    : [];
  const counts = scanResult?.summary || { critical: 0, high: 2, medium: 1, low: 1 };

  return (
    <main className="shell">
      {reportSource !== undefined && <ReportWorkspace source={reportSource} onClose={() => setReportSource(undefined)}/>}
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark"><ShieldCheck size={22}/></div><div><strong>ETHICAL<span>AI</span></strong><small>WEB SECURITY PLATFORM</small></div></div>
        <div className="workspace-label">WORKSPACE</div>
        <nav>
          {navigation.map(({ label, Icon }) => (
            <button key={label} className={active===label?"nav-item selected":"nav-item"} onClick={()=>setActive(label)}><Icon size={17}/><span>{label}</span>{label==="AI Security Copilot"&&<span className="new-tag">AI</span>}</button>
          ))}
        </nav>
        <div className="sidebar-bottom"><div className="secure-card"><div className="secure-icon"><LockKeyhole size={16}/></div><strong>Stay in scope</strong><p>Only assess websites you own or have permission to test.</p><span><span className="dot"/> Protection active</span></div><div className="profile"><div className="avatar">EH</div><div><strong>{authUser.email}</strong><small>{authUser.workspace_mode} workspace</small></div><ChevronRight size={16}/></div></div>
      </aside>

      <section className="main-area">
        <header className="topbar"><div className="crumb"><span>Workspace</span><ChevronRight size={14}/><strong>{active}</strong></div><div className="top-actions"><Link href="/project-scan" className="text-action">Project Scanner <ArrowUpRight size={14}/></Link><span className="status-pill"><i/> All systems operational</span><button className="icon-button" aria-label="Notifications"><Bell size={18}/></button><button className="signout-button" disabled={signingOut} onClick={signOut}>{signingOut ? "Signing out…" : "Sign out"}</button><div className="avatar small">EH</div></div></header>
        <div className="content">
          {logoutMessage && <p className="message" role="alert">{logoutMessage}</p>}
          <div className="welcome-row"><div><div className="eyebrow"><span className="pulse"/> SECURITY COMMAND CENTER</div><h1>Good evening. <span>Stay one step ahead.</span></h1><p className="subtitle">Your security overview, insights, and authorized assessments in one place.</p></div><button className="date-chip"><Clock3 size={15}/> Live workspace</button></div>

          <div className="hero-card"><div className="hero-glow"/><div className="hero-copy"><div className="hero-label"><Zap size={14}/> AI-POWERED WEB DEFENSE</div><h2>Know your weaknesses.<br/><span>Strengthen your defense.</span></h2><p>Assess your website&apos;s security posture with clear evidence and actionable remediation guidance.</p><a href="#new-scan" className="hero-link">Start a security assessment <ArrowUpRight size={16}/></a></div><div className="hero-graphic"><div className="orbit orbit-one"/><div className="orbit orbit-two"/><div className="shield-graphic"><Shield size={76} strokeWidth={1.1}/><CheckCircle2 size={25} className="shield-check"/></div><div className="orbit-node node-a"/><div className="orbit-node node-b"/><div className="orbit-node node-c"/></div></div>

          <div className="section-heading"><div><h3>Security overview</h3><p>A snapshot of your workspace posture</p></div><span className="updated">Updated just now</span></div>
          <div className="stats-grid">
            <Stat icon={<Globe2/>} label="Protected assets" value={scanResult?1:"—"} note="Verified domains" tone="blue"/>
            <Stat icon={<ScanSearch/>} label="Assessments" value={scanResult?1:"—"} note="Passive checks" tone="violet"/>
            <Stat icon={<CircleAlert/>} label="High risk findings" value={counts.high} note="Review recommended" tone="orange"/>
            <Stat icon={<ShieldCheck/>} label="Security score" value={scanResult?Math.max(0,100-(counts.critical*25+counts.high*15+counts.medium*7+counts.low*2))+"%":"—"} note="Based on latest scan" tone="green"/>
          </div>

          <div className="workspace-grid">
            <section className="panel scan-panel" id="new-scan">
              <div className="panel-heading">
                <div className="panel-icon cyan"><ScanSearch size={18}/></div>
                <div><h3>Verified URL Inspector</h3><p>Inspect a public page on a verified domain</p></div>
              </div>
              <form onSubmit={assessTarget}>
                <label htmlFor="target">Website URL or hostname</label>
                <div className="input-wrap">
                  <Globe2 size={17}/>
                  <input id="target" required value={target} disabled={busy} maxLength={2309}
                    onChange={event => { setTarget(event.target.value); setChallenge(null); setMessage(""); }}
                    placeholder="https://example.com/docs"/>
                  <button type="submit" disabled={busy || loadingHistory || target.trim().length < 3}>{busy ? "Working…" : challenge ? "Verify and inspect" : "Start assessment"}</button>
                </div>
                <p className="helper">An HTTPS URL checks one page. A hostname starts a bounded site assessment. Use a public path without query parameters.</p>
                {challenge && <div className="challenge">
                  <strong>Publish this DNS TXT record</strong>
                  <div><small>Record name</small><code>{challenge.record_name}</code></div>
                  <div><small>Record value</small><code>{challenge.record_value}</code></div>
                </div>}
                {message && <p className="message" role="status">{message}</p>}
              </form>
            </section>

            <section className="panel copilot-panel"><div className="panel-heading"><div className="panel-icon purple"><BrainCircuit size={18}/></div><div><h3>AI Security Copilot</h3><p>Ask questions about web security and your scan evidence</p></div><span className="ai-status"><i/> {copilotConfigured===null?"CHECKING":copilotConfigured?"CONNECTED":"SETUP NEEDED"}</span></div><div className="copilot-prompt"><div className="spark"><BrainCircuit size={18}/></div><div><strong>Evidence-grounded security guidance</strong><p>The assistant explains findings and suggests defensive fixes. It cannot run scans or execute commands.</p></div></div><div className="suggestions"><button onClick={()=>askCopilot("Explain the most important web security headers and how to configure them.")} disabled={copilotBusy}>Explain important security headers <ArrowUpRight size={13}/></button><button onClick={()=>askCopilot("How should I prioritize and remediate the findings from my latest assessment?")} disabled={copilotBusy||!scanResult}>Prioritize my latest scan findings <ArrowUpRight size={13}/></button></div><form className="copilot-chat" onSubmit={e=>{e.preventDefault();askCopilot();}}><input value={copilotQuestion} onChange={e=>setCopilotQuestion(e.target.value)} placeholder="Ask a web security question…" maxLength={4000}/><button type="submit" disabled={copilotBusy||!copilotQuestion.trim()}>{copilotBusy?"Thinking…":"Ask AI"}</button></form>{copilotAnswer&&<div className="copilot-answer"><strong>Copilot response</strong><p>{copilotAnswer}</p></div>}{copilotConfigured===false&&<p className="helper">To activate AI, configure AI_API_KEY in the backend environment. Your key stays on the server.</p>}<div className="copilot-foot"><span><span className="dot"/> Evidence-first guidance</span><span>No autonomous actions</span></div></section>
          </div>

          <section className="panel bug-report-panel" aria-labelledby="configuration-auditor-heading">
            <div>
              <h3 id="configuration-auditor-heading">Configuration Auditor</h3>
              <p>Review network exposure, database settings, and API definitions before deployment.</p>
            </div>
            <Link href="/configuration-audit" className="text-action">Open Configuration Auditor <ArrowUpRight size={15}/></Link>
          </section>

          <section className="panel bug-report-panel" aria-labelledby="web-testing-heading">
            <div>
              <h3 id="web-testing-heading">Web Application Testing</h3>
              <p>Review assessment reports, HAR captures, and security.txt contacts locally.</p>
            </div>
            <Link href="/web-testing" className="text-action">Open Web Application Testing <ArrowUpRight size={15}/></Link>
          </section>

          <section className="panel bug-report-panel" aria-labelledby="cve-review-heading">
            <div>
              <h3 id="cve-review-heading">CVE Review</h3>
              <p>Import scan reports to review affected components and fixed versions.</p>
            </div>
            <Link href="/cve-review" className="text-action">Open CVE Review <ArrowUpRight size={15}/></Link>
          </section>

          <section className="panel bug-report-panel" aria-labelledby="disclosure-heading">
            <div>
              <h3 id="disclosure-heading">Bug bounty reporting</h3>
              <p>Prepare a HackerOne draft from your own evidence or from a verified assessment finding.</p>
            </div>
            <button type="button" className="text-action" onClick={() => setReportSource(null)}>New report draft <ArrowUpRight size={15}/></button>
          </section>

          <section className="panel findings-panel">
            <div className="panel-heading">
              <div className="panel-icon orange"><TerminalSquare size={18}/></div>
              <div>
                <h3>{scanResult ? "Assessment findings" : "Example security findings"}</h3>
                <p>{scanResult ? scanResult.hostname + (scanResult.entry_path || "") : "Illustrative data. Run an assessment to see real results."}</p>
              </div>
              {scanResult && latestScanId && <div className="heading-actions">
                <a className="text-action" href={API + "/api/scans/" + latestScanId + "/report.pdf"}>Download PDF <ArrowUpRight size={15}/></a>
                <a className="text-action" href={API + "/api/scans/" + latestScanId + "/report.json"}>Export JSON <ArrowUpRight size={15}/></a>
              </div>}
            </div>
            {(scanResult?.crawl || scanResult?.api_inventory) && <div className="scan-coverage">
              {scanResult.crawl && <>
                <span><strong>{scanResult.crawl.pages_inspected}</strong> pages inspected</span>
                <span><strong>{scanResult.crawl.forms_observed}</strong> forms observed</span>
                <span><strong>{scanResult.crawl.password_forms_observed}</strong> password forms</span>
                <span><strong>{scanResult.crawl.mixed_content_references}</strong> mixed-content refs</span>
                {scanResult.crawl.crawl_truncated && <span className="coverage-note">Page limit reached</span>}
              </>}
              {scanResult.api_inventory && <>
                <span><strong>{scanResult.api_inventory.operation_count}</strong> API operations inventoried</span>
                <span><strong>{scanResult.api_inventory.security_scheme_names.length}</strong> declared auth schemes</span>
                <span><strong>{scanResult.api_inventory.operations_without_declared_security_count}</strong> operations without declared security</span>
              </>}
            </div>}
            {!!scanResult?.website_checks?.length && <WebsiteChecks key={`checks-${latestScanId}`} checks={scanResult.website_checks}/>}
            <FindingTriage key={`findings-${latestScanId ?? "example"}`} findings={findings} onDraft={scanResult ? finding => setReportSource({
              title: findingTitle(finding),
              asset: "https://" + scanResult.hostname + (scanResult.entry_path || ""),
              evidence: finding.evidence || finding.detail || "",
              remediation: finding.remediation,
            }) : undefined}/>
          </section>
          {scanResult && diagnosticPages.length > 0 && <PageDiagnostics
            key={`diagnostics-${latestScanId}`} hostname={scanResult.hostname} pages={diagnosticPages} onDraft={setReportSource}/>}
          {scanResult && latestScanId && <AssessmentComparison
            key={`comparison-${latestScanId}`} current={scanResult} earlier={earlierScans} load={loadComparison}/>}
          {scanHistory.length > 0 && (
            <section className="panel history-panel">
              <div className="panel-heading">
                <div className="panel-icon cyan"><Clock3 size={18}/></div>
                <div><h3>Assessment history</h3><p>Your saved scans, visible only to your account</p></div>
                <span className="updated">{scanHistory.length} recent</span>
              </div>
              <div className="history-list">
                {scanHistory.slice(0, 8).map(item => (
                  <button className="history-row" type="button" key={item.id} disabled={loadingHistory || busy} onClick={() => openHistory(item)}>
                    <span className="history-domain">{item.hostname}{item.entry_path}</span>
                    <span className={"history-status " + item.status}>{item.status}</span>
                    <span className="history-date">{item.created_at ? new Date(item.created_at).toLocaleString() : "—"}</span>
                    <ArrowUpRight size={14}/>
                  </button>
                ))}
              </div>
            </section>
          )}
          {auditEvents.length>0&&<section className="panel history-panel"><div className="panel-heading"><div className="panel-icon cyan"><LockKeyhole size={18}/></div><div><h3>Security activity</h3><p>Recent account and assessment events</p></div><span className="updated">{auditEvents.length} events</span></div><div className="history-list">{auditEvents.slice(0,6).map(item=><div className="history-row audit-row" key={item.id}><span className="history-domain">{item.event_type.replaceAll("."," · ")}</span><span className="history-date">{item.created_at?new Date(item.created_at).toLocaleString():"—"}</span></div>)}</div></section>}
          <footer><span>ETHICAL HACKING AI <b>•</b> DEFENSIVE SECURITY PLATFORM</span><span><ShieldCheck size={13}/> Built for responsible security testing</span></footer>
        </div>
      </section>
    </main>
  );
}

function Stat({icon,label,value,note,tone}:{icon:ReactNode;label:string;value:string|number;note:string;tone:string}){return <div className="stat-card"><div className={"stat-icon "+tone}>{icon}</div><span className="stat-label">{label}</span><strong>{value}</strong><small>{note}</small></div>}
