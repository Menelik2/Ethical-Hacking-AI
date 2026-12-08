"use client";

import { useState } from "react";
import { ArrowUpRight, ChevronRight } from "lucide-react";
import { byPriority, findingCategory, findingTitle, type Finding } from "./assessment-findings";

const PAGE_SIZE = 8;
const categories = ["Security", "Reliability", "Informational"];
const severities = ["Critical", "High", "Medium", "Low", "Info"];

export default function FindingTriage({ findings, onDraft }: { findings: Finding[]; onDraft?: (finding: Finding) => void }) {
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("");
  const [limit, setLimit] = useState(PAGE_SIZE);
  const query = search.trim().toLowerCase();
  const matching = findings.filter(finding =>
    (!category || findingCategory(finding) === category) &&
    (!severity || finding.severity.toLowerCase() === severity.toLowerCase()) &&
    (!query || [findingTitle(finding), finding.id, finding.evidence, finding.detail, finding.remediation]
      .some(value => value?.toLowerCase().includes(query)))
  ).sort(byPriority);

  return (
    <>
      <div className="triage-controls">
        <label>Search findings
          <input type="search" value={search} onChange={event => { setSearch(event.target.value); setLimit(PAGE_SIZE); }}/>
        </label>
        <label>Category
          <select value={category} onChange={event => { setCategory(event.target.value); setLimit(PAGE_SIZE); }}>
            <option value="">All categories</option>
            {categories.map(value => <option key={value}>{value}</option>)}
          </select>
        </label>
        <label>Severity
          <select value={severity} onChange={event => { setSeverity(event.target.value); setLimit(PAGE_SIZE); }}>
            <option value="">All severities</option>
            {severities.map(value => <option key={value}>{value}</option>)}
          </select>
        </label>
      </div>
      <p className="triage-count" role="status">{matching.length} of {findings.length} findings</p>
      <div className="findings-list">
        {matching.slice(0, limit).map((finding, index) => (
          <details className="website-finding" key={finding.id || index}>
            <summary className="finding">
              <span className={"severity " + finding.severity.toLowerCase()}/>
              <strong className="finding-main">{findingTitle(finding)}</strong>
              <span className={"severity-label " + finding.severity.toLowerCase()}>{finding.severity}</span>
              <ChevronRight size={15} className="finding-arrow"/>
            </summary>
            <div className="website-finding-body">
              <p>{findingCategory(finding)} · {finding.evidence || finding.detail || "Evidence unavailable."}</p>
              {finding.remediation && <p><strong>Remediation</strong> {finding.remediation}</p>}
              {onDraft && (finding.evidence || finding.detail) && (
                <button type="button" className="text-action" onClick={() => onDraft(finding)}>Draft HackerOne report <ArrowUpRight size={15}/></button>
              )}
            </div>
          </details>
        ))}
      </div>
      {matching.length > limit && (
        <button type="button" className="signout-button triage-more" onClick={() => setLimit(limit + PAGE_SIZE)}>Show more findings</button>
      )}
    </>
  );
}
