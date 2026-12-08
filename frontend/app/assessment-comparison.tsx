"use client";

import { useState, type FormEvent } from "react";
import { Activity } from "lucide-react";
import { compareAssessments, findingTitle, type AssessmentSnapshot, type Finding } from "./assessment-findings";

type Baseline = { id: string; completed_at: string | null; created_at: string | null };
type Props = {
  current: AssessmentSnapshot;
  earlier: Baseline[];
  load: (scanId: string) => Promise<AssessmentSnapshot>;
};

export default function AssessmentComparison({ current, earlier, load }: Props) {
  const [chosen, setChosen] = useState("");
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState("");
  const [comparison, setComparison] = useState<ReturnType<typeof compareAssessments> | null>(null);
  const baseline = earlier.find(item => item.id === chosen) ?? earlier[0];

  async function compare(event: FormEvent) {
    event.preventDefault();
    if (!baseline || loading) return;
    setLoading(true);
    setMessage("");
    setComparison(null);
    try {
      setComparison(compareAssessments(await load(baseline.id), current));
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not compare these assessments.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="panel history-panel" aria-labelledby="comparison-heading">
      <div className="panel-heading">
        <div className="panel-icon cyan"><Activity size={18}/></div>
        <div><h3 id="comparison-heading">Compare assessments</h3><p>Track changes against another completed scan of this target.</p></div>
      </div>
      {baseline ? (
        <form className="triage-controls comparison-form" onSubmit={compare}>
          <label>Baseline assessment
            <select disabled={loading} value={baseline.id} onChange={event => {
              setChosen(event.target.value); setComparison(null); setMessage("");
            }}>
              {earlier.map(item => {
                const timestamp = item.completed_at ?? item.created_at;
                return <option key={item.id} value={item.id}>{timestamp ? new Date(timestamp).toLocaleString() : item.id}</option>;
              })}
            </select>
          </label>
          <button type="submit" className="signout-button" disabled={loading}>{loading ? "Comparing…" : "Compare findings"}</button>
        </form>
      ) : <p className="triage-count">Run a second assessment of the same website or page to compare results.</p>}
      {message && <p className="message" role="alert">{message}</p>}
      {comparison && baseline && (
        <div className="comparison-results">
          <p role="status">{comparison.newFindings.length} newly observed · {comparison.noLongerObserved.length} no longer observed · {comparison.stillObserved.length} still observed</p>
          {comparison.coverageChanged && <p>Scan coverage differs or was limited. Review the pages and completed checks before deciding whether a finding is resolved.</p>}
          <div className="comparison-columns">
            <Changes label="Newly observed" findings={comparison.newFindings}/>
            <Changes label="Still observed" findings={comparison.stillObserved}/>
            <Changes label="No longer observed" findings={comparison.noLongerObserved}/>
          </div>
        </div>
      )}
    </section>
  );
}

function Changes({ label, findings }: { label: string; findings: Finding[] }) {
  return (
    <section>
      <h4>{label}</h4>
      {findings.length ? <ul>
        {findings.map((finding, index) => (
          <li key={`${finding.id ?? findingTitle(finding)}-${index}`}>
            <strong>{findingTitle(finding)}</strong> <span>· {finding.severity}</span>
            {(finding.evidence || finding.detail) && <p>{finding.evidence || finding.detail}</p>}
          </li>
        ))}
      </ul> : <p>No changes in this group.</p>}
    </section>
  );
}
