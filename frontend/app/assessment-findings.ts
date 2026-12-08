export type Finding = {
  id?: string;
  title?: string;
  name?: string;
  severity: string;
  evidence?: string;
  detail?: string;
  remediation?: string;
};

export type FindingCategory = "Security" | "Reliability" | "Informational";

type Target = { hostname: string; entry_path?: string | null };

export type AssessmentSnapshot = Target & {
  findings: Finding[];
  pages?: { path: string; status: number }[];
  website_checks?: { id: string; status: string }[];
  crawl?: { pages_inspected: number; crawl_truncated: boolean };
};

const priorities = new Map([["critical", 0], ["high", 1], ["medium", 2], ["low", 3], ["info", 4]]);
const reliability = new Set(["PAGE-NOT-FOUND", "PAGE-SERVER-ERROR", "HTTPS-CONNECTION-FAILED", "WEB-REDIRECT-NO-LOCATION"]);

export function findingTitle(finding: Finding) {
  return finding.title || finding.name || "Untitled finding";
}

export function findingCategory(finding: Finding): FindingCategory {
  if (finding.id && (reliability.has(finding.id) || finding.id.startsWith("PAGE-CONNECTION-"))) return "Reliability";
  if (/^info(?:rmational)?$/i.test(finding.severity)) return "Informational";
  return "Security";
}

export function byPriority(left: Finding, right: Finding) {
  return (priorities.get(left.severity.toLowerCase()) ?? 5) - (priorities.get(right.severity.toLowerCase()) ?? 5);
}

export function sameTarget(left: Target, right: Target) {
  return left.hostname === right.hostname && (left.entry_path ?? null) === (right.entry_path ?? null);
}

function comparisonKey(finding: Finding) {
  if (finding.id?.startsWith("PAGE-CONNECTION-")) {
    const path = (finding.evidence ?? "").match(/^Path (.+): [\w.]+\.$/)?.[1];
    if (path) return "connection:" + path;
  }
  return finding.id ? "id:" + finding.id : "title:" + findingTitle(finding).trim().toLowerCase();
}

export function compareAssessments(previous: AssessmentSnapshot, current: AssessmentSnapshot) {
  if (!sameTarget(previous, current)) throw new Error("Choose an assessment of the same hostname and page scope.");
  const comparable = (snapshot: AssessmentSnapshot) => new Map(snapshot.findings
    .filter(finding => findingCategory(finding) !== "Informational")
    .map(finding => [comparisonKey(finding), finding]));
  const earlier = comparable(previous);
  const latest = comparable(current);
  const newFindings = [...latest.entries()].filter(([key]) => !earlier.has(key)).map(([, finding]) => finding).sort(byPriority);
  const noLongerObserved = [...earlier.entries()].filter(([key]) => !latest.has(key)).map(([, finding]) => finding).sort(byPriority);

  const earlierPages = new Set(previous.pages?.map(page => page.path));
  const latestPages = new Set(current.pages?.map(page => page.path));
  const earlierChecks = new Set(previous.website_checks?.filter(check => check.status !== "not_applicable").map(check => check.id));
  const latestChecks = new Set(current.website_checks?.filter(check => check.status !== "not_applicable").map(check => check.id));
  const coverageChanged = !earlierPages.size || !latestPages.size ||
    earlierPages.size !== latestPages.size || [...earlierPages].some(path => !latestPages.has(path)) ||
    earlierChecks.size !== latestChecks.size || [...earlierChecks].some(id => !latestChecks.has(id)) ||
    Boolean(previous.crawl?.crawl_truncated || current.crawl?.crawl_truncated);

  return {
    newFindings,
    noLongerObserved,
    stillObserved: [...latest.entries()].filter(([key]) => earlier.has(key)).map(([, finding]) => finding).sort(byPriority),
    coverageChanged,
  };
}
