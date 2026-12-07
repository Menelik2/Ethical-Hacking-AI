import type { Finding, Severity } from "./scanner";

type SarifLevel = "error" | "warning" | "note";
const levels: Record<Severity, SarifLevel> = { high: "error", medium: "warning", review: "note" };

type ReportInput = {
  findings: Finding[];
  cancelled: boolean;
  scanned: number;
  skipped: number;
  checked: number;
  totalDependencies: number;
  projectFolder?: string;
};

function relativeUri(file: string, projectFolder?: string) {
  const prefix = projectFolder ? projectFolder + "/" : "";
  const relativePath = prefix && file.startsWith(prefix) ? file.slice(prefix.length) : file;
  return relativePath.split("/").map(segment => encodeURIComponent(segment)).join("/");
}

export function toSarif(report: ReportInput) {
  const rules = new Map<string, {
    id: string;
    shortDescription: { text: string };
    defaultConfiguration: { level: SarifLevel };
    help: { text: string };
    helpUri?: string;
  }>();

  const results = report.findings.map(finding => {
    const label = finding.check ?? finding.title;
    const ruleId = finding.advisory
      ? "osv/" + finding.advisory
      : "source/" + label.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    const level = levels[finding.severity];
    if (!rules.has(ruleId)) {
      rules.set(ruleId, {
        id: ruleId,
        shortDescription: { text: finding.advisory ? "Dependency advisory " + finding.advisory : label },
        defaultConfiguration: { level },
        help: { text: finding.remediation },
        ...(finding.advisory && { helpUri: "https://osv.dev/vulnerability/" + encodeURIComponent(finding.advisory) }),
      });
    }
    return {
      ruleId,
      level,
      message: { text: finding.title + ". " + finding.remediation },
      locations: [{
        physicalLocation: {
          artifactLocation: { uri: relativeUri(finding.file, report.projectFolder) },
          ...(finding.line !== undefined && { region: { startLine: finding.line } }),
        },
      }],
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Ethical Hacking AI Project Scanner", rules: [...rules.values()] } },
      properties: {
        cancelled: report.cancelled,
        filesScanned: report.scanned,
        filesSkipped: report.skipped,
        dependencyVersionsChecked: report.checked,
        dependencyVersionsDiscovered: report.totalDependencies,
      },
      results,
    }],
  };
}
