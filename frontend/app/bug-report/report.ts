export type BugReportDraft = {
  title: string;
  program: string;
  asset: string;
  evidence: string;
  validation: string;
  impact: string;
  remediation: string;
};

export function redactCommonSecrets(text: string) {
  return text
    .replace(/^([ \t]*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)[ \t]*:)[ \t]*[^\r\n]*/gim, "$1 [REDACTED]")
    .replace(/\bhttps?:\/\/[^\s<>"'`]+/gi, url =>
      url.replace(/^(https?:\/\/)[^/@]+@/i, "$1[REDACTED]@").replace(/[?#].*$/, "?[REDACTED]")
    )
    .replace(/^(\s*(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+\/[^\s?#]*)(?:[?#]\S+)/gm, "$1?[REDACTED]")
    .replace(/-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z]+ )*PRIVATE KEY-----/g, "[REDACTED PRIVATE KEY]")
    .replace(/\b(?:gh[pousr]_[\da-z]{30,}|github_pat_[\da-z_]{30,}|sk_live_[\da-z]{16,}|npm_[\da-z]{36}|xox[baprs]-[\da-z-]{15,})\b/gi, "[REDACTED TOKEN]");
}

function codeBlock(text: string) {
  const longest = Math.max(2, ...(text.match(/`+/g) ?? []).map(run => run.length));
  const fence = "`".repeat(longest + 1);
  return [fence, text, fence].join("\n");
}

export function formatBugReport(draft: BugReportDraft, fromScan: boolean, reviewed: boolean) {
  const title = draft.title.trim() || "Untitled security report";
  const sections = [
    "# " + title,
    ...(!reviewed ? ["**Draft for review.** Confirm scope, evidence, and impact before submission."] : []),
    "## Program and affected asset",
    `Program: ${draft.program.trim() || "[Add the program name]"}\n\nAsset: ${draft.asset.trim() || "[Add the affected asset]"}`,
    "## Observed behavior",
    ...(fromScan ? ["Initial observation from a passive website assessment. Use the validation and impact sections to record what you independently confirmed."] : []),
    draft.evidence.trim() ? codeBlock(draft.evidence.trim()) : "[Describe the observed behavior and add redacted evidence.]",
    "## Steps you performed",
    draft.validation.trim() || "[Record the exact steps you performed within the program's rules.]",
    "## Confirmed impact",
    draft.impact.trim() || "[Describe the impact demonstrated by your validation.]",
  ];

  if (draft.remediation.trim()) sections.push("## Suggested remediation", draft.remediation.trim());

  return sections.join("\n\n") + "\n";
}
