import type { Metadata } from "next";
import ReportWorkspace from "./report-workspace";

export const metadata: Metadata = { title: "HackerOne report draft | Ethical Hacking AI" };

export default function BugReportPage() {
  return <ReportWorkspace source={null}/>;
}
