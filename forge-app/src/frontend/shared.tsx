import React from "react";
import { invoke } from "@forge/bridge";
import { Box, DynamicTable, Inline, Lozenge, SectionMessage, Stack, Strong, Text, Code, Heading, Link, xcss } from "@forge/react";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface FindingView {
  number: number;
  severity: Severity;
  title: string;
  location: string;
  category: string;
  confidencePercent: number;
  code?: string;
  evidence?: string;
  whyItMatters: string;
  howToFix: string;
  cwe?: string;
  fingerprint: string;
}

export interface ReportView {
  scanId: string;
  createdAt: string;
  target: { kind: string; url?: string; title?: string; repository?: string; author?: string; sourceBranch?: string; targetBranch?: string };
  verdict: "block" | "review" | "pass";
  verdictText: string;
  grade: string;
  score: number;
  headline: string;
  counts: Record<Severity, number>;
  filesScanned: number;
  linesAdded: number;
  dependenciesChecked: number;
  findings: FindingView[];
  notes: string[];
}

export interface ScanSummaryView {
  id: string;
  createdAt: string;
  kind: string;
  title: string;
  url?: string;
  repository?: string;
  verdict: "block" | "review" | "pass";
  grade: string;
  score: number;
  counts: Record<Severity, number>;
}

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

const LOZENGE: Record<Severity, "removed" | "moved" | "inprogress" | "default" | "new"> = {
  critical: "removed",
  high: "removed",
  medium: "moved",
  low: "inprogress",
  info: "default",
};

export const SeverityLozenge = ({ severity }: { severity: Severity }) => (
  <Lozenge appearance={LOZENGE[severity]} isBold={severity === "critical"}>
    {severity}
  </Lozenge>
);

export const VerdictLozenge = ({ verdict, text }: { verdict: ReportView["verdict"]; text?: string }) => (
  <Lozenge appearance={verdict === "block" ? "removed" : verdict === "review" ? "moved" : "success"} isBold>
    {text ?? (verdict === "block" ? "Block merge" : verdict === "review" ? "Review" : "Safe to merge")}
  </Lozenge>
);

const card = xcss({ padding: "space.200", borderRadius: "border.radius.200", backgroundColor: "elevation.surface.raised", boxShadow: "elevation.shadow.raised" });

export const when = (iso: string): string => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
};

export const ErrorBanner = ({ message }: { message: string }) => (
  <SectionMessage appearance="error" title="VibeScan couldn't do that">
    <Text>{message}</Text>
  </SectionMessage>
);

/** Verdict, grade, counts and what was looked at. */
export const ReportHeader = ({ report }: { report: ReportView }) => (
  <Box xcss={card}>
    <Stack space="space.150">
      <Inline space="space.150" alignBlock="center" shouldWrap>
        <VerdictLozenge verdict={report.verdict} text={report.verdictText} />
        <Heading size="small">Grade {report.grade} · {report.score}/100</Heading>
        {report.target.url ? <Link href={report.target.url} openNewTab>{report.target.repository ?? "Pull request"}{report.target.title ? `: ${report.target.title}` : ""}</Link> : <Text>{report.target.title ?? "Pasted code"}</Text>}
      </Inline>
      <Text>{report.headline}</Text>
      <Inline space="space.100" shouldWrap>
        {SEVERITIES.map((s) => (
          <Inline key={s} space="space.050" alignBlock="center">
            <SeverityLozenge severity={s} />
            <Text><Strong>{String(report.counts[s] ?? 0)}</Strong></Text>
          </Inline>
        ))}
      </Inline>
      <Text size="small" color="color.text.subtlest">
        {`${report.filesScanned} files · ${report.linesAdded} added lines · ${report.dependenciesChecked} dependencies checked · scan ${report.scanId.slice(0, 8)} · ${when(report.createdAt)}`}
      </Text>
      {report.notes.map((n, i) => (
        <Text key={i} size="small" color="color.text.subtle">{`Note: ${n}`}</Text>
      ))}
    </Stack>
  </Box>
);

/** One row per finding; the fix and the masked code are in the row, so nothing needs opening. */
export const FindingsTable = ({ findings, emptyText }: { findings: FindingView[]; emptyText?: string }) => (
  <DynamicTable
    caption="Findings"
    head={{
      cells: [
        { key: "severity", content: "Severity", isSortable: true },
        { key: "finding", content: "Finding" },
        { key: "where", content: "Where", isSortable: true },
        { key: "fix", content: "How to fix" },
      ],
    }}
    rows={findings.map((f) => ({
      key: f.fingerprint + String(f.number),
      cells: [
        { key: SEVERITIES.indexOf(f.severity), content: <SeverityLozenge severity={f.severity} /> },
        {
          key: f.title,
          content: (
            <Stack space="space.050">
              <Text><Strong>{f.title}</Strong></Text>
              <Text size="small">{f.whyItMatters}</Text>
              {f.code ? <Code>{f.code}</Code> : null}
              <Text size="small" color="color.text.subtlest">{`${f.category}${f.cwe ? ` · ${f.cwe}` : ""} · confidence ${f.confidencePercent}%`}</Text>
            </Stack>
          ),
        },
        { key: f.location, content: <Code>{f.location}</Code> },
        { key: f.number, content: <Text size="small">{f.howToFix}</Text> },
      ],
    }))}
    rowsPerPage={10}
    emptyView={<Text>{emptyText ?? "No findings. Nothing in the added lines matched a rule."}</Text>}
  />
);

/** invoke() with the shape the resolvers return: the value, or { error } with a message to show. */
export async function call<T>(name: string, payload?: Record<string, unknown>): Promise<T | { error: string }> {
  try {
    return (await invoke(name, payload)) as T | { error: string };
  } catch (e) {
    return { error: e instanceof Error ? e.message : "The request to VibeScan failed." };
  }
}

export const isError = (v: unknown): v is { error: string } => typeof v === "object" && v !== null && "error" in v && typeof (v as { error: unknown }).error === "string";
