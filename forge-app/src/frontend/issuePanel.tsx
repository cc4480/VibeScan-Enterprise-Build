import React, { useEffect, useState } from "react";
import ForgeReconciler, { Button, Inline, LoadingButton, SectionMessage, Spinner, Stack, Text, Textfield, Label, Link, Strong } from "@forge/react";
import { call, isError, ErrorBanner, FindingsTable, ReportHeader, type ReportView, type ScanSummaryView } from "./shared";

interface IssueContext { issueKey: string | null; scans: ScanSummaryView[]; pullRequests: string[]; latest: ReportView | null }

function Panel() {
  const [ctx, setCtx] = useState<IssueContext | null>(null);
  const [report, setReport] = useState<ReportView | null>(null);
  const [prUrl, setPrUrl] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  useEffect(() => {
    call<IssueContext>("getIssueContext").then((r) => {
      if (isError(r)) return setError(r.error);
      setCtx(r);
      setReport(r.latest);
      if (r.pullRequests[0]) setPrUrl(r.pullRequests[0]);
    });
  }, []);

  const scan = async (payload: Record<string, unknown>, label: string) => {
    setBusy(label);
    setError(null);
    setDone(null);
    const r = await call<ReportView>("scan", payload);
    setBusy(null);
    if (isError(r)) return setError(r.error);
    setReport(r);
  };

  const comment = async () => {
    if (!report) return;
    setBusy("comment");
    const r = await call<{ message: string }>("commentOnIssue", { scanId: report.scanId });
    setBusy(null);
    if (isError(r)) return setError(r.error);
    setDone(r.message);
  };

  if (!ctx && !error) return <Spinner label="Loading VibeScan" />;

  return (
    <Stack space="space.150">
      {ctx && ctx.pullRequests.length > 1 ? (
        <Inline space="space.100" shouldWrap>
          <Text>Pull requests on this issue:</Text>
          {ctx.pullRequests.map((u) => (
            <Button key={u} appearance="subtle" onClick={() => setPrUrl(u)}>{u.replace(/^https:\/\/(www\.)?/, "")}</Button>
          ))}
        </Inline>
      ) : null}
      <Label labelFor="panel-pr">Pull request to review</Label>
      <Textfield id="panel-pr" placeholder="https://github.com/owner/repo/pull/123" value={prUrl} onChange={(e) => setPrUrl(e.target.value)} />
      <Inline space="space.100">
        <LoadingButton appearance="primary" isLoading={busy === "pr"} isDisabled={!prUrl.trim() || busy !== null} onClick={() => scan({ mode: "pr", prUrl }, "pr")}>Scan</LoadingButton>
        <LoadingButton isLoading={busy === "demo"} isDisabled={busy !== null} onClick={() => scan({ mode: "demo" }, "demo")}>Try the demo</LoadingButton>
        {report ? <LoadingButton isLoading={busy === "comment"} isDisabled={busy !== null} onClick={comment}>Post summary as a comment</LoadingButton> : null}
      </Inline>
      {error ? <ErrorBanner message={error} /> : null}
      {done ? <SectionMessage appearance="success"><Text>{done}</Text></SectionMessage> : null}
      {report ? (
        <Stack space="space.150">
          <ReportHeader report={report} />
          <FindingsTable findings={report.findings.slice(0, 30)} />
        </Stack>
      ) : (
        <Text>
          Scan the pull request for this work before it merges. <Strong>Tip:</Strong> in Rovo chat, ask the VibeScan agent to "review the pull request on this issue".
        </Text>
      )}
      {ctx && ctx.scans.length > 1 ? (
        <Text size="small">{`${ctx.scans.length} scans are linked to ${ctx.issueKey}. All scans are on the VibeScan page under Apps.`}</Text>
      ) : null}
      {report?.target.url ? <Link href={report.target.url} openNewTab>Open the pull request</Link> : null}
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <Panel />
  </React.StrictMode>,
);
