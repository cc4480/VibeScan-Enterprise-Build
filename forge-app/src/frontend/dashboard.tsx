import React, { useEffect, useState } from "react";
import ForgeReconciler, {
  Box,
  Button,
  ButtonGroup,
  DonutChart,
  EmptyState,
  Heading,
  Inline,
  Label,
  Link,
  LoadingButton,
  SectionMessage,
  Select,
  Spinner,
  Stack,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  Text,
  TextArea,
  Textfield,
  DynamicTable,
  Strong,
  xcss,
} from "@forge/react";
import { call, isError, ErrorBanner, FindingsTable, ReportHeader, SEVERITIES, SeverityLozenge, VerdictLozenge, when, type ReportView, type ScanSummaryView, type Severity } from "./shared";

type Mode = "pr" | "code";
interface Dashboard { recent: ScanSummaryView[]; ruleCount: number; projectKey: string | null; settings: { minSeverity: Severity } }
interface Filed { created: { key: string; url?: string; title: string; severity: Severity; location: string }[]; alreadyFiled: { key: string; url?: string; title: string }[]; failed: { title: string; reason: string }[]; message: string }
interface RuleRow { id: string; name: string; source: string; severity: Severity; category: string }

const SEV_OPTIONS = SEVERITIES.map((s) => ({ label: `${s[0]!.toUpperCase()}${s.slice(1)} and above`, value: s }));
const panel = xcss({ paddingBlock: "space.200" });

function ScanTab({ onScanned, defaultProject }: { onScanned: () => void; defaultProject: string | null }) {
  const [mode, setMode] = useState<Mode>("pr");
  const [prUrl, setPrUrl] = useState("");
  const [code, setCode] = useState("");
  const [filename, setFilename] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<ReportView | null>(null);
  const [floor, setFloor] = useState<Severity>("low");
  const [projectKey, setProjectKey] = useState(defaultProject ?? "");
  const [fileFloor, setFileFloor] = useState<Severity>("high");
  const [filed, setFiled] = useState<Filed | null>(null);
  const [issueKey, setIssueKey] = useState("");
  const [commented, setCommented] = useState<string | null>(null);

  const scan = async (payload: Record<string, unknown>, label: string) => {
    setBusy(label);
    setError(null);
    setFiled(null);
    setCommented(null);
    const res = await call<ReportView | { error: string }>("scan", payload);
    setBusy(null);
    if (isError(res)) return setError(res.error);
    setReport(res);
    onScanned();
  };

  const fileIssues = async () => {
    if (!report) return;
    setBusy("file");
    setError(null);
    const res = await call<Filed | { error: string }>("fileIssues", { scanId: report.scanId, projectKey, minSeverity: fileFloor });
    setBusy(null);
    if (isError(res)) return setError(res.error);
    setFiled(res);
  };

  const comment = async () => {
    if (!report) return;
    setBusy("comment");
    setError(null);
    const res = await call<{ message: string } | { error: string }>("commentOnIssue", { scanId: report.scanId, issueKey });
    setBusy(null);
    if (isError(res)) return setError(res.error);
    setCommented(res.message);
  };

  const shown = report ? report.findings.filter((f) => SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(floor)) : [];

  return (
    <Box xcss={panel}>
      <Stack space="space.200">
        <ButtonGroup label="What to scan">
          <Button appearance={mode === "pr" ? "primary" : "default"} onClick={() => setMode("pr")}>Pull request link</Button>
          <Button appearance={mode === "code" ? "primary" : "default"} onClick={() => setMode("code")}>Paste code or a diff</Button>
        </ButtonGroup>

        {mode === "pr" ? (
          <Stack space="space.100">
            <Label labelFor="pr-url">GitHub or Bitbucket Cloud pull request</Label>
            <Textfield id="pr-url" placeholder="https://github.com/owner/repo/pull/123" value={prUrl} onChange={(e) => setPrUrl(e.target.value)} />
            <Inline space="space.100">
              <LoadingButton appearance="primary" isLoading={busy === "pr"} isDisabled={!prUrl.trim() || busy !== null} onClick={() => scan({ mode: "pr", prUrl }, "pr")}>Scan pull request</LoadingButton>
              <LoadingButton isLoading={busy === "demo"} isDisabled={busy !== null} onClick={() => scan({ mode: "demo" }, "demo")}>Try the demo pull request</LoadingButton>
            </Inline>
          </Stack>
        ) : (
          <Stack space="space.100">
            <Label labelFor="code">Code, or a unified diff (git diff output)</Label>
            <TextArea id="code" minimumRows={8} resize="vertical" placeholder="Paste a file or the output of git diff" value={code} onChange={(e) => setCode(e.target.value)} />
            <Label labelFor="filename">File name (helps pick the right rules; ignored for diffs)</Label>
            <Textfield id="filename" placeholder="src/server/routes.ts" value={filename} onChange={(e) => setFilename(e.target.value)} />
            <Inline space="space.100">
              <LoadingButton appearance="primary" isLoading={busy === "code"} isDisabled={!code.trim() || busy !== null} onClick={() => scan({ mode: "code", code, filename }, "code")}>Scan code</LoadingButton>
              <LoadingButton isLoading={busy === "demo"} isDisabled={busy !== null} onClick={() => scan({ mode: "demo" }, "demo")}>Try the demo pull request</LoadingButton>
            </Inline>
          </Stack>
        )}

        {error ? <ErrorBanner message={error} /> : null}

        {report ? (
          <Stack space="space.200">
            <Inline space="space.300" alignBlock="start" shouldWrap>
              <Box xcss={xcss({ flexGrow: 1, minWidth: "320px" })}>
                <ReportHeader report={report} />
              </Box>
              {report.findings.length > 0 ? (
                <DonutChart
                  width={300}
                  height={220}
                  title="Findings by severity"
                  data={SEVERITIES.filter((s) => report.counts[s] > 0).map((s) => ({ severity: s, count: report.counts[s] }))}
                  colorAccessor="severity"
                  valueAccessor="count"
                  labelAccessor="severity"
                />
              ) : null}
            </Inline>

            <Inline space="space.100" alignBlock="center">
              <Label labelFor="floor">Show</Label>
              <Select inputId="floor" options={SEV_OPTIONS} value={SEV_OPTIONS.find((o) => o.value === floor)} onChange={(o: { value: Severity }) => setFloor(o.value)} />
            </Inline>
            <FindingsTable findings={shown} />

            {report.findings.length > 0 ? (
              <Stack space="space.100">
                <Heading size="xsmall">Track the fixes in Jira</Heading>
                <Inline space="space.100" alignBlock="end" shouldWrap>
                  <Stack space="space.050">
                    <Label labelFor="project">Project key</Label>
                    <Textfield id="project" width={120} placeholder="SEC" value={projectKey} onChange={(e) => setProjectKey(e.target.value.toUpperCase())} />
                  </Stack>
                  <Stack space="space.050">
                    <Label labelFor="file-floor">Findings to file</Label>
                    <Select inputId="file-floor" options={SEV_OPTIONS} value={SEV_OPTIONS.find((o) => o.value === fileFloor)} onChange={(o: { value: Severity }) => setFileFloor(o.value)} />
                  </Stack>
                  <LoadingButton appearance="primary" isLoading={busy === "file"} isDisabled={!projectKey.trim() || busy !== null} onClick={fileIssues}>Create Jira issues</LoadingButton>
                </Inline>
                <Inline space="space.100" alignBlock="end" shouldWrap>
                  <Stack space="space.050">
                    <Label labelFor="issue">Or post the summary on an issue</Label>
                    <Textfield id="issue" width={160} placeholder="SEC-42" value={issueKey} onChange={(e) => setIssueKey(e.target.value.toUpperCase())} />
                  </Stack>
                  <LoadingButton isLoading={busy === "comment"} isDisabled={!issueKey.trim() || busy !== null} onClick={comment}>Add comment</LoadingButton>
                </Inline>
                {filed ? (
                  <SectionMessage appearance={filed.failed.length ? "warning" : "success"} title={filed.message}>
                    <Stack space="space.050">
                      {filed.created.map((c) => (
                        <Inline key={c.key} space="space.100" alignBlock="center">
                          <SeverityLozenge severity={c.severity} />
                          {c.url ? <Link href={c.url} openNewTab>{c.key}</Link> : <Text>{c.key}</Text>}
                          <Text>{c.title}</Text>
                        </Inline>
                      ))}
                      {filed.alreadyFiled.map((c) => (
                        <Text key={c.key}>{`Already filed: ${c.key} (${c.title})`}</Text>
                      ))}
                      {filed.failed.map((c, i) => (
                        <Text key={i}>{`Not filed: ${c.title}. ${c.reason}`}</Text>
                      ))}
                    </Stack>
                  </SectionMessage>
                ) : null}
                {commented ? <SectionMessage appearance="success"><Text>{commented}</Text></SectionMessage> : null}
              </Stack>
            ) : null}
          </Stack>
        ) : busy ? null : (
          <EmptyState
            header="Review a pull request before it merges"
            description="VibeScan reads only the lines a change adds and flags leaked keys, injection, risky CI and container settings, and new dependencies with known vulnerabilities or lookalike names. Try the demo to see a full report."
          />
        )}
      </Stack>
    </Box>
  );
}

function HistoryTab({ recent, onOpen }: { recent: ScanSummaryView[]; onOpen: (id: string) => void }) {
  return (
    <Box xcss={panel}>
      <DynamicTable
        caption="Recent scans"
        head={{ cells: [{ key: "when", content: "When" }, { key: "what", content: "What" }, { key: "verdict", content: "Verdict" }, { key: "found", content: "Critical / high / medium" }, { key: "open", content: "" }] }}
        rows={recent.map((s) => ({
          key: s.id,
          cells: [
            { key: s.createdAt, content: <Text>{when(s.createdAt)}</Text> },
            { key: s.title, content: s.url ? <Link href={s.url} openNewTab>{`${s.repository ? `${s.repository}: ` : ""}${s.title}`}</Link> : <Text>{s.title}</Text> },
            { key: s.score, content: <Inline space="space.050"><VerdictLozenge verdict={s.verdict} /><Text>{`${s.grade} · ${s.score}`}</Text></Inline> },
            { key: s.counts.critical * 100 + s.counts.high, content: <Text>{`${s.counts.critical} / ${s.counts.high} / ${s.counts.medium}`}</Text> },
            { key: "open", content: <Button appearance="subtle" onClick={() => onOpen(s.id)}>Open</Button> },
          ],
        }))}
        rowsPerPage={10}
        emptyView={<Text>No scans yet.</Text>}
      />
    </Box>
  );
}

function RulesTab() {
  const [rules, setRules] = useState<RuleRow[] | null>(null);
  useEffect(() => {
    call<{ rules: RuleRow[] } | { error: string }>("listRules").then((r) => setRules(isError(r) ? [] : r.rules));
  }, []);
  if (!rules) return <Spinner label="Loading rules" />;
  return (
    <Box xcss={panel}>
      <Stack space="space.100">
        <Text>{`${rules.length} passive checks. Each one looks only at lines the change adds, so existing code doesn't block a new pull request.`}</Text>
        <DynamicTable
          caption="Rules"
          head={{ cells: [{ key: "sev", content: "Severity", isSortable: true }, { key: "name", content: "Check", isSortable: true }, { key: "kind", content: "Kind", isSortable: true }, { key: "cat", content: "Category", isSortable: true }] }}
          rows={rules.map((r) => ({
            key: r.id,
            cells: [
              { key: SEVERITIES.indexOf(r.severity), content: <SeverityLozenge severity={r.severity} /> },
              { key: r.name, content: <Text>{r.name}</Text> },
              { key: r.source, content: <Text>{r.source}</Text> },
              { key: r.category, content: <Text>{r.category}</Text> },
            ],
          }))}
          rowsPerPage={20}
        />
      </Stack>
    </Box>
  );
}

function App() {
  const [data, setData] = useState<Dashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [opened, setOpened] = useState<ReportView | null>(null);
  const [tab, setTab] = useState(0);

  const load = async () => {
    const res = await call<Dashboard | { error: string }>("getDashboard");
    if (isError(res)) setError(res.error);
    else setData(res);
  };
  useEffect(() => {
    load();
  }, []);

  const open = async (id: string) => {
    const res = await call<ReportView | { error: string }>("getScan", { scanId: id });
    if (isError(res)) setError(res.error);
    else setOpened(res);
  };

  if (error && !data) return <ErrorBanner message={error} />;
  if (!data) return <Spinner label="Loading VibeScan" />;

  return (
    <Stack space="space.200">
      <Stack space="space.050">
        <Heading size="large">VibeScan</Heading>
        <Text>
          Passive security review for pull requests: <Strong>{`${data.ruleCount} checks`}</Strong> for leaked secrets, injection, risky CI and container settings, and dependencies. Ask the VibeScan agent in Rovo, or scan here.
        </Text>
      </Stack>
      <Tabs id="vibescan-tabs" selected={tab} onChange={(i: number) => setTab(i)}>
        <TabList>
          <Tab>Scan</Tab>
          <Tab>{`History (${data.recent.length})`}</Tab>
          <Tab>Rules</Tab>
        </TabList>
        <TabPanel>
          <ScanTab onScanned={load} defaultProject={data.projectKey} />
        </TabPanel>
        <TabPanel>
          <Stack space="space.200">
            <HistoryTab recent={data.recent} onOpen={open} />
            {opened ? (
              <Stack space="space.150">
                <ReportHeader report={opened} />
                <FindingsTable findings={opened.findings} />
              </Stack>
            ) : null}
          </Stack>
        </TabPanel>
        <TabPanel>
          <RulesTab />
        </TabPanel>
      </Tabs>
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
