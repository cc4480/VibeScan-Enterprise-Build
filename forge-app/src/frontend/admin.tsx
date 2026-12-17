import React, { useEffect, useState } from "react";
import ForgeReconciler, { Heading, Inline, Label, Lozenge, LoadingButton, SectionMessage, Select, Spinner, Stack, Text, Textfield, Toggle, HelperMessage } from "@forge/react";
import { call, isError, ErrorBanner, SEVERITIES, type Severity } from "./shared";

interface Settings { minSeverity: Severity; checkOsv: boolean; labels: string[] }
interface Loaded { settings: Settings; tokens: { github: boolean; bitbucket: boolean } }

const SEV_OPTIONS = SEVERITIES.map((s) => ({ label: `${s[0]!.toUpperCase()}${s.slice(1)} and above`, value: s }));

function TokenRow({ provider, saved, help, onChange }: { provider: "github" | "bitbucket"; saved: boolean; help: string; onChange: (saved: boolean) => void }) {
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const name = provider === "github" ? "GitHub" : "Bitbucket";
  const submit = async (token: string) => {
    setBusy(true);
    setError(null);
    const r = await call<{ saved: boolean }>("setToken", { provider, token });
    setBusy(false);
    if (isError(r)) return setError(r.error);
    setValue("");
    onChange(r.saved);
  };
  return (
    <Stack space="space.075">
      <Inline space="space.100" alignBlock="center">
        <Heading size="xsmall">{`${name} token`}</Heading>
        <Lozenge appearance={saved ? "success" : "default"}>{saved ? "Saved" : "Not set"}</Lozenge>
      </Inline>
      <Label labelFor={`${provider}-token`}>{saved ? `Replace the ${name} token` : `${name} token`}</Label>
      <Textfield id={`${provider}-token`} type="password" value={value} onChange={(e) => setValue(e.target.value)} />
      <HelperMessage>{help}</HelperMessage>
      <Inline space="space.100">
        <LoadingButton appearance="primary" isLoading={busy} isDisabled={!value.trim()} onClick={() => submit(value)}>Save token</LoadingButton>
        {saved ? <LoadingButton appearance="subtle" isLoading={busy} onClick={() => submit("")}>Remove</LoadingButton> : null}
      </Inline>
      {error ? <ErrorBanner message={error} /> : null}
    </Stack>
  );
}

function Admin() {
  const [data, setData] = useState<Loaded | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [labels, setLabels] = useState("");

  useEffect(() => {
    call<Loaded>("getSettings").then((r) => {
      if (isError(r)) return setError(r.error);
      setData(r);
      setLabels(r.settings.labels.join(" "));
    });
  }, []);

  const save = async (patch: Partial<Settings>) => {
    setSaved(false);
    const r = await call<{ settings: Settings }>("saveSettings", patch);
    if (isError(r)) return setError(r.error);
    setData((d) => (d ? { ...d, settings: r.settings } : d));
    setSaved(true);
  };

  if (error && !data) return <ErrorBanner message={error} />;
  if (!data) return <Spinner label="Loading settings" />;

  return (
    <Stack space="space.300">
      <Stack space="space.100">
        <Heading size="medium">VibeScan settings</Heading>
        <Text>Public repositories need no setup. Add a read-only token to scan private repositories or to avoid GitHub's hourly limit for anonymous requests. Tokens are kept in Forge's encrypted secret storage and are never sent back to the browser.</Text>
      </Stack>

      <TokenRow
        provider="github"
        saved={data.tokens.github}
        help="A fine-grained personal access token with read-only access to Pull requests and Contents on the repositories to scan."
        onChange={(s) => setData({ ...data, tokens: { ...data.tokens, github: s } })}
      />
      <TokenRow
        provider="bitbucket"
        saved={data.tokens.bitbucket}
        help="Either email:api-token for an Atlassian API token with Bitbucket read scopes, or a repository access token with Pull requests: Read."
        onChange={(s) => setData({ ...data, tokens: { ...data.tokens, bitbucket: s } })}
      />

      <Stack space="space.100">
        <Heading size="xsmall">Defaults</Heading>
        <Label labelFor="min-sev">Lowest severity the agent reports</Label>
        <Select inputId="min-sev" options={SEV_OPTIONS} value={SEV_OPTIONS.find((o) => o.value === data.settings.minSeverity)} onChange={(o: { value: Severity }) => save({ minSeverity: o.value })} />
        <Inline space="space.100" alignBlock="center">
          <Toggle id="osv" isChecked={data.settings.checkOsv} onChange={() => save({ checkOsv: !data.settings.checkOsv })} />
          <Label labelFor="osv">Check new dependencies against the OSV.dev advisory database</Label>
        </Inline>
        <Label labelFor="labels">Labels on issues VibeScan files (separated by spaces)</Label>
        <Textfield id="labels" value={labels} onChange={(e) => setLabels(e.target.value)} />
        <Inline space="space.100">
          <LoadingButton onClick={() => save({ labels: labels.split(/\s+/).filter(Boolean) })}>Save labels</LoadingButton>
        </Inline>
        {saved ? <SectionMessage appearance="success"><Text>Saved.</Text></SectionMessage> : null}
        {error ? <ErrorBanner message={error} /> : null}
      </Stack>
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <Admin />
  </React.StrictMode>,
);
