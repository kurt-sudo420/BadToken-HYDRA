import { useData } from "../data";
import { Callout, KeyValue, Page, Segmented, Tag } from "../components/kit";
import { DEFAULT_PREFS, setPrefs, usePrefs } from "../lib/prefs";
import { NAV_ITEMS } from "../components/Shell";

function Section({ title, children, tag }: { title: string; children: React.ReactNode; tag?: React.ReactNode }) {
  return <section className="card settings-section"><header className="card-head"><div><h2>{title}</h2></div>{tag}</header><div className="card-body">{children}</div></section>;
}
function Row({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return <div className="setting-row"><div><div className="strong">{label}</div>{hint && <div className="muted text-[12.5px]">{hint}</div>}</div><div>{children}</div></div>;
}

export function Settings() {
  const d = useData();
  const p = usePrefs();
  const profiles = d.catalog?.profiles ?? [];
  return <Page title="Settings" description="Interface preferences are stored in this browser only. Assessment, budget and verification settings are server-side; they are shown here read-only with where to change them.">
    <div className="grid-2">
      <Section title="Appearance">
        <Row label="Theme" hint="Dark is the default; the light theme uses the same validated chart palette, re-stepped for a light surface."><Segmented label="Theme" value={p.theme} onChange={(theme) => setPrefs({ theme })} options={[{ value: "dark", label: "Dark" }, { value: "light", label: "Light" }]} /></Row>
        <Row label="Density"><Segmented label="Density" value={p.density} onChange={(density) => setPrefs({ density })} options={[{ value: "compact", label: "Compact" }, { value: "comfortable", label: "Comfortable" }]} /></Row>
        <Row label="Navigation"><Segmented label="Navigation" value={p.sidebar} onChange={(sidebar) => setPrefs({ sidebar })} options={[{ value: "full", label: "Full" }, { value: "compact", label: "Icons only" }]} /></Row>
        <Row label="Reduce motion" hint="Also follows the operating system setting."><input type="checkbox" checked={p.reducedMotion} onChange={(e) => setPrefs({ reducedMotion: e.target.checked })} aria-label="Reduce motion" /></Row>
      </Section>
      <Section title="General">
        <Row label="Landing page"><select className="select" value={p.landing} onChange={(e) => setPrefs({ landing: e.target.value })} aria-label="Landing page">{NAV_ITEMS.map((i) => <option key={i.key} value={i.key}>{i.label}</option>)}</select></Row>
        <Row label="Table rows per page"><select className="select" value={p.pageSize} onChange={(e) => setPrefs({ pageSize: Number(e.target.value) })} aria-label="Rows per page">{[10, 25, 50, 100].map((n) => <option key={n}>{n}</option>)}</select></Row>
        <Row label="Reset interface preferences"><button type="button" className="tool-btn" onClick={() => setPrefs(DEFAULT_PREFS)}>Reset</button></Row>
      </Section>
      <Section title="Assessment defaults and resource budgets" tag={<Tag>server-side</Tag>}>
        {d.mode === "report" ? <p className="muted">Profiles are defined by the dashboard server.</p> : profiles.length === 0 ? <p className="muted">{d.catalogState === "loading" ? "Loading scan profiles…" : d.catalog?.launch.reason ?? d.catalogError ?? "No profiles reported."}</p> :
          <div className="table-scroll"><table className="dt dt-compact"><thead><tr><th>Profile</th><th className="text-right">PyRIT request budget</th><th>Adaptive</th><th className="text-right">Replays</th><th>Strategies</th></tr></thead>
            <tbody>{profiles.map((x) => <tr key={x.name}><td><b>{x.label}</b><div className="muted text-[12px]">{x.summary}</div></td><td className="num text-right">{x.pyrit_request_budget}</td><td>{x.adaptive === false ? "off" : String(x.adaptive)}</td><td className="num text-right">{x.replays}</td><td className="text-[12px]">{x.strategies.join(", ")}</td></tr>)}</tbody></table></div>}
        <p className="muted text-[12.5px] mt-2">Defined in badtoken/scan_profiles.py; every value can be overridden per assessment in New assessment, and the server validates the plan before launch.</p>
      </Section>
      <Section title="Verification" tag={<Tag>server-side</Tag>}>
        <KeyValue items={[["Verified", "Reproduced by replay or independently confirmed by a second framework"], ["Controls", "Benign control per objective; a leaking control makes the attempt inconclusive"], ["Severity", "HSSS (HYDRA-specific, not CVSS); estimated until confirmed"], ["Change", "Severity weights: --severity-config; ATLAS reviewer mappings: --atlas-overrides"]]} />
      </Section>
      <Section title="Evidence handling and storage">
        <KeyValue items={[["Rendering", "All prompts, responses and imported files render as text; reports pin their script with a CSP hash"], ["In this interface", "Endpoints are reduced to scheme, host and port; secret-named configuration values are redacted"],
          ["On disk", "Run evidence is stored in plain text in the runs directory; protect that directory"], ["Browser storage", "Only the interface preferences above (theme, density, navigation, landing page, rows per page)"]]} />
      </Section>
      <Section title="Target authorization">
        <KeyValue items={[["Launch requirement", "The scan plan is rejected unless authorization is confirmed; the statement is recorded in the run manifest"], ["Scope", "Launching is available only on a loopback bind with the per-server token and same-origin checks"], ["Model output", "Never changes configuration or target scope"]]} />
      </Section>
      <Section title="Experimental features" tag={<Tag tone="violet">experimental</Tag>}>
        <Callout tone="research" title="Experimental components never replace stable behavior silently">The common assessment engine (shared budgets, independent verifier, duplicate suppression, four scheduling policies) runs only when you choose it: the HYDRA common engine in New scan, or <code>python -m badtoken assess</code>. The stable scanner and its adaptive follow-up keep their own configured policy.</Callout>
      </Section>
      <Section title="Application diagnostics">
        <KeyValue items={[["Mode", d.mode === "report" ? "Offline report (embedded data)" : "Live dashboard"], ["Backend", d.backend], ["Run stream", d.conn], ["Assessments indexed", d.summaries.length],
          ["Research index", d.research ? (d.research.available ? `${d.research.studies.length} studies, ${d.research.rejected.length} rejected` : "not configured") : d.researchState], ["Scan launcher", d.catalog ? (d.catalog.launch.enabled ? "enabled" : d.catalog.launch.reason) : d.catalogState]]} />
      </Section>
    </div>
  </Page>;
}
