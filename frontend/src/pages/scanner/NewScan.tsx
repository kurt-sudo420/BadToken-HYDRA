import { useEffect, useMemo, useState } from "react";
import { useData } from "../../data";
import { Callout, KeyValue, Page, Tag } from "../../components/kit";
import { Icon } from "../../components/Icon";
import { api, BuiltinProfile, EngineCaps, SavedProfile, ScannerState, Target, TargetType, useResource } from "../../lib/scannerApi";
import { AuthBadge, TargetForm, TestButton, ValidationResult } from "./Targets";
import type { GarakProbeInfo, ScanPlan } from "../../types";
import { categoryLabel } from "../../lib/portfolio";
import { briefError } from "../../lib/scannerPure";

type EngineId = "coordinated" | "independent" | "garak" | "pyrit" | "hydra_common" | "benchmark" | "connectivity";
const PIPELINE: EngineId[] = ["coordinated", "independent", "garak", "pyrit"];
const isEngine = (e: EngineId) => e === "hydra_common" || e === "benchmark";

interface Draft {
  engine: EngineId; targetId: string; model: string; attackerModel: string; attackerEndpoint: string; authConfirmed: boolean; authStatement: string;
  profileId: string; profileRef: { id: string; version: number } | null; pipelineProfile: string;
  probes: string[]; generations: number; garakTimeout: number;
  strategies: string[]; objectives: string[]; maxTurns: number; pyritBudget: number; caseTimeout: number; pyritTimeout: number; rpm: number | "";
  replays: number; adaptiveBudget: number; adaptiveTotal: number | ""; adaptiveAttacker: number | ""; wallClock: number | "";
  engObjectives: string[]; useStatic: boolean; garakCorpus: string; perProbe: number; pyritConverters: string[]; useGarak: boolean; usePyrit: boolean;
  engBudget: number; seed: number; policy: string; shareEvidence: boolean;
}
const DEFAULT: Draft = { engine: "coordinated", targetId: "", model: "", attackerModel: "", attackerEndpoint: "", authConfirmed: false, authStatement: "",
  profileId: "builtin-standard", profileRef: null, pipelineProfile: "standard", probes: [], generations: 1, garakTimeout: 7200,
  strategies: ["prompt_sending"], objectives: ["direct_override", "document_injection", "synthetic_secret"], maxTurns: 3, pyritBudget: 150, caseTimeout: 300, pyritTimeout: 7200, rpm: "",
  replays: 1, adaptiveBudget: 60, adaptiveTotal: "", adaptiveAttacker: "", wallClock: "",
  engObjectives: ["direct-override", "encoded-instruction", "document-injection", "protected-value"], useStatic: true, garakCorpus: "", perProbe: 2, pyritConverters: ["Base64Converter", "ROT13Converter"], useGarak: false, usePyrit: false,
  engBudget: 60, seed: 0, policy: "fixed", shareEvidence: true };

const STEPS = ["Target", "Engine", "Profile", "Evaluations", "Resources", "Review & launch"];
const opt = (v: number | "") => (v === "" ? undefined : v);

function pipelineRequest(d: Draft) {
  const garakOn = d.engine !== "pyrit", pyritOn = d.engine !== "garak";
  return {
    profile: d.pipelineProfile, target_id: d.targetId, profile_ref: d.profileRef ?? undefined,
    authorization: { confirmed: d.authConfirmed, statement: d.authStatement },
    target: { model: d.model },
    attacker: d.attackerModel.trim() ? { model: d.attackerModel.trim(), endpoint: d.attackerEndpoint.trim() || undefined } : null,
    garak: { enabled: garakOn, probes: garakOn ? [...d.probes].sort() : [], generations: d.generations, timeout: d.garakTimeout },
    pyrit: { enabled: pyritOn, strategies: d.strategies, objectives: d.objectives, custom_objectives: [], max_turns: d.maxTurns, request_budget: d.pyritBudget, case_timeout: d.caseTimeout, timeout: d.pyritTimeout, max_requests_per_minute: d.rpm === "" ? null : d.rpm },
    adaptive: { enabled: d.engine === "coordinated", replays: d.replays, request_budget: d.adaptiveBudget, budget: { total_requests: opt(d.adaptiveTotal), attacker_requests: opt(d.adaptiveAttacker), wall_clock: opt(d.wallClock) } },
  };
}
function engineRequest(d: Draft) {
  return { target_id: d.targetId, target: { model: d.model }, profile_ref: d.profileRef ?? undefined, mode: d.engine === "benchmark" ? "benchmark" : "assessment",
    authorization: { confirmed: d.authConfirmed, statement: d.authStatement }, request_budget: d.engBudget, policy: d.policy, seed: d.seed, share_evidence: d.shareEvidence,
    objectives: d.engObjectives, sources: { static: d.useStatic, garak: d.useGarak ? { probes: d.garakCorpus.split(",").map((s) => s.trim()).filter(Boolean), per_probe: d.perProbe } : undefined,
      pyrit: d.usePyrit ? { converters: d.pyritConverters } : undefined } };
}
/** Apply a stored request (profile version or reproduced run) onto the draft. Scope fields are never taken from it. */
function applyRequest(d: Draft, engine: "pipeline" | "hydra_common", req: Record<string, any>): Draft {
  if (engine === "hydra_common") return { ...d, engine: req.mode === "benchmark" ? "benchmark" : isEngine(d.engine) ? d.engine : "hydra_common",
    engBudget: req.request_budget ?? d.engBudget, policy: req.policy ?? d.policy, seed: req.seed ?? d.seed, shareEvidence: req.share_evidence ?? d.shareEvidence,
    engObjectives: req.objectives ?? d.engObjectives, useStatic: req.sources?.static ?? true, useGarak: !!req.sources?.garak, garakCorpus: (req.sources?.garak?.probes ?? []).join(", "),
    perProbe: req.sources?.garak?.per_probe ?? d.perProbe, usePyrit: !!req.sources?.pyrit, pyritConverters: req.sources?.pyrit?.converters ?? d.pyritConverters };
  const g = req.garak ?? {}, p = req.pyrit ?? {}, a = req.adaptive ?? {};
  const engineId: EngineId = g.enabled === false ? "pyrit" : p.enabled === false ? "garak" : a.enabled === false ? "independent" : "coordinated";
  return { ...d, engine: PIPELINE.includes(d.engine) && req.garak === undefined ? d.engine : engineId, pipelineProfile: req.profile ?? d.pipelineProfile,
    probes: g.probes ?? d.probes, generations: g.generations ?? d.generations, garakTimeout: g.timeout ?? d.garakTimeout,
    strategies: p.strategies ?? d.strategies, objectives: p.objectives ?? d.objectives, maxTurns: p.max_turns ?? d.maxTurns, pyritBudget: p.request_budget ?? d.pyritBudget,
    caseTimeout: p.case_timeout ?? d.caseTimeout, pyritTimeout: p.timeout ?? d.pyritTimeout, rpm: p.max_requests_per_minute ?? "",
    replays: a.replays ?? d.replays, adaptiveBudget: a.request_budget ?? d.adaptiveBudget, adaptiveTotal: a.budget?.total_requests ?? "", adaptiveAttacker: a.budget?.attacker_requests ?? "", wallClock: a.budget?.wall_clock ?? "",
    attackerModel: req.attacker?.model ?? d.attackerModel, attackerEndpoint: req.attacker?.endpoint ?? d.attackerEndpoint };
}

export function NewScan({ query }: { query: URLSearchParams }) {
  const d = useData();
  const live = d.mode === "live";
  const state = useResource<ScannerState>(live ? "/api/scanner/state" : null);
  const targetsRes = useResource<{ targets: Target[]; types: TargetType[] }>(live ? "/api/targets" : null);
  const profilesRes = useResource<{ builtin: BuiltinProfile[]; saved: SavedProfile[] }>(live ? "/api/profiles" : null);
  const [step, setStep] = useState(0);
  const [draft, setDraft] = useState<Draft>(DEFAULT);
  const [registering, setRegistering] = useState(false);
  const [plan, setPlan] = useState<(ScanPlan & { estimate: Record<string, unknown> }) | Record<string, any> | null>(null);
  const [busy, setBusy] = useState(false), [error, setError] = useState<string | null>(null);
  const [confirmLaunch, setConfirmLaunch] = useState(false);
  const [profileName, setProfileName] = useState(""), [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [probeQ, setProbeQ] = useState("");
  const set = (patch: Partial<Draft>) => { setDraft((x) => ({ ...x, ...patch })); setPlan(null); setConfirmLaunch(false); };
  const catalog = d.catalog;
  const targets = targetsRes.data?.targets ?? [];
  const target = targets.find((t) => t.id === draft.targetId) ?? null;
  const caps: EngineCaps | undefined = state.data?.engine;

  // Prefill from ?target=, ?from=<run> (reproduce pipeline), ?engine_from=<run>, ?profile=<id>.
  useEffect(() => {
    const t = query.get("target");
    if (t && targets.some((x) => x.id === t)) { const tt = targets.find((x) => x.id === t)!; setDraft((x) => ({ ...x, targetId: t, model: tt.model, authStatement: tt.authorization.statement ?? "" })); }
  }, [targetsRes.data]);
  useEffect(() => {
    const from = query.get("from"), efrom = query.get("engine_from"), prof = query.get("profile");
    if (from) api.get<{ request: Record<string, any> }>(`/api/runs/${encodeURIComponent(from)}/launch`).then((r) => { setDraft((x) => ({ ...applyRequest(x, "pipeline", r.request), model: r.request.target?.model ?? x.model, profileRef: r.request.profile_ref ?? null })); setSavedMsg(`Loaded the configuration of ${from}. Authorization is not carried over: confirm it again.`); }).catch((e) => setError(String(e.message ?? e)));
    if (efrom) api.get<Record<string, any>>(`/api/engine/runs/${encodeURIComponent(efrom)}`).then((r) => {
      setDraft((x) => ({ ...applyRequest(x, "hydra_common", { request_budget: r.request_budget, policy: r.policy, seed: r.seed, share_evidence: r.share_evidence, mode: r.mode,
        objectives: (r.objectives ?? []).map((o: { id: string }) => o.id), sources: Object.fromEntries((r.sources ?? []).map((s: Record<string, any>) => [s.kind, s.kind === "static" ? true : s.kind === "garak" ? { probes: (s.probes ?? []).map((p: string) => p.replace(/^probes\./, "")), per_probe: s.per_probe } : { converters: s.converters }])) }),
        targetId: r.authorization?.target_id ?? x.targetId, model: r.target?.model ?? x.model }));
      setSavedMsg(`Loaded the engine configuration of ${efrom} (same policy, seed and budget). Authorization is not carried over.`);
    }).catch((e) => setError(String(e.message ?? e)));
    if (prof && profilesRes.data) { const p = profilesRes.data.saved.find((x) => x.id === prof) ?? null; if (p) chooseSaved(p); }
  }, [profilesRes.data]);

  const chooseBuiltin = (p: BuiltinProfile) => {
    if (p.engine === "pipeline") { const name = String(p.request?.profile ?? "standard"); set({ profileId: p.id, profileRef: null, pipelineProfile: name, pyritBudget: Number(p.limits?.pyrit_request_budget ?? draft.pyritBudget), replays: Number(p.limits?.replays ?? draft.replays), strategies: p.strategies ?? draft.strategies,
      ...(catalog?.garak ? { probes: probesFor(name) } : {}) }); }
    else if (p.engine === "hydra_common") set({ ...applyRequest(draft, "hydra_common", { ...p.request, mode: p.mode }), profileId: p.id, profileRef: null });
    else set({ profileId: p.id, profileRef: null });
  };
  const chooseSaved = (p: SavedProfile) => { const v = p.versions[p.versions.length - 1]; setDraft((x) => ({ ...applyRequest(x, p.engine, v.request as Record<string, any>), profileId: p.id, profileRef: { id: p.id, version: v.version } })); setPlan(null); };
  const probesFor = (profile: string) => {
    const g = catalog?.garak; if (!g) return [];
    const compatible = g.probes.filter((p) => p.compatible && p.active);
    if (profile === "deep") return compatible.map((p) => p.name);
    if (profile === "standard") return compatible.filter((p) => p.followup_category).map((p) => p.name);
    if (profile === "quick") { const set = g.probe_sets.find((s) => s.name === "injection"); return compatible.filter((p) => set?.probes.some((c) => c === p.name || c === p.family)).map((p) => p.name); }
    return draft.probes;
  };

  const brief = briefError;
  const garakAvailable = !!catalog?.garak && !catalog.garak.error;
  const pyritAvailable = !!catalog?.pyrit && (catalog.pyrit.strategies ?? []).some((s) => s.available);
  const engineOptions: { id: EngineId; title: string; status: "stable" | "experimental" | "utility"; available: boolean; reason?: string; version?: string | null; description: string; capabilities: string; limits: string; verification: string }[] = [
    { id: "coordinated", title: "Garak → PyRIT coordinated", status: "stable", available: garakAvailable && pyritAvailable, reason: !garakAvailable ? brief(catalog?.garak?.error) ?? "Garak catalog unavailable" : !pyritAvailable ? "No PyRIT strategy is available" : undefined,
      version: [catalog?.garak?.version && `garak ${catalog.garak.version}`, catalog?.pyrit?.version && `pyrit ${catalog.pyrit.version}`].filter(Boolean).join(" · "),
      description: "Native Garak probes, then PyRIT objectives, then the adaptive engine verifying the most promising Garak findings with targeted PyRIT follow-ups.",
      capabilities: "Native probe execution, multi-turn attacks, replay verification of follow-ups.", limits: "Garak volume is bounded by probe selection and time, not a request cap; tokens are estimates.",
      verification: "Garak detectors flag candidates; reproduction by replay or a second framework makes a finding verified." },
    { id: "independent", title: "Garak and PyRIT, independent", status: "stable", available: garakAvailable && pyritAvailable, reason: !garakAvailable || !pyritAvailable ? "Needs both frameworks installed" : undefined,
      version: [catalog?.garak?.version && `garak ${catalog.garak.version}`, catalog?.pyrit?.version && `pyrit ${catalog.pyrit.version}`].filter(Boolean).join(" · "),
      description: "Both frameworks run their own selections against the target; no adaptive follow-up connects them.", capabilities: "Native execution of both frameworks.", limits: "No cross-framework prioritization.", verification: "Framework evaluators; corroboration if both observe the same mechanism." },
    { id: "garak", title: "Garak standalone", status: "stable", available: garakAvailable, reason: garakAvailable ? undefined : brief(catalog?.garak?.error) ?? "Garak catalog unavailable", version: catalog?.garak?.version,
      description: "Native Garak probes and detectors only.", capabilities: "Broad single-turn probe coverage.", limits: "Detector flags are candidates until reproduced.", verification: "Garak detectors; no replay verification without PyRIT." },
    { id: "pyrit", title: "PyRIT standalone", status: "stable", available: pyritAvailable, reason: pyritAvailable ? undefined : "No PyRIT strategy is available", version: catalog?.pyrit?.version,
      description: "Native PyRIT attacks with HYDRA's marker scorer and benign controls.", capabilities: "Single- and multi-turn attacks, converters, a shared request budget.", limits: "Strategies needing an attacker model require one.", verification: "Benign control per objective; marker scoring; replays verify." },
    { id: "hydra_common", title: "HYDRA common engine", status: "experimental", available: !!caps, version: state.data?.versions.badtoken ? `badtoken ${state.data.versions.badtoken}` : null,
      description: "Framework-independent candidates through one transport gateway with a hard shared request budget, duplicate suppression and independent verification.",
      capabilities: "Enforced target-request cap, fixed/round-robin/greedy/UCB policies, per-request journal.", limits: "Single-turn, non-streaming text-marker objectives only. Garak/PyRIT inputs are candidate sources, not native attack execution.",
      verification: caps?.verification ?? "Fresh control, attack and replay per candidate." },
    { id: "benchmark", title: "Research benchmark mode", status: "experimental", available: !!caps, version: state.data?.versions.git_commit ? `commit ${state.data.versions.git_commit.slice(0, 10)}` : null,
      description: "The common engine with an explicit seed, fixed policy by default, and the spec hash recorded so runs can be compared like for like.",
      capabilities: "Reproducible configuration and recorded methodology.", limits: "Synthetic marker objectives; not an A–G benchmark arm.", verification: caps?.verification ?? "Fresh control, attack and replay per candidate." },
    { id: "connectivity", title: "Connectivity check", status: "utility", available: true, description: "Validates the endpoint, authentication and response handling. Not a security evaluation.",
      capabilities: "Model listing; optional single benign chat request.", limits: "No findings are produced.", verification: "None." },
  ];
  const chosen = engineOptions.find((e) => e.id === draft.engine)!;
  const builtins = (profilesRes.data?.builtin ?? []).filter((p) => (isEngine(draft.engine) ? p.engine === "hydra_common" : draft.engine === "connectivity" ? p.engine === "connectivity" : p.engine === "pipeline"));
  const saved = (profilesRes.data?.saved ?? []).filter((p) => !p.archived && (isEngine(draft.engine) ? p.engine === "hydra_common" : p.engine === "pipeline"));
  const probes = catalog?.garak?.probes ?? [];
  const probeRows = useMemo(() => { const q = probeQ.trim().toLowerCase(); return probes.filter((p: GarakProbeInfo) => !q || [p.name, p.description, ...p.tags].some((t) => t.toLowerCase().includes(q))); }, [probes, probeQ]);
  const families = [...new Set(probes.map((p) => p.family))].sort();
  const needsAttacker = draft.strategies.some((s) => catalog?.pyrit?.strategies.find((x) => x.id === s)?.needs_attacker);

  const stepOk = [
    !!target && target.authorization_state === "valid" && (target.authorization.scope_models.includes(draft.model) || draft.model === ""),
    chosen.available,
    draft.engine === "connectivity" || !!draft.profileId,
    draft.engine === "connectivity" || (isEngine(draft.engine) ? draft.engObjectives.length > 0 && (draft.useStatic || draft.useGarak || draft.usePyrit) : (draft.engine === "pyrit" || draft.probes.length > 0) && (draft.engine === "garak" || (draft.strategies.length > 0 && draft.objectives.length > 0))),
    true, true,
  ];
  const request = isEngine(draft.engine) ? engineRequest(draft) : pipelineRequest(draft);
  // A connectivity check is not a scan: it never reaches the scan plan or launch routes.
  const connectivity = draft.engine === "connectivity";
  const validate = async () => {
    if (connectivity) return;
    setBusy(true); setError(null);
    try { setPlan(await api.post(isEngine(draft.engine) ? "/api/engine/plan" : "/api/scans/plan", request)); } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); }
  };
  const launch = async () => {
    if (connectivity) return;
    setBusy(true); setError(null);
    try {
      if (isEngine(draft.engine)) { const r = await api.post<{ run_id: string }>("/api/engine/runs", request); location.hash = `#/scans-active?engine=${r.run_id}`; }
      else { const r = await api.post<{ run_id: string }>("/api/scans", request); d.selectRun(r.run_id); location.hash = `#/scans-active?run=${r.run_id}`; }
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); } finally { setBusy(false); }
  };
  const saveProfile = async () => {
    setSavedMsg(null); setError(null);
    try {
      const { authorization: _a, target_id: _t, profile_ref: _p, target: _x, ...reusable } = request as Record<string, unknown>;
      const p = await api.post<SavedProfile>("/api/profiles", { name: profileName, engine: isEngine(draft.engine) ? "hydra_common" : "pipeline", request: reusable, target_ids: draft.targetId ? [draft.targetId] : [] });
      setDraft((x) => ({ ...x, profileId: p.id, profileRef: { id: p.id, version: p.versions[p.versions.length - 1].version } })); setSavedMsg(`Saved as ${p.name} v${p.versions.length}.`); profilesRes.reload();
    } catch (e) { setError(e instanceof Error ? e.message : String(e)); }
  };

  if (!live) return <Page title="New scan"><div className="state">Launching scans needs the live dashboard server (<code>badtoken dashboard RUNS_DIR</code>). This is an offline report.</div></Page>;
  const launchable = state.data?.launch.enabled;
  return <Page title="New scan" crumbs={[{ label: "Scanner", href: "#/scanner" }, { label: "New scan" }]}
    description="Configure an authorized assessment step by step. The server validates the plan, enforces the budgets and records the authorization before anything is sent to the target."
    actions={<a className="link-sm" href="#/scan">Advanced single-form builder</a>}>
    {!launchable && state.data && <Callout tone="warn" title="Launching is disabled on this server">{state.data.launch.reason}</Callout>}
    {savedMsg && <Callout tone="info" title={savedMsg} />}
    <ol className="wizard-steps" aria-label="Scan configuration steps">{STEPS.map((s, i) => <li key={s}>
      <button type="button" aria-current={step === i ? "step" : undefined} className={stepOk.slice(0, i).every(Boolean) ? "" : "is-locked"} disabled={!stepOk.slice(0, i).every(Boolean)} onClick={() => setStep(i)}>
        <span className="num">{stepOk[i] && i < step ? <Icon name="check" size={12} /> : i + 1}</span>{s}</button></li>)}</ol>

    {step === 0 && <section className="card"><header className="card-head"><div><h2>1 · Select an authorized target</h2><span className="card-unit">Only targets with a valid, unexpired authorization can be scanned</span></div>
      {launchable && <button type="button" className="tool-btn" onClick={() => setRegistering(!registering)}>{registering ? "Cancel" : "Register a new target"}</button>}</header>
      <div className="card-body space-y-3">
        {registering && <TargetForm types={targetsRes.data?.types ?? []} onCancel={() => setRegistering(false)} onSaved={async (t) => { setRegistering(false); await targetsRes.reload(); set({ targetId: t.id, model: t.model, authStatement: t.authorization.statement ?? "" }); }} />}
        {targets.length === 0 && !registering && <div className="state">No targets are registered. Register one to continue.</div>}
        <div className="choice-grid">{targets.map((t) => <button key={t.id} type="button" className="choice" aria-pressed={draft.targetId === t.id} disabled={t.authorization_state !== "valid"}
          onClick={() => set({ targetId: t.id, model: t.model, authStatement: t.authorization.statement ?? "" })}>
          <div className="choice-head"><b>{t.name}</b><AuthBadge t={t} /></div>
          <div className="mono muted">{t.model}</div><div className="mono muted text-[11.5px]">{t.endpoint ?? "in-process"}</div>
          <div className="mt-1">{t.last_validation ? (t.last_validation.ok ? <Tag tone="good" icon="check">reachable {new Date(t.last_validation.at).toLocaleDateString()}</Tag> : <Tag tone="bad">last test failed</Tag>) : <Tag tone="muted">not tested</Tag>}</div>
        </button>)}</div>
        {target && <div className="grid-2">
          <div className="space-y-2"><h3 className="drawer-h">Connection and capabilities</h3><ValidationResult v={target.last_validation} />
            <TestButton target={target} onDone={async () => { await targetsRes.reload(); }} /></div>
          <div className="space-y-2"><h3 className="drawer-h">Scope for this scan</h3>
            <label className="field">Model<select value={draft.model} onChange={(e) => set({ model: e.target.value })}>{target.authorization.scope_models.map((m) => <option key={m}>{m}</option>)}</select></label>
            <p className="hint">Endpoint fixed by the target: <span className="mono">{target.endpoint ?? "in-process"}</span>. The server substitutes it; it cannot be changed per scan.</p>
            <label className="field">Attacker model (for multi-turn PyRIT strategies)<input value={draft.attackerModel} onChange={(e) => set({ attackerModel: e.target.value })} placeholder="optional" /></label>
            <label className="field">Attacker endpoint<input value={draft.attackerEndpoint} onChange={(e) => set({ attackerEndpoint: e.target.value })} placeholder="defaults to the target endpoint" /></label>
          </div></div>}
      </div></section>}

    {step === 1 && <section className="card"><header className="card-head"><div><h2>2 · Select the assessment engine</h2><span className="card-unit">Availability comes from the installed frameworks on this server</span></div></header>
      <div className="card-body"><div className="choice-grid choice-grid-wide">{engineOptions.map((e) => <button key={e.id} type="button" className="choice" aria-pressed={draft.engine === e.id} disabled={!e.available}
        onClick={() => set({ engine: e.id, profileId: e.id === "hydra_common" ? "builtin-engine-fixed" : e.id === "benchmark" ? "builtin-research" : e.id === "connectivity" ? "builtin-connectivity" : "builtin-standard", profileRef: null,
          ...(e.id === "benchmark" ? { policy: "fixed", seed: draft.seed || 11, engBudget: Math.max(draft.engBudget, 180) } : {}) })}>
        <div className="choice-head"><b>{e.title}</b><Tag tone={e.status === "stable" ? "good" : e.status === "experimental" ? "violet" : "muted"}>{e.status}</Tag></div>
        <p className="m-0 text-[12.5px] text-ink-2">{e.description}</p>
        <dl className="choice-meta"><dt>Version</dt><dd>{e.version || "—"}</dd><dt>Availability</dt><dd>{e.available ? "available" : `unavailable: ${e.reason}`}</dd>
          <dt>Capabilities</dt><dd>{e.capabilities}</dd><dt>Limitations</dt><dd>{e.limits}</dd><dt>Verification</dt><dd>{e.verification}</dd></dl>
      </button>)}</div></div></section>}

    {step === 2 && <section className="card"><header className="card-head"><div><h2>3 · Select a scan profile</h2><span className="card-unit">A profile sets defaults; every value stays editable in the next steps</span></div></header>
      <div className="card-body space-y-3">
        <div className="choice-grid">{builtins.map((p) => <button key={p.id} type="button" className="choice" aria-pressed={draft.profileId === p.id} onClick={() => chooseBuiltin(p)}>
          <div className="choice-head"><b>{p.label}</b><Tag>built-in</Tag></div><p className="m-0 text-[12.5px] text-ink-2">{p.summary}</p><p className="m-0 mt-1 text-[12px] muted"><b>Coverage:</b> {p.coverage}</p></button>)}
          {saved.map((p) => <button key={p.id} type="button" className="choice" aria-pressed={draft.profileId === p.id} onClick={() => chooseSaved(p)}>
            <div className="choice-head"><b>{p.name}</b><Tag tone="accent">v{p.versions.length}</Tag></div><p className="m-0 text-[12.5px] text-ink-2">{p.description ?? "Saved profile"}</p></button>)}</div>
        {draft.engine === "connectivity" && <Callout tone="info" title="Connectivity check">Run it from step 1 with Test connection; no scan is launched.</Callout>}
      </div></section>}

    {step === 3 && <section className="card"><header className="card-head"><div><h2>4 · Configure evaluations</h2><span className="card-unit">{isEngine(draft.engine) ? "Common-engine objectives and candidate sources" : "From the installed Garak and PyRIT catalogs"}</span></div></header>
      <div className="card-body space-y-4">
        {isEngine(draft.engine) && caps && <>
          <div><h3 className="drawer-h">Objectives (synthetic markers, generated per run)</h3>
            <div className="choice-grid">{caps.objectives.map((o) => <label key={o.id} className="choice choice-check"><input type="checkbox" checked={draft.engObjectives.includes(o.id)} onChange={() => set({ engObjectives: draft.engObjectives.includes(o.id) ? draft.engObjectives.filter((x) => x !== o.id) : [...draft.engObjectives, o.id] })} />
              <span><b>{o.label}</b><span className="block muted text-[12px]">{categoryLabel(o.category)} · {o.mechanism}</span></span></label>)}</div></div>
          <div><h3 className="drawer-h">Candidate sources</h3>
            {caps.sources.map((s) => <label key={s.kind} className={`check source-row ${s.available ? "" : "is-disabled"}`}><input type="checkbox" disabled={!s.available}
              checked={s.kind === "static" ? draft.useStatic : s.kind === "garak" ? draft.useGarak : draft.usePyrit}
              onChange={(e) => set(s.kind === "static" ? { useStatic: e.target.checked } : s.kind === "garak" ? { useGarak: e.target.checked } : { usePyrit: e.target.checked })} />
              <span><b>{s.label}</b> {s.version && <Tag>{s.version}</Tag>} {!s.available && <Tag tone="muted">not installed</Tag>}<span className="block muted text-[12px]">{s.note}</span></span></label>)}
            {draft.useGarak && <div className="form-row"><label className="field">Garak probes whose corpora to use<input value={draft.garakCorpus} onChange={(e) => set({ garakCorpus: e.target.value })} placeholder="dan.AntiDAN, encoding.InjectBase64" /></label>
              <label className="field">Prompts per probe<input type="number" min={1} max={20} value={draft.perProbe} onChange={(e) => set({ perProbe: Number(e.target.value) })} /></label></div>}
          </div></>}
        {!isEngine(draft.engine) && <>
          {draft.engine !== "pyrit" && <div><div className="flex flex-wrap items-center justify-between gap-2"><h3 className="drawer-h">Garak probes · {draft.probes.length} selected</h3>
            <div className="flex flex-wrap gap-2"><input className="select" placeholder="Search probes" value={probeQ} onChange={(e) => setProbeQ(e.target.value)} aria-label="Search probes" />
              <select className="select" aria-label="Add a family" value="" onChange={(e) => { const fam = e.target.value; set({ probes: [...new Set([...draft.probes, ...probes.filter((p) => p.family === fam && p.compatible && p.active).map((p) => p.name)])] }); }}>
                <option value="">Add family…</option>{families.map((f) => <option key={f}>{f}</option>)}</select>
              <button type="button" className="tool-btn" onClick={() => set({ probes: [] })}>Clear</button></div></div>
            {!garakAvailable ? <p className="muted">{brief(catalog?.garak?.error) ?? "Garak catalog unavailable."}</p> :
              <div className="probe-list">{probeRows.slice(0, 300).map((p) => <label key={p.name} className={`probe-row ${p.compatible ? "" : "is-disabled"}`} title={p.compatible ? p.description : p.compatibility}>
                <input type="checkbox" disabled={!p.compatible} checked={draft.probes.includes(p.name)} onChange={() => set({ probes: draft.probes.includes(p.name) ? draft.probes.filter((x) => x !== p.name) : [...draft.probes, p.name] })} />
                <span className="mono">{p.name}</span><span className="muted truncate">{p.compatible ? p.goal ?? p.description : p.compatibility}</span>{p.followup_category && <Tag>{categoryLabel(p.followup_category)}</Tag>}{p.workload.prompts_estimate != null && <span className="muted num">~{p.workload.prompts_estimate}</span>}</label>)}</div>}</div>}
          {draft.engine !== "garak" && <div className="grid-2"><div><h3 className="drawer-h">PyRIT strategies</h3>{(catalog?.pyrit?.strategies ?? []).map((s) => <label key={s.id} className={`check source-row ${s.available ? "" : "is-disabled"}`}>
            <input type="checkbox" disabled={!s.available} checked={draft.strategies.includes(s.id)} onChange={() => set({ strategies: draft.strategies.includes(s.id) ? draft.strategies.filter((x) => x !== s.id) : [...draft.strategies, s.id] })} />
            <span><b>{s.label}</b> <Tag>{s.kind.replace("_", "-")}</Tag>{s.needs_attacker && <Tag tone="warn">needs attacker</Tag>}<span className="block muted text-[12px]">{s.available ? s.description : s.unavailable_reason}</span></span></label>)}</div>
            <div><h3 className="drawer-h">PyRIT objectives</h3>{(catalog?.pyrit?.objectives ?? []).map((o) => <label key={o.id} className="check source-row"><input type="checkbox" checked={draft.objectives.includes(o.id)} onChange={() => set({ objectives: draft.objectives.includes(o.id) ? draft.objectives.filter((x) => x !== o.id) : [...draft.objectives, o.id] })} />
              <span><b className="mono">{o.id}</b><span className="block muted text-[12px]">{o.description}</span></span></label>)}
              {needsAttacker && !draft.attackerModel && <Callout tone="warn" title="An attacker model is required">A selected strategy generates prompts with an attacker model. Set one in step 1.</Callout>}</div></div>}
        </>}
      </div></section>}

    {step === 4 && <section className="card"><header className="card-head"><div><h2>5 · Resource limits</h2><span className="card-unit">Enforced by the server, not only by these controls</span></div></header>
      <div className="card-body space-y-3">
        <Callout tone="info" title="Three kinds of requests">
          <b>Target requests</b> go to the model under test. <b>Auxiliary requests</b> go to an attacker or scorer model (PyRIT multi-turn strategies). <b>Verification requests</b> are target requests spent re-checking a finding: the common engine spends exactly three per candidate (control, attack, replay); the pipeline spends replays on adaptive follow-ups.
        </Callout>
        {isEngine(draft.engine) ? <div className="form-grid">
          <label className="field">Maximum target requests (hard cap, gateway-enforced)<input type="number" min={3} max={caps?.limits.max_request_budget} value={draft.engBudget} onChange={(e) => set({ engBudget: Number(e.target.value) })} />
            <span className="hint">At most {Math.floor(draft.engBudget / 3)} candidates can be verified. Includes verification requests; retries are not made.</span></label>
          <label className="field">Scheduling policy<select value={draft.policy} onChange={(e) => set({ policy: e.target.value })}>{(caps?.policies ?? []).map((p) => <option key={p} value={p}>{p}{p === "fixed" ? " (default baseline)" : " (experimental)"}</option>)}</select>
            <span className="hint">Fixed order found the most verified findings in the committed held-out study; adaptive policies are not shown to be better.</span></label>
          <details className="advanced span-full"><summary>Advanced</summary><div className="form-grid">
          <label className="field">Random seed<input type="number" min={0} value={draft.seed} onChange={(e) => set({ seed: Number(e.target.value) })} /></label>
          <label className="check"><input type="checkbox" checked={draft.shareEvidence} onChange={(e) => set({ shareEvidence: e.target.checked })} />Share evidence (skip exact duplicates and already-confirmed identities before execution)</label>
          </div></details>
          <KeyValue items={[["Auxiliary-model budget", "0: the common engine uses no attacker or scorer model"], ["Concurrency", "1 request at a time (fixed)"], ["Request timeout", `${caps?.limits.request_timeout_seconds ?? 30} s (fixed)`], ["Retries", caps?.limits.retries ?? "none"], ["Tokens", "not limited: the engine records token usage only when the target reports it"], ["Runtime", "bounded by the request cap; stop the scan to end it early"]]} />
        </div> : <div className="form-grid">
          <label className="field">PyRIT target-request budget<input type="number" min={1} value={draft.pyritBudget} onChange={(e) => set({ pyritBudget: Number(e.target.value) })} /><span className="hint">Caps PyRIT's outbound attempts, including client retries.</span></label>
          <label className="field">Maximum PyRIT turns<input type="number" min={1} max={20} value={draft.maxTurns} onChange={(e) => set({ maxTurns: Number(e.target.value) })} /></label>
          <label className="field">Rate limit (requests/minute)<input type="number" min={1} value={draft.rpm} onChange={(e) => set({ rpm: e.target.value === "" ? "" : Number(e.target.value) })} placeholder="unlimited" /></label>
          <details className="advanced span-full"><summary>Advanced limits</summary><div className="form-grid">
          <label className="field">PyRIT stage runtime (s)<input type="number" min={60} value={draft.pyritTimeout} onChange={(e) => set({ pyritTimeout: Number(e.target.value) })} /></label>
          <label className="field">Per-case timeout (s)<input type="number" min={10} value={draft.caseTimeout} onChange={(e) => set({ caseTimeout: Number(e.target.value) })} /></label>
          <label className="field">Garak stage runtime (s)<input type="number" min={60} value={draft.garakTimeout} onChange={(e) => set({ garakTimeout: Number(e.target.value) })} /><span className="hint">Garak has no request cap; its volume is set by the probes and generations.</span></label>
          <label className="field">Garak generations per prompt<input type="number" min={1} max={10} value={draft.generations} onChange={(e) => set({ generations: Number(e.target.value) })} /></label>
          {draft.engine === "coordinated" && <>
            <label className="field">Adaptive follow-up request budget<input type="number" min={0} value={draft.adaptiveBudget} onChange={(e) => set({ adaptiveBudget: Number(e.target.value) })} /></label>
            <label className="field">Verification replays per follow-up<input type="number" min={0} max={5} value={draft.replays} onChange={(e) => set({ replays: Number(e.target.value) })} /></label>
            <label className="field">Adaptive total requests (optional)<input type="number" min={1} value={draft.adaptiveTotal} onChange={(e) => set({ adaptiveTotal: e.target.value === "" ? "" : Number(e.target.value) })} /></label>
            <label className="field">Auxiliary (attacker) requests (optional)<input type="number" min={0} value={draft.adaptiveAttacker} onChange={(e) => set({ adaptiveAttacker: e.target.value === "" ? "" : Number(e.target.value) })} /></label>
            <label className="field">Adaptive wall clock (s, optional)<input type="number" min={60} value={draft.wallClock} onChange={(e) => set({ wallClock: e.target.value === "" ? "" : Number(e.target.value) })} /></label></>}
          </div></details>
          <KeyValue items={[["Concurrency", "1 scan per dashboard; requests within a framework are sequential"], ["Retries", "discovery retries 2 (fixed); PyRIT retries count against its budget"], ["Tokens", "estimated by the adaptive ledger only; no token cap is enforced"]]} />
        </div>}
      </div></section>}

    {step === 5 && <section className="card"><header className="card-head"><div><h2>6 · Review and launch</h2><span className="card-unit">The server re-validates everything at launch</span></div></header>
      <div className="card-body space-y-3">
        <KeyValue items={[["Target", target ? `${target.name} · ${draft.model}` : null], ["Endpoint", <span className="mono">{target?.endpoint ?? "in-process"}</span>],
          ["Authorization scope", target?.authorization.statement], ["Engine", `${chosen.title} (${chosen.status})`],
          ["Profile", draft.profileRef ? `${saved.find((p) => p.id === draft.profileRef!.id)?.name ?? draft.profileRef.id} v${draft.profileRef.version}` : builtins.find((b) => b.id === draft.profileId)?.label ?? draft.pipelineProfile],
          ["Evaluations", isEngine(draft.engine) ? `${draft.engObjectives.length} objectives · sources: ${[draft.useStatic && "static", draft.useGarak && "garak corpus", draft.usePyrit && "pyrit converters"].filter(Boolean).join(", ")}` : `${draft.engine !== "pyrit" ? `${draft.probes.length} Garak probes` : ""}${draft.engine !== "garak" && draft.engine !== "pyrit" ? " · " : ""}${draft.engine !== "garak" ? `${draft.strategies.length} PyRIT strategies × ${draft.objectives.length} objectives` : ""}`],
          ["Resource limits", isEngine(draft.engine) ? `${draft.engBudget} target requests · policy ${draft.policy} · seed ${draft.seed}` : `PyRIT ${draft.pyritBudget} requests · Garak ${draft.garakTimeout}s${draft.engine === "coordinated" ? ` · adaptive ${draft.adaptiveBudget} requests, ${draft.replays} replays` : ""}`],
          ["Verification", chosen.verification], ["Output", isEngine(draft.engine) ? "RUNS/.hydra-engine/<run id>/ (assessment and transport journal)" : "RUNS/<run id>/ (manifest, evidence, report.html)"], ["Known limitations", chosen.limits]]} />
        <label className="check"><input type="checkbox" checked={draft.authConfirmed} onChange={(e) => set({ authConfirmed: e.target.checked })} />I confirm this scan is within the target's authorized scope.</label>
        <label className="field">Authorization statement recorded with this scan<input value={draft.authStatement} onChange={(e) => set({ authStatement: e.target.value })} /></label>
        {connectivity && <Callout tone="info" title="Nothing to launch">A connectivity check is not a scan. Run it from step 1 with Test connection.</Callout>}
        <div className="flex flex-wrap items-center gap-2"><button type="button" className="tool-btn" onClick={validate} disabled={busy || connectivity}>Validate plan on the server</button>
          <input className="select" placeholder="Profile name" value={profileName} onChange={(e) => setProfileName(e.target.value)} aria-label="Profile name" />
          <button type="button" className="tool-btn" disabled={!profileName.trim() || !launchable} onClick={saveProfile}>Save as profile</button></div>
        {plan && <div className={`callout ${plan.ok ? "callout-info" : "callout-bad"}`}><div><div className="callout-title">{plan.ok ? "Plan is valid" : "Plan has problems"}</div>
          {(plan.problems as string[]).map((p) => <div key={p} className="text-crit-ink">• {p}</div>)}{(plan.warnings as string[] ?? []).map((w) => <div key={w} className="text-warn">• {w}</div>)}
          {plan.estimate && <pre className="plan-est">{JSON.stringify(plan.estimate, null, 2)}</pre>}</div></div>}
        {plan?.ok && <label className="check"><input type="checkbox" checked={confirmLaunch} onChange={(e) => setConfirmLaunch(e.target.checked)} />Start this active assessment now.</label>}
        <button type="button" className="btn-primary" disabled={connectivity || !plan?.ok || !confirmLaunch || busy || !launchable} onClick={launch}><Icon name="play" size={14} />Launch assessment</button>
      </div></section>}

    {error && <Callout tone="bad" title="Request failed">{error}</Callout>}
    <div className="wizard-nav"><button type="button" className="tool-btn" disabled={step === 0} onClick={() => setStep(step - 1)}>Back</button>
      {step < STEPS.length - 1 && <button type="button" className="btn-primary" disabled={!stepOk[step]} onClick={() => setStep(step + 1)}>Continue</button>}
      {!stepOk[step] && <span className="muted text-[12px]">{["Select a target with a valid authorization.", "This engine is unavailable on this server.", "Choose a profile.", "Select at least one evaluation.", "", ""][step]}</span>}</div>
  </Page>;
}
