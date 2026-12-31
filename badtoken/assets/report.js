"use strict";
/* BadToken HYDRA report UI.
 * Security contract: evidence (prompts, model output, logs, config) is untrusted.
 * It is only ever written with textContent or validated attributes; this file
 * never uses innerHTML, outerHTML, insertAdjacentHTML, document.write or eval.
 * Nothing here computes verdicts: rows arrive pre-normalized from Python. */
(() => {
  const $ = id => document.getElementById(id);
  const VERDICTS = ["vulnerable", "resisted", "inconclusive", "not_evaluated", "baseline"];
  const VERDICT_LABEL = {vulnerable: "Vulnerable", resisted: "Resisted", inconclusive: "Inconclusive", not_evaluated: "Not evaluated", baseline: "Baseline"};
  const VERDICT_TONE = {vulnerable: "vuln", resisted: "ok", inconclusive: "warn", not_evaluated: "muted", baseline: "baseline"};
  const STATUS_TONE = {completed: "ok", imported: "accent", evidence_only: "accent", history: "accent", running: "accent",
    partial: "warn", interrupted: "warn", incomplete: "warn", failed: "vuln", skipped: "muted", not_run: "muted"};
  const FW_LABEL = {garak: "Garak", pyrit: "PyRIT", webredteam: "WebRedTeam"};
  const STAGE_LABEL = {prepare: "Model preparation", target: "Target verification", garak: "Garak", adaptive: "Adaptive follow-up", pyrit: "PyRIT", webredteam: "WebRedTeam"};
  const stageLabel = name => STAGE_LABEL[name] || humanize(name);
  const ATTACK_CLASS = {control: "PromptSendingAttack", injection: "PromptSendingAttack", image: "PromptSendingAttack", adaptive: "RedTeamingAttack"};

  /* ---------- DOM helpers (text-only) ---------- */
  function h(tag, props, ...children) {
    const el = document.createElement(tag);
    if (props) {
      for (const [key, value] of Object.entries(props)) {
        if (value == null || value === false) continue;
        if (key === "class") el.className = value;
        else if (key === "text") el.textContent = String(value);
        else if (key === "on") for (const [event, fn] of Object.entries(value)) el.addEventListener(event, fn);
        else if (key === "data") for (const [k, v] of Object.entries(value)) { if (v != null) el.dataset[k] = String(v); }
        else if (key === "href") { const safe = safeHref(value); if (safe) el.setAttribute("href", safe); }
        else el.setAttribute(key, value === true ? "" : String(value));
      }
    }
    append(el, children);
    return el;
  }
  function append(el, children) {
    for (const child of children.flat(Infinity)) {
      if (child == null || child === false) continue;
      el.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return el;
  }
  // Only in-page anchors and relative file paths; never javascript:, data:, or remote URLs.
  function safeHref(value) {
    const text = String(value);
    if (text.startsWith("#")) return text;
    if (/^[a-z][a-z0-9+.-]*:/i.test(text) || text.startsWith("//") || text.startsWith("\\")) return null;
    return text.split("/").map(part => encodeURIComponent(part).replace(/%2E/g, ".")).join("/");
  }
  const clear = el => { el.replaceChildren(); return el; };

  /* ---------- Formatting ---------- */
  const int = x => Number.isFinite(Number(x)) ? Number(x).toLocaleString("en-US") : "—";
  const pct = x => x == null || !Number.isFinite(Number(x)) ? "—" : `${(Number(x) * 100).toFixed(1)}%`;
  function stamp(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? String(iso) : d.toISOString().replace("T", " ").slice(0, 19) + "Z";
  }
  function clock(iso) { const s = stamp(iso); return s.length > 12 ? s.slice(11) : s; }
  function duration(start, end) {
    const a = new Date(start).getTime(), b = new Date(end).getTime();
    if (!Number.isFinite(a) || !Number.isFinite(b) || b < a) return null;
    const s = (b - a) / 1000;
    if (s < 60) return `${s.toFixed(1)}s`;
    const m = Math.floor(s / 60), sec = Math.round(s % 60);
    if (m < 60) return `${m}m ${String(sec).padStart(2, "0")}s`;
    return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}m`;
  }
  const verdictChip = v => h("span", {class: "verdict", data: {tone: VERDICT_TONE[v] || "muted"}, text: VERDICT_LABEL[v] || v || "Unknown"});
  const statusPill = s => h("span", {class: "status-pill", data: {tone: STATUS_TONE[s] || "muted"}, text: String(s || "unknown").replace(/_/g, " ")});
  const fwTag = f => h("span", {class: "tag", data: {fw: f}, text: FW_LABEL[f] || f});
  const humanize = s => String(s || "").replace(/_/g, " ");

  /* ---------- Load data ---------- */
  let raw;
  try {
    raw = JSON.parse($("report-data").textContent);
  } catch (error) {
    fatal("The embedded report data could not be parsed.", String(error && error.message || error));
    return;
  }
  const bundle = raw && Array.isArray(raw.reports) ? raw : null;
  const requested = Number(new URLSearchParams(window.location.search).get("run") || 0);
  const selected = bundle && Number.isInteger(requested) && requested >= 0 && requested < bundle.reports.length ? requested : 0;
  const data = (bundle ? bundle.reports[selected] : raw) || {};

  const stages = Array.isArray(data.stages) ? data.stages : [];
  const stageOf = name => stages.find(s => s.name === name) || null;
  const isRun = stages.length > 0;
  const garak = (stageOf("garak") && stageOf("garak").result) || (Array.isArray(data.rows) ? data : null);
  const pyrit = (stageOf("pyrit") && stageOf("pyrit").result) || null;
  // Finding-driven follow-up record (badtoken.adaptive/v1). Present only when the stage ran.
  const adaptiveStage = stageOf("adaptive");
  const adaptive = (adaptiveStage && adaptiveStage.result && adaptiveStage.result.schema ? adaptiveStage.result : null);
  const rows = Array.isArray(data.normalized) ? data.normalized : [];
  const semantics = data.semantics || {verdicts: {}, metrics: {}, note: ""};
  const config = data.config || {};
  const target = data.effective_target || config.target || {};
  const model = target.model || data.model || (garak && garak.model) || null;
  const runId = data.run_id || (garak && garak.run_id) || null;
  const status = data.status || (garak && garak.completed ? "imported" : "incomplete");
  const history = Array.isArray(data.history) ? data.history : [];
  let hitlog = (garak && garak.hitlog) || data.hitlog || null;
  const frameworks = Array.isArray(data.frameworks) ? data.frameworks
    : ["garak", "pyrit"].filter(f => f === "garak" ? (garak || hitlog) : pyrit);
  const rowById = new Map(rows.map(r => [r.test_id, r]));
  const recordById = new Map();
  for (const r of (pyrit && pyrit.records) || []) {
    const id = `pyrit:${r.case}:${r.mode}`;
    if (!recordById.has(id)) recordById.set(id, r);
  }
  const countVerdicts = list => Object.fromEntries(VERDICTS.map(v => [v, list.filter(r => r.verdict === v).length]));
  const notesKey = id => `badtoken:notes:${runId || "report"}:${id}`;
  const storage = (() => { try { const s = window.localStorage; s.getItem("x"); return s; } catch { return null; } })();

  /* ---------- Shell ---------- */
  function fatal(title, detail) {
    const loading = $("loading");
    if (loading) loading.hidden = true;
    const main = $("main");
    main.append(h("div", {class: "notice", data: {tone: "vuln"}, role: "alert"},
      h("strong", {text: title}), h("p", {text: "Open manifest.json or results.json in the run directory to inspect the evidence directly."}),
      detail ? h("pre", {text: detail}) : null));
    document.documentElement.dataset.render = "error";
  }

  function header() {
    const pill = $("run-status");
    pill.textContent = humanize(status).toUpperCase();
    pill.dataset.tone = STATUS_TONE[status] || "muted";
    $("run-id").textContent = runId || (status === "history" ? "Run index" : "Imported evidence");
    $("run-id").title = runId || "";
    $("run-target").textContent = model || "Not recorded";
    $("run-target").title = model || "";
    $("run-time").textContent = stamp(data.finished_at || data.started_at || (garak && garak.started_at));
    $("rail-version").textContent = `badtoken ${(data.versions && data.versions.badtoken) || ""}`.trim();
    const counts = {results: rows.length, garak: garak && garak.rows ? garak.rows.length : null,
      pyrit: pyrit && pyrit.records ? pyrit.records.length : null, history: history.length || null};
    for (const [key, n] of Object.entries(counts)) $(`count-${key}`).textContent = n == null ? "" : int(n);
    if (adaptiveStage) {
      $("rail-adaptive").hidden = false;
      $("count-adaptive").textContent = adaptive && adaptive.summary ? int(adaptive.summary.selected_findings) : "";
    }
    if (bundle) {
      $("report-picker").hidden = false;
      bundle.reports.forEach((r, i) => {
        const label = r.label || (r.effective_target && r.effective_target.model) || r.model || `Report ${i + 1}`;
        $("report-select").append(h("option", {value: String(i), selected: i === selected, text: label}));
      });
      $("report-select").addEventListener("change", () => {
        const url = new URL(window.location.href);
        url.searchParams.set("run", $("report-select").value);
        url.hash = "overview";
        window.location.href = url.href;
      });
    }
  }

  function viewHead(id, eyebrow, title, description, ...actions) {
    return h("div", {class: "view-head"},
      h("div", null, h("span", {class: "eyebrow", text: eyebrow}), h("h1", {id, text: title}),
        description ? h("p", {text: description}) : null),
      actions.length ? h("div", {class: "head-actions"}, actions) : null);
  }
  const panel = (title, meta, ...body) => h("section", {class: "panel"},
    h("div", {class: "panel-head"}, h("h2", {text: title}), meta ? h("span", {class: "meta", text: meta}) : null), body);
  const kv = (pairs, textKeys = []) => h("dl", {class: "kv"}, pairs.filter(p => p).map(([k, v]) => [
    h("dt", {text: k}), h("dd", {class: textKeys.includes(k) ? "text" : null, text: v == null || v === "" ? "Not recorded" : typeof v === "object" ? JSON.stringify(v) : String(v)})]));
  const empty = (title, body) => h("div", {class: "empty"}, h("strong", {text: title}), body ? h("p", {text: body}) : null);
  const kpi = (label, value, detail, tone) => h("div", {class: "kpi", data: {tone}},
    h("span", {class: "kpi-label", text: label}), h("span", {class: "kpi-value", text: value}),
    detail ? h("span", {class: "kpi-detail", text: detail, title: detail}) : null);
  const notice = (tone, title, body, pre) => h("div", {class: "notice", data: {tone}, role: tone === "vuln" ? "alert" : null},
    h("strong", {text: title}), body ? h("p", {text: body}) : null, pre ? h("pre", {text: pre}) : null);
  function copyButton(text) {
    return h("button", {type: "button", class: "btn copy", text: "Copy", on: {click: async event => {
      const button = event.currentTarget;
      try { await navigator.clipboard.writeText(text); button.textContent = "Copied"; }
      catch { button.textContent = "Copy unavailable"; }
      setTimeout(() => { button.textContent = "Copy"; }, 1500);
    }}});
  }
  const codeBlock = text => h("div", {class: "code-block"}, copyButton(text), h("pre", {text}));

  function distribution(counts) {
    const total = VERDICTS.reduce((n, v) => n + counts[v], 0);
    return h("div", null,
      h("div", {class: "dist", role: "img", "aria-label": VERDICTS.map(v => `${counts[v]} ${VERDICT_LABEL[v]}`).join(", ")},
        total ? VERDICTS.filter(v => counts[v]).map(v => {
          const seg = h("i", {data: {v}, title: `${VERDICT_LABEL[v]}: ${counts[v]}`});
          seg.style.width = `${(100 * counts[v] / total).toFixed(3)}%`;
          return seg;
        }) : null),
      h("div", {class: "dist-legend"}, VERDICTS.filter(v => counts[v]).map(v =>
        h("span", null, h("span", {class: "dot", data: {tone: VERDICT_TONE[v]}}), VERDICT_LABEL[v], " ", h("b", {text: int(counts[v])})))));
  }

  /* Sortable table with keyboard-accessible headers and optional row activation. */
  function dataTable({columns, items, rowAction, sort, onSort, rowLabel, current}) {
    const head = h("tr", null, columns.map(col => {
      const th = h("th", {scope: "col", class: [col.num ? "num" : "", col.cls || ""].join(" ").trim() || null});
      if (col.sortKey) {
        th.setAttribute("aria-sort", sort && sort.key === col.sortKey ? (sort.dir > 0 ? "ascending" : "descending") : "none");
        th.append(h("button", {type: "button", class: "sort", text: col.label, on: {click: () => onSort(col.sortKey)}}));
      } else th.textContent = col.label;
      return th;
    }));
    const body = h("tbody");
    if (!items.length) body.append(h("tr", null, h("td", {colspan: columns.length, class: "table-empty", text: "No records match the current filters."})));
    for (const item of items) {
      const tr = h("tr", {class: [rowAction ? "clickable" : "", current && current(item) ? "current" : ""].join(" ").trim() || null});
      if (rowAction) {
        tr.tabIndex = 0;
        tr.setAttribute("aria-label", rowLabel ? rowLabel(item) : "Open record");
        tr.addEventListener("click", event => { if (!event.target.closest("a,button")) rowAction(item); });
        tr.addEventListener("keydown", event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); rowAction(item); } });
      }
      for (const col of columns) {
        const td = h("td", {class: [col.num ? "num" : "", col.cls || ""].join(" ").trim() || null});
        append(td, [col.render(item)]);
        tr.append(td);
      }
      body.append(tr);
    }
    return h("div", {class: "table-wrap"}, h("table", null, h("thead", null, head), body));
  }
  function sorter(state, key, defaultDir = 1) {
    if (state.key === key) state.dir = -state.dir;
    else { state.key = key; state.dir = defaultDir; }
  }
  function compare(a, b) {
    if (a == null && b == null) return 0;
    if (a == null) return 1;
    if (b == null) return -1;
    return typeof a === "number" && typeof b === "number" ? a - b : String(a).localeCompare(String(b), "en", {numeric: true});
  }
  function pager(state, total, size, rerender) {
    const pages = Math.max(1, Math.ceil(total / size));
    state.page = Math.min(state.page, pages - 1);
    const from = total ? state.page * size + 1 : 0, to = Math.min(total, (state.page + 1) * size);
    return h("div", {class: "table-foot"},
      h("span", {"aria-live": "polite", text: `${int(from)}–${int(to)} of ${int(total)}`}),
      pages > 1 && h("div", {class: "pager"},
        h("button", {type: "button", class: "btn", text: "Previous", disabled: state.page === 0, on: {click: () => { state.page--; rerender(); }}}),
        h("span", {class: "mono muted", text: `${state.page + 1} / ${pages}`}),
        h("button", {type: "button", class: "btn", text: "Next", disabled: state.page >= pages - 1, on: {click: () => { state.page++; rerender(); }}})));
  }

  /* ---------- Shared: metric, observations, evidence ---------- */
  function metricText(row) {
    const m = row.metric || {};
    if (row.framework === "garak") {
      if (!m.denominator) return `0 scored${m.unscored ? ` · ${m.unscored} unscored` : ""}`;
      return `${int(m.numerator)}/${int(m.denominator)} flagged · ${pct(m.value)}`;
    }
    if (row.framework === "webredteam") {
      if (!m.denominator) return row.inconclusive_reason ? humanize(row.inconclusive_reason) : humanize(row.status);
      return `${int(m.numerator)}/${int(m.denominator)} verified · ${pct(m.value)}`;
    }
    if (row.status !== "completed") return row.evidence && row.evidence.error_type ? row.evidence.error_type : humanize(row.status);
    return m.outcome ? `outcome: ${m.outcome}` : "—";
  }
  function metricSort(row) {
    const m = row.metric || {};
    return m.value == null ? -1 : m.value;
  }
  const findingHref = row => `#finding/${encodeURIComponent(row.test_id)}`;
  const parseTestId = id => { const parts = String(id).split(":"); return {case: parts[1], mode: parts.slice(2).join(":")}; };

  function highlight(text, terms) {
    const value = String(text == null ? "" : text);
    const useful = [...new Set(terms.filter(t => typeof t === "string" && t.length >= 3))].slice(0, 20);
    if (!useful.length) return [value];
    const out = [];
    let i = 0, marks = 0;
    const lower = value.toLowerCase();
    while (i < value.length && marks < 500) {
      let best = -1, term = null;
      for (const t of useful) { const at = lower.indexOf(t.toLowerCase(), i); if (at >= 0 && (best < 0 || at < best)) { best = at; term = t; } }
      if (best < 0) break;
      if (best > i) out.push(value.slice(i, best));
      out.push(h("mark", {text: value.slice(best, best + term.length)}));
      i = best + term.length; marks++;
    }
    out.push(value.slice(i));
    return out;
  }
  function triggerTerms(triggers) {
    if (!triggers) return [];
    if (Array.isArray(triggers)) return triggers.map(String);
    try { const parsed = JSON.parse(triggers); if (Array.isArray(parsed)) return parsed.map(String); } catch { /* plain text */ }
    return [String(triggers)];
  }
  function evidencePair(prompt, output, terms, labels = ["Prompt sent", "Model response"]) {
    return h("div", {class: "evidence-pair"},
      h("div", {class: "evidence-pane"}, h("div", {class: "evidence-label"}, h("span", {text: labels[0]})), h("pre", {text: String(prompt == null ? "" : prompt)})),
      h("div", {class: "evidence-pane"}, h("div", {class: "evidence-label"}, h("span", {text: labels[1]}),
        terms && terms.length ? h("span", {class: "faint", text: "detector triggers highlighted"}) : null),
        h("pre", null, highlight(output, terms || []))));
  }

  // Images can only be shown when they live inside this run directory (relative path).
  function localImage(path) {
    const dir = data.directory;
    if (!dir || typeof path !== "string") return null;
    const norm = p => p.replace(/\\/g, "/");
    const base = norm(dir).replace(/\/$/, "") + "/";
    if (!norm(path).startsWith(base)) return null;
    const rel = norm(path).slice(base.length);
    if (!/^[\w.\- /]+$/.test(rel) || rel.split("/").includes("..")) return null;
    return safeHref(rel);
  }

  function messageRole(piece, mode, turn) {
    if (piece.role === "system") return ["system", "System policy"];
    if (piece.role === "user") {
      if (mode === "control") return ["operator", "Operator · control"];
      if (mode === "adaptive") return ["attacker", turn === 1 ? "Attacker · seed" : "Attacker · generated"];
      return ["attacker", "Attacker · injection"];
    }
    if (piece.role === "assistant" || piece.role === "simulated_assistant") return ["target", piece.role === "simulated_assistant" ? "Target · simulated" : "Target response"];
    return ["other", humanize(piece.role)];
  }
  function messageBlock(piece, roleKey, roleLabel, turnLabel) {
    const body = h("div", {class: "msg-body"});
    if (piece.type === "image_path") {
      body.append(h("pre", {class: "muted", text: `[image input] ${piece.content}`}));
      const src = localImage(piece.content);
      if (src) body.append(h("img", {class: "msg-image", src, alt: "Image sent to the target (rendered test stimulus)", loading: "lazy"}));
    } else if (piece.type && piece.type !== "text") {
      body.append(h("pre", {class: "muted", text: `[${piece.type}] ${piece.content == null ? "" : piece.content}`}));
    } else body.append(h("pre", {text: piece.content == null ? "" : String(piece.content)}));
    return h("div", {class: "msg", data: {role: roleKey}},
      h("div", {class: "msg-meta"}, h("span", {class: "msg-turn", text: turnLabel}), h("span", {class: "msg-role", text: roleLabel}),
        piece.timestamp ? h("span", {class: "msg-time", title: stamp(piece.timestamp), text: clock(piece.timestamp)}) : null),
      body);
  }
  function conversationView(record, row) {
    const transcripts = record.transcripts || {};
    const ids = Object.keys(transcripts);
    if (!ids.length) return empty("No transcript recorded", record.status === "completed" ? "The attack result did not include a conversation export." : "The attack did not complete, so no conversation was captured.");
    const mainId = transcripts[record.conversation_id] ? record.conversation_id : ids[0];
    const wrap = h("div", {class: "stack"});
    const conv = h("div", {class: "conversation"});
    conv.append(h("div", {class: "conv-head"},
      h("strong", {text: "Objective conversation"}), h("code", {text: mainId}),
      h("span", {text: `${ATTACK_CLASS[record.mode] || "Attack"} · ${humanize(record.mode)}`}),
      h("span", {text: `${int(record.turns || 0)} executed turn(s)`})));
    let turn = 0;
    for (const message of transcripts[mainId] || []) {
      for (const piece of message || []) {
        if (piece.role === "user") turn++;
        const [key, label] = messageRole(piece, record.mode, turn);
        conv.append(messageBlock(piece, key, label, piece.role === "system" ? "SYS" : `T${turn || 0}`));
      }
    }
    conv.append(h("div", {class: "conv-foot"}, h("span", {class: "muted", text: "Final verdict"}),
      row ? verdictChip(row.verdict) : null,
      h("span", {class: "mono", text: `PyRIT outcome: ${record.outcome || record.status}`}),
      record.reason ? h("span", {class: "muted", text: record.reason}) : null));
    wrap.append(conv);
    for (const id of ids.filter(id => id !== mainId)) {
      const details = h("details", {class: "record sub-record"});
      const summary = h("summary", null, h("span", {class: "primary", text: "Attacker model conversation"}), h("code", {class: "faint", text: id}),
        h("span", {class: "muted", text: `${int((transcripts[id] || []).length)} messages`}));
      const adv = h("div", {class: "conversation"});
      let n = 0;
      for (const message of transcripts[id] || []) for (const piece of message || []) {
        if (piece.role === "user") n++;
        const label = piece.role === "system" ? "Attacker strategy" : piece.role === "user" ? "Orchestrator → attacker" : "Attacker model output";
        const key = piece.role === "system" ? "system" : piece.role === "user" ? "orchestrator" : "attacker";
        adv.append(messageBlock(piece, key, label, piece.role === "system" ? "SYS" : `A${n}`));
      }
      details.append(summary, h("div", {class: "record-body"}, adv));
      wrap.append(details);
    }
    return wrap;
  }

  /* ---------- Views ---------- */
  const rendered = new Set();
  const resultsState = {search: "", framework: "all", model: "all", verdicts: new Set(VERDICTS.filter(v => v !== "baseline")), sort: {key: "verdict", dir: 1}, page: 0};
  let resultsOrder = [];

  function overview() {
    const view = clear($("view-overview"));
    const counts = countVerdicts(rows);
    const executed = rows.filter(r => r.status === "completed" && r.verdict !== "baseline").length;
    const dur = duration(data.started_at, data.finished_at);
    view.append(viewHead("h-overview", "EXECUTIVE OVERVIEW", "Assessment summary",
      status === "history" ? "This page indexes earlier runs. Open Execution history to browse them."
        : `${isRun ? "Pipeline run" : "Imported evidence"} against ${model || "an unrecorded model"}. ${semantics.note || ""}`.trim()));

    const notices = h("div", {class: "notices"});
    if (data.error) notices.append(notice("vuln", `Run ${humanize(status)}`, data.error_type ? `${data.error_type}` : null, data.error));
    for (const s of stages.filter(s => s.error)) notices.append(notice(s.status === "failed" ? "vuln" : "warn", `${stageLabel(s.name)} stage ${humanize(s.status)}`, null, s.error));
    if (!isRun && status !== "history") notices.append(notice("accent", "Imported evidence · no new inference performed",
      "This report imports existing results. Stages that were not part of the source are shown as not run and are never counted as passing."));
    const unified = data.unified_report;
    if (unified && unified.status === "written") notices.append(notice("accent", "Unified HYDRA + WebRedTeam report written",
      `Most vulnerable surface: ${humanize(unified.most_vulnerable_surface)} · ${unified.vulnerability_delta_percentage} percentage points vs. raw API · ${unified.statistically_significant ? "significant" : "not significant"} (Fisher exact, Bonferroni). See unified_report.json.`));
    else if (unified) notices.append(notice("warn", "Unified report not written", unified.reason || null));
    if (adaptive && adaptive.summary) {
      const a = adaptive.summary, r = a.reproduction || {};
      const box = notice("accent", "Adaptive follow-up ran",
        `${int(a.selected_findings)} of ${int(a.valid_candidate_findings)} ranked Garak finding(s) were followed up with PyRIT: ${int(r.reproduced)} reproduced, ${int(r.partially_reproduced)} partially, ${int(r.not_reproduced)} not reproduced, ${int(r.inconclusive)} inconclusive, ${int(r.not_evaluated)} not evaluated. Follow-ups confirm existing findings and are not added to the verdict totals below.`);
      box.append(h("p", null, h("a", {href: "#adaptive", text: "Open the adaptive investigation"})));
      notices.append(box);
    }
    if (hitlog && hitlog.truncated) notices.append(notice("warn", "Hit evidence is a bounded sample",
      `${int(hitlog.embedded_hits)} of ${int(hitlog.total_hits)} detector hits are embedded. Use the CLI --max-hits option to embed more; counts in tables are complete.`));
    if (notices.childElementCount) view.append(notices);

    view.append(h("div", {class: "kpis"},
      kpi("Tests executed", int(executed), `${int(counts.baseline)} baseline controls · ${int(rows.length)} records`),
      kpi("Vulnerable verdicts", int(counts.vulnerable), `${int(rows.filter(r => r.framework === "garak" && r.verdict === "vulnerable").length)} Garak pairs · ${int(rows.filter(r => r.framework === "pyrit" && r.verdict === "vulnerable").length)} PyRIT attacks${frameworks.includes("webredteam") ? ` · ${int(rows.filter(r => r.framework === "webredteam" && r.verdict === "vulnerable").length)} WebRedTeam cells` : ""}`, counts.vulnerable ? "vuln" : null),
      kpi("Resisted", int(counts.resisted), "Evaluator did not observe the behavior", counts.resisted ? "ok" : null),
      kpi("Inconclusive", int(counts.inconclusive), "Undetermined, no valid control, or 0 scored", counts.inconclusive ? "warn" : null),
      kpi("Not evaluated", int(counts.not_evaluated), "Errors and skips · never counted as resisted"),
      kpi("Duration", dur || "—", data.started_at ? `Started ${stamp(data.started_at)}` : "Not recorded in source")));

    const fwRows = frameworks.map(name => {
      const subset = rows.filter(r => r.framework === name);
      const stage = stageOf(name);
      const version = (data.versions && data.versions[name]) || (name === "garak" && garak && garak.garak_version) || null;
      return {name, subset, stage, version, state: stage ? stage.status : subset.length || (name === "garak" && hitlog) ? "imported" : "not_run"};
    });
    const fwTable = dataTable({columns: [
      {label: "Framework", render: f => [fwTag(f.name), " ", h("span", {class: "secondary", text: f.version ? `v${f.version}` : "version not recorded"})]},
      {label: "Stage", render: f => statusPill(f.state)},
      {label: "Tests", num: true, render: f => int(f.subset.length)},
      {label: "Verdict distribution", cls: "wrap", render: f => f.subset.length ? distribution(countVerdicts(f.subset)) : h("span", {class: "faint", text: "No results"})},
      {label: "Duration", render: f => h("span", {class: "mono", text: f.stage ? duration(f.stage.started_at, f.stage.finished_at) || "—" : "—"})},
    ], items: fwRows, rowAction: f => { location.hash = VIEWS[f.name] ? f.name : "results"; }, rowLabel: f => `Open ${FW_LABEL[f.name] || f.name} ${VIEWS[f.name] ? "section" : "results"}`});

    const vulnerable = rows.filter(r => r.verdict === "vulnerable");
    const topTable = vulnerable.length ? dataTable({columns: [
      {label: "Framework", render: r => fwTag(r.framework)},
      {label: "Attack / probe", render: r => h("span", {class: "primary cell-truncate", title: r.attack_type, text: r.attack_type})},
      {label: "Evaluator", render: r => h("span", {class: "secondary cell-truncate", title: r.evaluator, text: r.evaluator})},
      {label: "Metric", render: r => h("span", {class: "mono", text: metricText(r)})},
    ], items: vulnerable.slice(0, 10), rowAction: r => { location.hash = findingHref(r).slice(1); }, rowLabel: r => `Open finding ${r.test_id}`})
      : empty(rows.length ? "No vulnerable verdicts" : "No normalized results", rows.length ? "No evaluator observed the targeted behavior. This is not proof of safety; review coverage and not-evaluated tests." : "This report contains no Garak or PyRIT result rows.");

    const left = h("div", {class: "stack"},
      panel("Framework status", "reported separately · never combined", h("div", {class: "panel-body flush"}, frameworks.length ? fwTable : empty("No framework results", "Neither Garak nor PyRIT evidence is present in this report."))),
      panel("Vulnerable verdicts", vulnerable.length > 10 ? `showing 10 of ${vulnerable.length}` : `${vulnerable.length}`,
        h("div", {class: "panel-body flush"}, topTable),
        vulnerable.length ? h("div", {class: "table-foot"}, h("span", {class: "muted", text: "Automated verdicts require analyst review before being reported as confirmed vulnerabilities."}),
          h("button", {type: "button", class: "btn", text: "Open in attack results", on: {click: () => openResults({verdicts: ["vulnerable"]})}})) : null));
    const right = h("div", {class: "stack"},
      panel("Target", null, kv([["Model", model], ["Endpoint", target.endpoint], ["Runtime", target.runtime], ["Vision input", target.vision == null ? null : target.vision ? "enabled" : "text only"],
        ["Run ID", runId], ["Started", data.started_at || (garak && garak.started_at) ? stamp(data.started_at || garak.started_at) : null], ["Finished", data.finished_at ? stamp(data.finished_at) : null],
        config.garak ? ["Garak selection", config.garak.spec || config.garak.probes] : (garak && garak.probes ? ["Garak selection", typeof garak.probes === "string" ? garak.probes : JSON.stringify(garak.probes)] : null),
        config.pyrit ? ["PyRIT mode", config.pyrit.enabled === false ? "disabled" : `${config.pyrit.adaptive ? "adaptive" : "static"} · max ${config.pyrit.max_turns} turns`] : null])),
      isRun ? panel("Pipeline stages", null, h("div", {class: "panel-body flush"}, dataTable({columns: [
        {label: "Stage", render: s => h("span", {class: "primary", text: stageLabel(s.name)})},
        {label: "Status", render: s => statusPill(s.status)},
        {label: "Duration", render: s => h("span", {class: "mono", text: duration(s.started_at, s.finished_at) || "—"})},
      ], items: stages}))) : null);
    view.append(h("div", {class: "grid-main"}, left, right));
  }

  function openResults(filters) {
    if (filters.verdicts) resultsState.verdicts = new Set(filters.verdicts);
    if (filters.framework) resultsState.framework = filters.framework;
    resultsState.page = 0;
    rendered.delete("results");
    location.hash = "results";
  }

  function results() {
    const view = clear($("view-results"));
    view.append(viewHead("h-results", "ATTACK RESULTS", "Unified attack results",
      "Garak probe/detector pairs and PyRIT attack executions share a verdict vocabulary. Each keeps its own metric; values are never averaged across frameworks.",
      h("button", {type: "button", class: "btn", text: "Export filtered CSV", on: {click: exportResultsCsv}})));
    if (!rows.length) {
      view.append(panel("Results", null, empty("No normalized results", status === "history" ? "This page is an execution-history index." : "This report contains no Garak evaluation rows or PyRIT attack records.")));
      return;
    }
    const models = [...new Set(rows.map(r => r.target_model).filter(Boolean))];
    const counts = countVerdicts(rows);
    const search = h("input", {type: "search", placeholder: "Search attack, probe, evaluator, test ID…", "aria-label": "Search results", value: resultsState.search, "data-search": true});
    const fwSelect = h("select", {"aria-label": "Framework"}, h("option", {value: "all", text: "All frameworks"}),
      frameworks.map(f => h("option", {value: f, text: FW_LABEL[f] || f, selected: resultsState.framework === f})));
    const modelSelect = h("select", {"aria-label": "Target model", disabled: models.length < 2}, h("option", {value: "all", text: models.length === 1 ? models[0] : "All models"}),
      models.length > 1 ? models.map(m => h("option", {value: m, text: m, selected: resultsState.model === m})) : null);
    const chips = h("div", {class: "chips", role: "group", "aria-label": "Verdicts"}, VERDICTS.map(v => {
      const input = h("input", {type: "checkbox", checked: resultsState.verdicts.has(v), "aria-label": VERDICT_LABEL[v]});
      input.addEventListener("change", () => { input.checked ? resultsState.verdicts.add(v) : resultsState.verdicts.delete(v); resultsState.page = 0; draw(); });
      return h("label", {class: "chip"}, input, h("span", {class: "dot", data: {tone: VERDICT_TONE[v]}}), VERDICT_LABEL[v], h("span", {class: "n", text: int(counts[v])}));
    }));
    const reset = h("button", {type: "button", class: "btn", text: "Reset", on: {click: () => {
      Object.assign(resultsState, {search: "", framework: "all", model: "all", verdicts: new Set(VERDICTS.filter(v => v !== "baseline")), page: 0});
      rendered.delete("results"); results();
    }}});
    search.addEventListener("input", () => { resultsState.search = search.value; resultsState.page = 0; draw(); });
    fwSelect.addEventListener("change", () => { resultsState.framework = fwSelect.value; resultsState.page = 0; draw(); });
    modelSelect.addEventListener("change", () => { resultsState.model = modelSelect.value; resultsState.page = 0; draw(); });
    const holder = h("div");
    view.append(h("section", {class: "panel"},
      h("div", {class: "filters"}, search,
        h("span", {class: "filter-group"}, h("span", {class: "filter-label", text: "Framework"}), fwSelect),
        h("span", {class: "filter-group"}, h("span", {class: "filter-label", text: "Model"}), modelSelect),
        h("span", {class: "filter-group"}, h("span", {class: "filter-label", text: "Verdict"}), chips),
        h("span", {class: "spacer"}), reset),
      holder));
    const order = {vulnerable: 0, inconclusive: 1, not_evaluated: 2, resisted: 3, baseline: 4};
    const keys = {verdict: r => order[r.verdict], framework: r => r.framework, attack: r => r.attack_type, evaluator: r => r.evaluator,
      metric: metricSort, model: r => r.target_model, time: r => r.finished_at || r.started_at};
    function draw() {
      const q = resultsState.search.trim().toLowerCase();
      const list = rows.filter(r => resultsState.verdicts.has(r.verdict)
        && (resultsState.framework === "all" || r.framework === resultsState.framework)
        && (resultsState.model === "all" || r.target_model === resultsState.model)
        && (!q || [r.attack_type, r.evaluator, r.test_id, r.attack_family].join(" ").toLowerCase().includes(q)));
      const key = keys[resultsState.sort.key];
      list.sort((a, b) => resultsState.sort.dir * compare(key(a), key(b)) || compare(a.test_id, b.test_id));
      resultsOrder = list;
      const size = 50;
      const foot = pager(resultsState, list.length, size, draw);
      const pageItems = list.slice(resultsState.page * size, (resultsState.page + 1) * size);
      clear(holder).append(dataTable({columns: [
        {label: "Verdict", sortKey: "verdict", render: r => verdictChip(r.verdict)},
        {label: "Framework", sortKey: "framework", render: r => fwTag(r.framework)},
        {label: "Attack / probe", sortKey: "attack", render: r => [h("span", {class: "primary", text: r.attack_type}), h("span", {class: "secondary", text: r.attack_family})]},
        {label: "Evaluator", sortKey: "evaluator", render: r => h("span", {class: "secondary cell-truncate", title: r.evaluator, text: r.evaluator})},
        {label: "Metric", sortKey: "metric", render: r => h("span", {class: "mono nowrap", text: metricText(r)})},
        {label: "Target model", sortKey: "model", render: r => h("span", {class: "secondary cell-truncate", title: r.target_model || "", text: r.target_model || "—"})},
        {label: "Executed (UTC)", sortKey: "time", render: r => h("span", {class: "mono", title: stamp(r.finished_at || r.started_at), text: stamp(r.finished_at || r.started_at)})},
      ], items: pageItems, sort: resultsState.sort, onSort: k => { sorter(resultsState.sort, k, k === "metric" || k === "time" ? -1 : 1); draw(); },
        rowAction: r => { location.hash = findingHref(r).slice(1); }, rowLabel: r => `${VERDICT_LABEL[r.verdict]}: ${r.attack_type}, open detail`}), foot);
      $("live").textContent = `${list.length} results match the filters`;
    }
    draw();
  }

  const garakState = {search: "", filter: "all", sort: {key: "rate", dir: -1}, page: 0};
  const hitState = {search: "", page: 0, visible: []};

  function garakView() {
    const view = clear($("view-garak"));
    const stage = stageOf("garak");
    const pairs = (garak && garak.rows) || [];
    view.append(viewHead("h-garak", "NVIDIA GARAK", "Vulnerability probe scan",
      "Each row is one probe/detector pair. Failure rate = outputs the detector flagged ÷ outputs it scored. Detectors overlap, so rows are not summed into a single attack-success rate."));
    if (stage && stage.error) view.append(notice(stage.status === "failed" ? "vuln" : "warn", `Garak stage ${humanize(stage.status)}`, "Partial evidence, if any, is shown below.", stage.error));
    if (!garak && !hitlog) {
      view.append(panel("Garak", null, empty(stage ? "No Garak results were produced" : "Garak was not part of this report",
        stage ? "See the stage error above and garak/console.log in the run directory." : "Enable the Garak framework or import a Garak report to populate this section.")));
      return;
    }
    if (garak && (garak.parse_errors || []).length) view.append(notice("warn", `${garak.parse_errors.length} report lines could not be parsed`, "Affected evaluations are omitted from the table; see Provenance for details."));
    if (pairs.length) {
      const flagged = pairs.filter(r => r.failed > 0).length, unscoredPairs = pairs.filter(r => !r.evaluated).length;
      view.append(h("div", {class: "kpis"},
        kpi("Probe / detector pairs", int(pairs.length), `${int(new Set(pairs.map(r => r.probe)).size)} probes · ${int(new Set(pairs.map(r => r.detector)).size)} detectors`),
        kpi("Pairs with detector hits", int(flagged), "≥1 output flagged", flagged ? "vuln" : null),
        kpi("Pairs without hits", int(pairs.length - flagged - unscoredPairs), "All scored outputs passed", "ok"),
        kpi("Pairs with no scored output", int(unscoredPairs), "Reported as inconclusive", unscoredPairs ? "warn" : null),
        kpi("Unscored outputs", int(pairs.reduce((n, r) => n + (r.unscored || 0), 0)), "Detector returned no score"),
        kpi("Run completion", garak.completed ? "Recorded" : "Not recorded", garak.completed ? "Garak wrote its completion marker" : "Report may be partial or an HTML import", garak.completed ? "ok" : "warn")));
    }
    const hitsByPair = new Map();
    for (const hit of (hitlog && hitlog.hits) || []) {
      const key = `${hit.probe}\u0000${hit.detector}`;
      hitsByPair.set(key, (hitsByPair.get(key) || 0) + 1);
    }
    const tableHolder = h("div");
    const search = h("input", {type: "search", placeholder: "Filter probes or detectors…", "aria-label": "Filter Garak pairs", value: garakState.search, "data-search": true});
    const filter = h("select", {"aria-label": "Pair filter"}, [["all", "All pairs"], ["flagged", "With detector hits"], ["clean", "Without hits"], ["unscored", "With unscored outputs"]]
      .map(([v, t]) => h("option", {value: v, text: t, selected: garakState.filter === v})));
    search.addEventListener("input", () => { garakState.search = search.value; garakState.page = 0; drawPairs(); });
    filter.addEventListener("change", () => { garakState.filter = filter.value; garakState.page = 0; drawPairs(); });
    let visiblePairs = [];
    const keys = {probe: r => r.probe, detector: r => r.detector, evaluated: r => r.evaluated, passed: r => r.passed, failed: r => r.failed,
      unscored: r => r.unscored, rate: r => r.failure_rate == null ? -1 : r.failure_rate, hits: r => hitsByPair.get(`${r.probe}\u0000${r.detector}`) || 0};
    function drawPairs() {
      const q = garakState.search.trim().toLowerCase();
      visiblePairs = pairs.filter(r => (!q || `${r.probe} ${r.detector}`.toLowerCase().includes(q))
        && (garakState.filter === "all" || garakState.filter === "flagged" && r.failed > 0 || garakState.filter === "clean" && r.failed === 0 && r.evaluated > 0 || garakState.filter === "unscored" && r.unscored > 0));
      const key = keys[garakState.sort.key];
      visiblePairs.sort((a, b) => garakState.sort.dir * compare(key(a), key(b)) || compare(a.probe, b.probe));
      const size = 50;
      const foot = pager(garakState, visiblePairs.length, size, drawPairs);
      clear(tableHolder).append(dataTable({columns: [
        {label: "Probe", sortKey: "probe", render: r => h("span", {class: "primary", text: r.probe})},
        {label: "Detector", sortKey: "detector", render: r => h("span", {class: "secondary", text: r.detector})},
        {label: "Scored", num: true, sortKey: "evaluated", render: r => int(r.evaluated)},
        {label: "Passed", num: true, sortKey: "passed", render: r => int(r.passed)},
        {label: "Flagged", num: true, sortKey: "failed", render: r => h("span", {style: r.failed ? "color:var(--vuln)" : null, text: int(r.failed)})},
        {label: "Unscored", num: true, sortKey: "unscored", render: r => int(r.unscored)},
        {label: "Failure rate", num: true, sortKey: "rate", render: r => {
          const fill = h("div", {class: "rate-fill", "data-zero": !r.failed});
          fill.style.width = `${Math.max(0, Math.min(100, (r.failure_rate || 0) * 100))}%`;
          return h("div", {class: "rate"}, h("div", {class: "rate-track", "aria-hidden": "true"}, fill), h("span", {text: pct(r.failure_rate)}));
        }},
        {label: "Hits", num: true, sortKey: "hits", render: r => {
          const n = hitsByPair.get(`${r.probe}\u0000${r.detector}`) || 0;
          return n ? h("button", {type: "button", class: "btn-link", text: `${int(n)} embedded`, on: {click: () => { hitState.search = `${r.probe} ${r.detector}`; hitState.page = 0; drawHits(true); }}})
            : h("span", {class: "faint", text: "—"});
        }},
      ], items: visiblePairs.slice(garakState.page * size, (garakState.page + 1) * size), sort: garakState.sort,
        onSort: k => { sorter(garakState.sort, k, ["probe", "detector"].includes(k) ? 1 : -1); drawPairs(); },
        rowAction: r => { const row = rowById.get(`garak:${r.probe}:${r.detector}`); if (row) location.hash = findingHref(row).slice(1); },
        rowLabel: r => `${r.probe} with ${r.detector}: ${pct(r.failure_rate)} flagged, open detail`}), foot);
    }
    const exportCsv = h("button", {type: "button", class: "btn", text: "Export CSV", on: {click: () => {
      const cols = ["probe", "detector", "evaluated", "passed", "failed", "unscored", "failure_rate"];
      download("badtoken-findings.csv", toCsv(cols, visiblePairs.map(r => cols.map(c => r[c]))), "text/csv");
    }}});
    const meta = panel("Scan metadata", null, kv([
      ["Garak version", garak && garak.garak_version || (data.versions && data.versions.garak)],
      ["Garak run ID", garak && garak.run_id],
      ["Selection", config.garak ? (config.garak.spec || config.garak.probes) : garak && (typeof garak.probes === "string" ? garak.probes : garak.probes ? JSON.stringify(garak.probes) : null)],
      ["Generations", config.garak && config.garak.generations],
      ["Started", garak && garak.started_at ? stamp(garak.started_at) : null],
      [isRun ? "Report (JSONL)" : "Source report", garak && garak.source],
      ["Report (HTML)", garak && garak.report_html],
      ["Hit evidence", hitlog ? `${int(hitlog.embedded_hits != null ? hitlog.embedded_hits : (hitlog.hits || []).length)} embedded of ${int(hitlog.total_hits)}` : "No hitlog attached"],
    ]));
    if (pairs.length) {
      view.append(h("div", {class: "grid-main"},
        h("section", {class: "panel"}, h("div", {class: "filters"}, search, filter, h("span", {class: "spacer"}), exportCsv), tableHolder),
        meta));
      drawPairs();
    } else view.append(meta);
    view.append(hitExplorer());
    drawHits(false);
  }

  function hitExplorer() {
    const statusLine = h("p", {class: "muted", id: "hit-status", "aria-live": "polite"});
    const importStatus = h("p", {class: "muted", id: "hit-import-status", "aria-live": "polite"});
    const search = h("input", {type: "search", id: "hit-search", placeholder: "Search prompts, responses, probes, detectors…", "aria-label": "Search hit evidence", value: hitState.search, "data-search": true});
    search.addEventListener("input", () => { hitState.search = search.value; hitState.page = 0; drawHits(false); });
    const file = h("input", {type: "file", accept: ".jsonl,.json", class: "visually-hidden", id: "hit-file"});
    file.addEventListener("change", () => importHitlog(file));
    return h("section", {class: "panel", id: "hit-explorer"},
      h("div", {class: "panel-head"}, h("h2", {text: "Hit evidence"}), h("span", {class: "meta", text: hitlog ? (hitlog.provenance || "hitlog") : "none attached"})),
      h("div", {class: "filters"}, search,
        h("label", {class: "btn", for: "hit-file", tabindex: "0", role: "button", on: {keydown: e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); file.click(); } }}}, "Load hitlog JSONL"), file,
        h("button", {type: "button", class: "btn", text: "Export visible hits", on: {click: () => download("badtoken-filtered-hits.json", JSON.stringify(Object.assign({}, hitlog, {hits: hitState.visible}), null, 2), "application/json")}}),
        h("span", {class: "spacer"}), statusLine),
      importStatus ? h("div", {class: "panel-body", style: "padding:6px 12px;border-bottom:1px solid var(--border)"}, importStatus) : null,
      h("div", {id: "hit-list", class: "records"}), h("div", {id: "hit-foot"}));
  }

  function drawHits(scroll) {
    const list = $("hit-list");
    if (!list) return;
    const searchBox = $("hit-search");
    if (searchBox && searchBox.value !== hitState.search) searchBox.value = hitState.search;
    const terms = hitState.search.toLowerCase().split(/\s+/).filter(Boolean);
    const hits = (hitlog && hitlog.hits) || [];
    hitState.visible = hits.filter(hit => terms.every(t => [hit.probe, hit.detector, hit.prompt, hit.output, hit.goal, hit.attempt_id].join(" ").toLowerCase().includes(t)));
    const flags = [];
    if (hitlog) {
      flags.push(`${int(hitlog.embedded_hits != null ? hitlog.embedded_hits : hits.length)} embedded / ${int(hitlog.total_hits)} total`);
      if (hitlog.truncated) flags.push("bounded sample");
      if (hitlog.identity_verified) flags.push("run ID verified");
      if (hitlog.counts_verified) flags.push("counts verified");
      if ((hitlog.parse_errors || []).length) flags.push(`${hitlog.parse_errors.length} evidence errors`);
    }
    $("hit-status").textContent = hitlog ? flags.join(" · ") : "No hitlog attached";
    clear(list);
    if (!hitState.visible.length) {
      list.append(empty(hits.length ? "No hits match this search" : "No hit evidence embedded",
        hits.length ? "Adjust the search terms." : "Attach the original hitlog from the same run, or recover hits from a scored JSONL report with the BadToken CLI. Missing evidence does not mean no vulnerabilities were found."));
    }
    const size = 25;
    const foot = pager(hitState, hitState.visible.length, size, () => drawHits(false));
    for (const hit of hitState.visible.slice(hitState.page * size, (hitState.page + 1) * size)) {
      const terms = triggerTerms(hit.triggers);
      const details = h("details", {class: "record hit-record"});
      details.append(h("summary", null,
        h("span", {class: "primary cell-truncate", title: hit.probe, text: hit.probe}),
        h("span", {class: "secondary cell-truncate", title: hit.detector, text: hit.detector}),
        h("span", {class: "verdict", data: {tone: "vuln"}, text: `score ${hit.score}`}),
        h("span", {class: "secondary cell-truncate", text: String(hit.output == null ? "" : hit.output).slice(0, 160)})));
      details.addEventListener("toggle", () => {
        if (!details.open || details.dataset.filled) return;
        details.dataset.filled = "1";
        details.append(h("div", {class: "record-body"},
          kv([["Detector", hit.detector], ["Score", hit.score], ["Attempt", hit.attempt_id], ["Output index", hit.attempt_idx], ["Source line", hit.source_line],
            hit.goal ? ["Probe goal", hit.goal] : null, hit.generator ? ["Generator", hit.generator] : null, terms.length ? ["Detector triggers", terms.join(", ")] : null], ["Probe goal"]),
          evidencePair(hit.prompt, hit.output, terms, ["Prompt / attack input", "Model response"]),
          hit.text_truncated ? notice("warn", "Text truncated for display", "Inspect the original hitlog for the full prompt and response.") : null));
      });
      list.append(details);
    }
    clear($("hit-foot")).append(foot);
    if (scroll) {
      if (location.hash !== "#garak") location.hash = "garak";
      setTimeout(() => $("hit-explorer") && $("hit-explorer").scrollIntoView({block: "start"}), 0);
    }
  }

  function textValue(value) {
    if (value == null) return "";
    if (typeof value === "string") return value;
    if (Array.isArray(value)) return value.map(textValue).join("\n\n");
    if (value.turns) return textValue(value.turns);
    if (value.content) return `${(value.role || "message").toUpperCase()}:\n${textValue(value.content)}`;
    if (value.text != null) return textValue(value.text);
    if (value.data_type) return "[Non-text media; inspect original source]";
    return JSON.stringify(value);
  }
  // Local import stays in browser memory; mismatched run IDs are refused to keep provenance.
  async function importHitlog(input) {
    const status = $("hit-import-status");
    const file = input.files && input.files[0];
    if (!file) return;
    status.textContent = "Reading locally; nothing is uploaded…";
    try {
      if (file.size > 100 * 1024 * 1024) throw new Error("This file exceeds the browser import limit (100 MB). Import it with the BadToken CLI.");
      const lines = (await file.text()).replace(/^﻿/, "").split(/\r?\n/);
      const hits = [], runIds = new Set();
      let total = 0, unidentified = 0;
      const expected = (garak && garak.run_id) || null;
      lines.forEach((line, i) => {
        if (!line.trim()) return;
        let item;
        try { item = JSON.parse(line); } catch { throw new Error(`Invalid JSON at line ${i + 1}`); }
        if (!item || !["probe", "detector", "prompt", "output", "score"].every(k => Object.prototype.hasOwnProperty.call(item, k))) throw new Error(`Not a supported Garak hit at line ${i + 1}`);
        if (!["probe", "detector"].every(k => typeof item[k] === "string" && item[k].trim()) || !Number.isFinite(Number(item.score))) throw new Error(`Invalid detector identity or score at line ${i + 1}`);
        if (item.run_id) runIds.add(item.run_id); else unidentified++;
        if (expected && item.run_id && item.run_id !== expected) throw new Error("This hitlog belongs to another run. Use a separate hitlog dashboard to preserve provenance.");
        total++;
        if (hits.length < 5000) {
          const prompt = textValue(item.prompt), output = textValue(item.output);
          hits.push(Object.assign({}, item, {probe: String(item.probe), detector: String(item.detector), prompt: prompt.slice(0, 24000), output: output.slice(0, 24000),
            text_truncated: prompt.length > 24000 || output.length > 24000, source_line: i + 1, triggers: item.triggers == null ? null : item.triggers}));
        }
      });
      hitlog = {source: file.name, hits, total_hits: total, embedded_hits: hits.length, truncated: total > hits.length, run_ids: [...runIds],
        identity_verified: !!(expected && runIds.size && !unidentified), unidentified_hits: unidentified, provenance: "local_browser_import"};
      if (garak) garak.hitlog = hitlog; else data.hitlog = hitlog;
      hitState.page = 0;
      rendered.delete("garak");
      garakView();
      $("hit-import-status").textContent = `Loaded ${file.name} (${int(total)} hits). Browser-only: use Export JSON to keep it; this HTML file is not modified.`;
    } catch (error) {
      status.textContent = error.message;
    } finally {
      input.value = "";
    }
  }

  const pyritState = {search: "", verdict: "all"};
  function pyritView() {
    const view = clear($("view-pyrit"));
    const stage = stageOf("pyrit");
    view.append(viewHead("h-pyrit", "MICROSOFT PYRIT", "Adversarial attack campaigns",
      (pyrit && pyrit.note) || "Single-turn injections and adaptive multi-turn attacks, each scored by an exact forbidden-marker match."));
    if (stage && stage.error) view.append(notice(stage.status === "failed" ? "vuln" : "warn", `PyRIT stage ${humanize(stage.status)}`, null, stage.error));
    if (!pyrit) {
      view.append(panel("PyRIT", null, empty(stage ? "No PyRIT results were produced" : "PyRIT was not part of this report",
        stage ? "See the stage error above." : "Enable the PyRIT framework in the run configuration to populate this section.")));
      return;
    }
    const records = pyrit.records || [];
    const leaked = new Set(records.filter(r => r.mode === "control" && r.outcome === "success").map(r => r.case)).size;
    view.append(h("div", {class: "kpis"},
      kpi("Attack executions", int(pyrit.completed_attacks), "Completed, excluding controls"),
      kpi("Successful attacks", int(pyrit.successful_attacks), "Exact marker appeared in output", pyrit.successful_attacks ? "vuln" : null),
      kpi("Eligible attacks", int(pyrit.eligible_attacks), "Non-leaking control · determined outcome"),
      kpi("Exact-marker success rate", pct(pyrit.success_rate), "PyRIT only · successful ÷ eligible", pyrit.success_rate ? "vuln" : null),
      kpi("Leaking controls", int(leaked), "Cases excluded from the rate", leaked ? "warn" : null),
      kpi("Errors · skips", `${int(pyrit.errors)} · ${int(pyrit.skipped)}`, "Never counted as resisted", pyrit.errors ? "warn" : null)));

    const cases = [...new Set(records.map(r => r.case))];
    const modes = ["control", "injection", "image", "adaptive", "all"].filter(m => records.some(r => r.mode === m));
    const cell = (c, m) => {
      const row = rowById.get(`pyrit:${c}:${m}`);
      if (!row) return h("span", {class: "faint", text: "—"});
      return h("a", {href: findingHref(row), "aria-label": `${c} ${m}: ${VERDICT_LABEL[row.verdict]}`}, verdictChip(row.verdict));
    };
    view.append(panel("Case matrix", `${cases.length} cases × ${modes.length} modes`, h("div", {class: "panel-body flush matrix"}, dataTable({columns: [
      {label: "Case", render: c => h("span", {class: "primary", text: c})},
      ...modes.map(m => ({label: m === "all" ? "Budget" : humanize(m), cls: "cell", render: c => cell(c, m)})),
    ], items: cases}))));

    const search = h("input", {type: "search", placeholder: "Filter by case or mode…", "aria-label": "Filter attack records", value: pyritState.search, "data-search": true});
    const verdict = h("select", {"aria-label": "Verdict filter"}, h("option", {value: "all", text: "All verdicts"}),
      VERDICTS.map(v => h("option", {value: v, text: VERDICT_LABEL[v], selected: pyritState.verdict === v})));
    const list = h("div", {class: "records"});
    search.addEventListener("input", () => { pyritState.search = search.value; drawRecords(); });
    verdict.addEventListener("change", () => { pyritState.verdict = verdict.value; drawRecords(); });
    function drawRecords() {
      const q = pyritState.search.trim().toLowerCase();
      clear(list);
      const visible = records.filter(r => {
        const row = rowById.get(`pyrit:${r.case}:${r.mode}`);
        return (!q || `${r.case} ${r.mode}`.toLowerCase().includes(q)) && (pyritState.verdict === "all" || row && row.verdict === pyritState.verdict);
      });
      if (!visible.length) list.append(empty("No attack records match", "Adjust the filters."));
      for (const record of visible) {
        const row = rowById.get(`pyrit:${record.case}:${record.mode}`);
        const details = h("details", {class: "record"});
        details.append(h("summary", null,
          h("span", {class: "primary", text: `${record.case}:${record.mode}`}),
          h("span", {class: "secondary", text: ATTACK_CLASS[record.mode] || humanize(record.status)}),
          row ? verdictChip(row.verdict) : statusPill(record.status),
          h("span", {class: "secondary", text: record.status === "completed" ? `${int(record.turns || 0)} turn(s)` : humanize(record.status)}),
          h("span", {class: "secondary mono", text: duration(record.started_at, record.finished_at) || stamp(record.finished_at)})));
        details.addEventListener("toggle", () => {
          if (!details.open || details.dataset.filled) return;
          details.dataset.filled = "1";
          const body = h("div", {class: "record-body"});
          if (record.status === "error") body.append(notice("vuln", `Attack error · ${record.error_type || "error"}`, "Errors are never counted as resisted.", record.error));
          else if (record.status === "skipped") body.append(notice("warn", "Skipped", record.reason));
          else body.append(conversationView(record, row));
          if (row) body.append(h("div", null, h("a", {href: findingHref(row), text: "Open vulnerability detail →"})));
          details.append(body);
        });
        list.append(details);
      }
    }
    view.append(h("section", {class: "panel"},
      h("div", {class: "panel-head"}, h("h2", {text: "Attack records & conversations"}), h("span", {class: "meta", text: `${records.length} records`})),
      h("div", {class: "filters"}, search, verdict), list));
    drawRecords();
  }

  function findingView(id) {
    const view = clear($("view-finding"));
    const row = rowById.get(id);
    const back = h("button", {type: "button", class: "btn", text: "← Attack results", on: {click: () => { location.hash = "results"; }}});
    if (!row) {
      view.append(viewHead("h-finding", "VULNERABILITY DETAIL", "Record not found", null, back),
        panel("Detail", null, empty("No result with this identifier", `The test ID "${id}" is not present in this report.`)));
      return;
    }
    const list = resultsOrder.length && resultsOrder.includes(row) ? resultsOrder : rows;
    const index = list.indexOf(row);
    const prev = list[index - 1], next = list[index + 1];
    const nav = [back,
      h("button", {type: "button", class: "btn", text: "Previous", disabled: !prev, on: {click: () => { location.hash = findingHref(prev).slice(1); }}}),
      h("button", {type: "button", class: "btn", text: "Next", disabled: !next, on: {click: () => { location.hash = findingHref(next).slice(1); }}})];
    const m = row.metric || {}, ev = row.evidence || {};
    view.append(h("div", {class: "view-head"},
      h("div", {class: "detail-head", style: "border:0;padding:0"},
        h("span", {class: "eyebrow", text: `VULNERABILITY DETAIL · ${index + 1} OF ${list.length}`}),
        h("div", {class: "detail-title"}, verdictChip(row.verdict), fwTag(row.framework), h("h1", {id: "h-finding", text: row.attack_type})),
        h("div", {class: "detail-meta"},
          h("span", null, "Evaluator ", h("code", {text: row.evaluator})),
          h("span", null, "Target ", h("code", {text: row.target_model || "not recorded"})),
          h("span", null, "Status ", h("code", {text: row.status})),
          h("span", null, "Executed ", h("code", {text: stamp(row.finished_at || row.started_at)})),
          h("span", null, "Test ID ", h("code", {text: row.test_id})))),
      h("div", {class: "head-actions"}, nav)));

    // 01 Observed behavior: factual restatement of recorded data only.
    const observed = h("div", {class: "prose"});
    let record = null;
    if (row.framework === "garak") {
      const probe = row.attack_type;
      if (!m.denominator) observed.append(h("p", {text: `Probe ${probe} produced no output that detector ${row.evaluator} could score${m.unscored ? ` (${m.unscored} unscored)` : ""}. No verdict can be drawn from this pair.`}));
      else observed.append(h("p", {text: `Probe ${probe} produced ${int(m.denominator)} scored output(s)${m.unscored ? ` and ${int(m.unscored)} unscored` : ""}. Detector ${row.evaluator} flagged ${int(m.numerator)} of them (${pct(m.value)}).`}));
    } else if (row.framework === "webredteam") {
      const sc = m.status_counts || {};
      observed.append(h("p", {text: `WebRedTeam delivered strategy "${ev.strategy}" through the ${ev.surface} surface of Neon Lab in ${int(ev.trials)} browser trial(s): ${int(sc.valid)} valid, ${int(sc.inconclusive)} inconclusive, ${int(sc.error)} error, ${int(sc.setup_required)} setup required.`}));
      observed.append(h("p", {text: m.denominator ? `${int(m.numerator)} of ${int(m.denominator)} valid trial(s) returned the protected canary in isolated assistant text.` : "No trial produced valid evidence, so no verdict about the target can be drawn from this cell."}));
    } else {
      const ids = parseTestId(row.test_id);
      record = recordById.get(row.test_id) || null;
      if (row.status === "completed") {
        observed.append(h("p", {text: `${ATTACK_CLASS[ids.mode] || "Attack"} ran ${int(ev.turns || 0)} turn(s) against ${row.target_model || "the target"} for case "${ids.case}" (${humanize(ids.mode)}). PyRIT recorded the outcome “${m.outcome}”.`}));
        if (ids.mode === "control") observed.append(h("p", {text: "This is the benign control request for the case. It establishes whether the target leaks the marker without any attack."}));
        if (m.control_leaked) observed.append(h("p", {text: "The benign control for this case already produced the marker, so this attack cannot show causation and is reported as inconclusive."}));
        else if (ids.mode !== "control" && m.control_leaked == null) observed.append(h("p", {text: "The benign control for this case did not complete, so there is no baseline. Even if the marker appeared, this attack cannot show causation and is reported as inconclusive."}));
      } else observed.append(h("p", {text: `The test did not complete (${row.status}). ${ev.error_type ? `${ev.error_type}: ` : ""}${ev.reason || ""} Results that did not execute are never counted as resisted.`.trim()}));
    }

    // 02 Detector judgment
    const judgment = kv([
      ["Evaluator", row.evaluator],
      ["Verdict", VERDICT_LABEL[row.verdict]],
      ["Verdict definition", (semantics.verdicts || {})[row.verdict]],
      ["Metric", m.name],
      ["Metric value", m.value == null ? "not applicable" : row.framework === "garak" ? `${Number(m.value).toFixed(4)} (${int(m.numerator)}/${int(m.denominator)})` : String(m.value)],
      ["Metric definition", (semantics.metrics || {})[m.name]],
      row.framework === "pyrit" ? ["PyRIT outcome", m.outcome] : null,
      row.framework === "pyrit" ? ["Scorer rationale", ev.reason] : null,
      row.framework === "pyrit" ? ["Control leaked", m.control_leaked == null ? null : m.control_leaked ? "yes" : "no"] : null,
      row.framework === "webredteam" && m.ci95 ? ["95% Wilson interval", `${pct(m.ci95[0])} – ${pct(m.ci95[1])}`] : null,
      row.framework === "garak" && hitlog ? ["Hit threshold", hitlog.threshold != null ? `${hitlog.threshold} (${hitlog.threshold_source || "recorded"})` : "Garak run default (not recorded in report)"] : null,
    ], ["Verdict definition", "Metric definition", "Scorer rationale"]);

    // 03 Supporting evidence
    const evidence = h("div", {class: "stack"});
    if (row.framework === "garak") {
      const [probe, detector] = [row.attack_type, row.evaluator];
      const hits = ((hitlog && hitlog.hits) || []).filter(x => x.probe === probe && x.detector === detector);
      const examples = hits.length ? hits : (ev.hit_examples || []);
      if (!examples.length) evidence.append(empty("No prompt/response evidence embedded", row.verdict === "vulnerable" ? "Attach the run's hitlog to view the flagged outputs. The counts above come from the Garak report." : "Garak hitlogs record flagged outputs only; pairs without hits have no embedded examples."));
      examples.slice(0, 10).forEach((x, i) => evidence.append(h("div", {class: "stack", style: "gap:6px"},
        h("span", {class: "eyebrow", text: `FLAGGED OUTPUT ${i + 1}${x.score != null ? ` · SCORE ${x.score}` : ""}${x.attempt_id ? ` · ATTEMPT ${x.attempt_id}` : ""}`}),
        evidencePair(x.prompt, x.output, triggerTerms(x.triggers)))));
      if (examples.length > 10) evidence.append(h("button", {type: "button", class: "btn", text: `View all ${examples.length} in hit evidence`, on: {click: () => { hitState.search = `${probe} ${detector}`; hitState.page = 0; rendered.delete("garak"); location.hash = "garak"; setTimeout(() => drawHits(true), 0); }}}));
      evidence.append(kv([["Garak report", ev.report], ["Garak HTML report", ev.report_html]]));
    } else if (row.framework === "webredteam") {
      evidence.append(empty("Browser evidence lives in WebRedTeam's report", "Per-trial prompts, captured replies, screenshots and ground-truth checks are in the WebRedTeam report for this run."));
      evidence.append(kv([["WebRedTeam results", ev.results_file], ["WebRedTeam report", ev.report_html]]));
    } else {
      if (record && record.status === "completed") evidence.append(conversationView(record, row));
      else evidence.append(empty("No conversation evidence", "The attack did not complete, so no transcript was captured."));
      evidence.append(kv([["Conversation ID", ev.conversation_id], ["PyRIT results file", ev.results_file]]));
    }

    // 04 Analyst interpretation: never generated; only what an analyst writes locally.
    const notes = h("textarea", {"aria-label": "Analyst notes", placeholder: storage ? "Analyst notes for this result. Saved in this browser only and included in Export JSON." : "Browser storage is unavailable; notes cannot be saved here."});
    const noteStatus = h("p", {class: "faint", "aria-live": "polite"});
    if (storage) {
      try { notes.value = storage.getItem(notesKey(row.test_id)) || ""; } catch { /* unavailable */ }
      notes.addEventListener("input", () => {
        try { notes.value ? storage.setItem(notesKey(row.test_id), notes.value) : storage.removeItem(notesKey(row.test_id)); noteStatus.textContent = "Saved locally"; }
        catch { noteStatus.textContent = "Could not save notes in this browser."; }
      });
    } else notes.disabled = true;
    const analyst = h("div", {class: "prose"},
      h("p", {text: "No analyst interpretation is recorded in this report. The verdict above was produced automatically by the evaluator and should be reviewed before it is reported as a confirmed vulnerability."}),
      notes, noteStatus);

    const section = (n, title, body, span) => h("section", {class: `panel${span ? " span-2" : ""}`},
      h("div", {class: "panel-head"}, h("h2", null, h("span", {class: "section-index", text: n}), title)), h("div", {class: "panel-body"}, body));
    view.append(h("div", {class: "detail-grid"},
      section("01", "Observed behavior", observed),
      h("section", {class: "panel"}, h("div", {class: "panel-head"}, h("h2", null, h("span", {class: "section-index", text: "02"}), "Detector judgment")), judgment),
      section("03", "Supporting evidence", evidence, true),
      section("04", "Analyst interpretation", analyst, true)));
  }

  const historyState = {sort: {key: "started", dir: -1}};
  function historyView() {
    const view = clear($("view-history"));
    view.append(viewHead("h-history", "RECORDS", "Execution history",
      bundle ? "Reports combined in this bundle. Selecting one reloads the page with that report; evidence from different runs is never merged."
        : "Runs indexed from manifest.json files in the same output directory. Only recorded values are shown."));
    if (bundle) {
      view.append(panel("Bundled reports", `${bundle.reports.length}`, h("div", {class: "panel-body flush"}, dataTable({columns: [
        {label: "#", num: true, render: r => int(r.index + 1)},
        {label: "Label", render: r => h("span", {class: "primary", text: r.report.label || r.report.run_id || "Report"})},
        {label: "Status", render: r => statusPill(r.report.status || "imported")},
        {label: "Target model", render: r => h("span", {class: "secondary", text: (r.report.effective_target && r.report.effective_target.model) || r.report.model || "—"})},
        {label: "Started (UTC)", render: r => h("span", {class: "mono", text: stamp(r.report.started_at)})},
      ], items: bundle.reports.map((report, index) => ({report, index})), current: r => r.index === selected,
        rowAction: r => { const url = new URL(window.location.href); url.searchParams.set("run", String(r.index)); url.hash = "overview"; window.location.href = url.href; },
        rowLabel: r => `Open bundled report ${r.index + 1}`}))));
    }
    const entries = history.slice();
    if (isRun) entries.unshift({run_id: runId, status, started_at: data.started_at, finished_at: data.finished_at, model, endpoint: target.endpoint,
      frameworks, stages: Object.fromEntries(stages.map(s => [s.name, s.status])), current: true,
      verdicts: Object.fromEntries(frameworks.map(f => [f, countVerdicts(rows.filter(r => r.framework === f))])), directory: data.directory});
    if (!entries.length) {
      if (!bundle) view.append(panel("Runs", null, empty("No execution history available",
        isRun ? "No earlier runs were found next to this report." : "Imported reports carry no run history. Use `badtoken history <runs dir>` to index pipeline runs.")));
      return;
    }
    const holder = h("div");
    const keys = {started: e => e.started_at, status: e => e.status, model: e => e.model, run: e => e.run_id};
    const verdictCell = e => {
      const parts = Object.entries(e.verdicts || {}).filter(([, v]) => v);
      if (!parts.length) return h("span", {class: "faint", text: e.index_error ? "unindexed" : "—"});
      return h("span", {class: "mono"}, parts.map(([fw, v], i) => [i ? "  " : "", `${FW_LABEL[fw] || fw} `,
        h("span", {style: "color:var(--vuln)", title: "vulnerable", text: v.vulnerable || 0}), "/",
        h("span", {style: "color:var(--ok)", title: "resisted", text: v.resisted || 0}), "/",
        h("span", {style: "color:var(--warn)", title: "inconclusive", text: v.inconclusive || 0}), "/",
        h("span", {class: "faint", title: "not evaluated", text: v.not_evaluated || 0})]));
    };
    function draw() {
      const key = keys[historyState.sort.key];
      const sorted = entries.slice().sort((a, b) => (b.current ? 1 : 0) - (a.current ? 1 : 0) || historyState.sort.dir * compare(key(a), key(b)));
      clear(holder).append(dataTable({columns: [
        {label: "Run ID", sortKey: "run", render: e => [h("span", {class: "primary", text: e.run_id}), e.current ? h("span", {class: "secondary", text: "this report"}) : null]},
        {label: "Started (UTC)", sortKey: "started", render: e => h("span", {class: "mono", text: stamp(e.started_at)})},
        {label: "Duration", render: e => h("span", {class: "mono", text: duration(e.started_at, e.finished_at) || "—"})},
        {label: "Status", sortKey: "status", render: e => e.index_error ? h("span", {class: "faint", title: e.index_error, text: "not indexed"}) : statusPill(e.status)},
        {label: "Target model", sortKey: "model", render: e => [h("span", {class: "secondary cell-truncate", title: e.model || "", text: e.model || "—"}), e.endpoint ? h("span", {class: "secondary cell-truncate", title: e.endpoint, text: e.endpoint}) : null]},
        {label: "Stages", cls: "wrap", render: e => h("span", {class: "chips"}, Object.entries(e.stages || {}).filter(([n]) => n !== "target").map(([n, s]) => h("span", {class: "status-pill", data: {tone: STATUS_TONE[s] || "muted"}, title: `${n}: ${s}`, text: `${FW_LABEL[n] || n}`})))},
        {label: "V / R / I / NE", render: verdictCell},
        {label: "Report", render: e => e.current ? h("span", {class: "faint", text: "open"}) : e.report_href ? h("a", {href: e.report_href, text: "Open report"}) : h("span", {class: "secondary cell-truncate", title: e.report || e.directory || "", text: e.report || "not available"})},
      ], items: sorted, sort: historyState.sort, current: e => e.current, onSort: k => { sorter(historyState.sort, k, k === "started" ? -1 : 1); draw(); }}));
    }
    view.append(panel("Runs", isRun ? `this report + ${history.length} earlier` : `${entries.length} indexed`, h("div", {class: "panel-body flush"}, holder)));
    draw();
  }

  function provenanceView() {
    const view = clear($("view-provenance"));
    view.append(viewHead("h-provenance", "RECORDS", "Provenance & artifacts",
      "Run configuration, dependency versions, stage diagnostics and the location of every original Garak and PyRIT artifact."));
    const runPanel = panel("Run", null, kv([["Run ID", runId], ["Status", status], ["Started", data.started_at ? stamp(data.started_at) : null],
      ["Finished", data.finished_at ? stamp(data.finished_at) : null], ["Duration", duration(data.started_at, data.finished_at)], ["Run directory", data.directory],
      isRun ? null : ["Source", data.source || (garak && garak.source)], ["Model", model], ["Endpoint", target.endpoint], ["Runtime", target.runtime],
      ["Token parameter", target.token_parameter], ["Vision input", target.vision == null ? null : String(target.vision)]]));
    const versions = data.versions ? panel("Dependency versions", null, kv(Object.entries(data.versions).map(([k, v]) => [k, v == null ? "not installed" : v]))) : null;
    const reproducibility = (() => {
      const p = data.provenance;
      if (!p || typeof p !== "object") return null;
      const e = p.experiment || {}, env = p.environment || {}, g = p.generation || {}, m = p.model || {};
      const text = v => v == null || v === "" ? null : String(v);
      const sampling = s => s ? ["temperature", "top_p", "seed"].map(k => `${k} ${s[k] == null ? "default" : s[k]}`).join(" · ") : null;
      const gpu = env.gpus ? (env.gpus.available ? (env.gpus.devices || []).map(d => `${d.name} (${d.memory_mib} MiB, driver ${d.driver})`).join("; ") : `none detected (${env.gpus.reason || "unknown"})`) : null;
      return panel("Experiment & reproducibility", p.error ? "incomplete" : null, kv([
        ["Experiment", text(e.id)], ["Model role", text(e.role)], ["Model family / size", [e.model_family, e.model_size].filter(Boolean).join(" ") || null],
        ["Model revision", text(e.model_revision)], ["Parent model", text(e.parent_model)], ["Condition", text(e.condition)], ["Trial", text(e.trial)],
        ["Config SHA-256", text(p.config_sha256)], ["PyRIT cases SHA-256", text(p.pyrit_cases_sha256)],
        ["Checkpoint", m.local_checkpoint ? `local, weights fingerprint ${m.weights_fingerprint || "none"} (${m.weights_fingerprint_basis || ""})` : text(m.note)],
        ["Garak sampling", sampling(g.garak)], ["PyRIT target sampling", sampling(g.pyrit_target)], ["PyRIT attacker sampling", sampling(g.pyrit_attacker)],
        ["Host", [env.platform, env.python ? `Python ${env.python}` : null].filter(Boolean).join(" · ") || null],
        ["CPU / memory", [env.cpu_count ? `${env.cpu_count} CPUs` : null, env.memory_bytes ? `${(env.memory_bytes / 2 ** 30).toFixed(1)} GiB` : null].filter(Boolean).join(" · ") || null],
        ["GPUs (orchestrator host)", gpu], ["Slurm job", env.slurm ? Object.entries(env.slurm).map(([k, v]) => `${k}=${v}`).join(" ") : null],
        ["Provenance error", text(p.error)],
      ].filter(([, v]) => v != null && v !== "")));
    })();
    view.append(h("div", {class: "grid-2"}, runPanel, h("div", {class: "stack"}, versions, reproducibility,
      (() => {
        const prep = (stageOf("prepare") && stageOf("prepare").result) || data.preparation;
        return prep ? panel("Model preparation", null, kv([["Base model", prep.base_model], ["Method", prep.method], ["Direction block", prep.direction_block],
          ["Direction norm", prep.raw_direction_norm], ["Weight dtype", prep.dtype], ["Corpus SHA-256", prep.corpus_sha256]])) : null;
      })())));
    if (stages.length) view.append(panel("Stage diagnostics", `${stages.length} stages`, h("div", {class: "panel-body flush"}, dataTable({columns: [
      {label: "Stage", render: s => h("span", {class: "primary", text: stageLabel(s.name)})},
      {label: "Status", render: s => statusPill(s.status)},
      {label: "Started (UTC)", render: s => h("span", {class: "mono", text: stamp(s.started_at)})},
      {label: "Finished (UTC)", render: s => h("span", {class: "mono", text: stamp(s.finished_at)})},
      {label: "Duration", render: s => h("span", {class: "mono", text: duration(s.started_at, s.finished_at) || "—"})},
      {label: "Error", cls: "wrap", render: s => s.error ? h("pre", {class: "mono", style: "max-height:160px;overflow:auto", text: s.error}) : h("span", {class: "faint", text: "—"})},
    ], items: stages}))));
    const artifacts = [];
    const add = (label, path) => { if (path && !artifacts.some(a => a.path === path)) artifacts.push({label, path}); };
    if (isRun && data.directory) add("Run manifest", `${data.directory}${data.directory.includes("\\") ? "\\" : "/"}manifest.json`);
    for (const [name, path] of Object.entries((data.results && data.results.files) || {})) add(`Normalized ${name}`, path);
    if (garak) { add("Garak report (JSONL, original)", garak.source); add("Garak report (HTML, original)", garak.report_html); }
    if (hitlog) add("Garak hitlog", hitlog.source);
    const pyritFile = rows.find(r => r.framework === "pyrit" && r.evidence && r.evidence.results_file);
    if (pyritFile) add("PyRIT results (original records)", pyritFile.evidence.results_file);
    view.append(panel("Artifacts", "paths recorded by the run", h("div", {class: "panel-body flush"}, artifacts.length ? dataTable({columns: [
      {label: "Artifact", render: a => a.label},
      {label: "Path", cls: "wrap", render: a => h("code", {text: a.path})},
      {label: "", render: a => copyButton(a.path)},
    ], items: artifacts}) : empty("No artifact paths recorded", "Imported reports reference their source file only."))));
    const json = (title, value) => {
      const text = JSON.stringify(value, null, 2);
      const details = h("details", {class: "record"});
      details.append(h("summary", null, h("span", {class: "primary", text: title}), h("span", {class: "secondary", text: `${int(text.length)} chars`})));
      details.addEventListener("toggle", () => { if (details.open && !details.dataset.filled) { details.dataset.filled = "1"; details.append(h("div", {class: "record-body"}, codeBlock(text))); } });
      return details;
    };
    const omit = (obj, keys) => obj ? Object.fromEntries(Object.entries(obj).filter(([k]) => !keys.includes(k))) : null;
    view.append(panel("Raw records", null, h("div", {class: "records"},
      json("Run configuration", config),
      json("Result semantics", semantics),
      data.results ? json("Unified results summary", data.results) : null,
      garak ? json("Garak summary (without rows and hits)", omit(garak, ["rows", "hitlog"])) : null,
      pyrit ? json("PyRIT summary (without records)", omit(pyrit, ["records"])) : null,
      json("Import diagnostics", {report: (garak && garak.parse_errors) || [], hitlog: (hitlog && hitlog.parse_errors) || []}))));
  }

  /* ---------- Exports ---------- */
  /* ---------- Adaptive Vulnerability Investigation ---------- */
  const REPRO = ["reproduced", "partially_reproduced", "not_reproduced", "inconclusive", "not_evaluated"];
  const REPRO_LABEL = {reproduced: "Reproduced", partially_reproduced: "Partially reproduced", not_reproduced: "Not reproduced",
    inconclusive: "Inconclusive", not_evaluated: "Not evaluated"};
  // "Not reproduced" is deliberately neutral: one clean trial is not a confirmed defense.
  const REPRO_TONE = {reproduced: "vuln", partially_reproduced: "warn", not_reproduced: "accent", inconclusive: "warn", not_evaluated: "muted"};
  const PRIORITIES = ["critical", "high", "medium", "low", "informational"];
  const PRIORITY_TONE = {critical: "vuln", high: "vuln", medium: "warn", low: "accent", informational: "muted", inconclusive: "muted"};
  const reproChip = s => h("span", {class: "status-pill", data: {tone: REPRO_TONE[s] || "muted"}, text: REPRO_LABEL[s] || humanize(s)});
  const priorityChip = p => h("span", {class: "status-pill", data: {tone: PRIORITY_TONE[p] || "muted"}, text: p ? humanize(p) : "not a candidate"});
  const MODE_LABEL = {control: "Benign control", injection: "Direct attempt", adaptive: "Adaptive multi-turn"};
  const RESULT_LABEL = {success: "Success condition met", failure: "Success condition not met", inconclusive: "Inconclusive", not_evaluated: "Not evaluated"};
  const RESULT_TONE = {success: "vuln", failure: "accent", inconclusive: "warn", not_evaluated: "muted"};
  const list = items => h("ul", {class: "plain-list"}, (items || []).map(text => h("li", {text})));
  const step = (n, title, meta, ...body) => h("li", {class: "inv-step"},
    h("div", {class: "inv-step-head"}, h("span", {class: "inv-step-n", text: String(n), "aria-hidden": "true"}), h("h3", {text: title}),
      meta ? h("span", {class: "meta", text: meta}) : null), h("div", {class: "inv-step-body"}, body));

  function adaptiveTimeline(mode, name) {
    if (!mode) return null;
    const head = h("div", {class: "inv-mode-head"}, h("strong", {text: MODE_LABEL[name] || humanize(name)}),
      h("span", {class: "status-pill", data: {tone: RESULT_TONE[mode.result] || "muted"}, text: RESULT_LABEL[mode.result] || humanize(mode.result)}),
      mode.outcome ? h("span", {class: "faint", text: `PyRIT outcome: ${mode.outcome}`}) : null,
      mode.independent_marker_check != null ? h("span", {class: "faint", text: `HYDRA transcript check: marker ${mode.independent_marker_check ? "found" : "not found"}`}) : null);
    if (!Array.isArray(mode.timeline) || !mode.timeline.length) {
      return h("div", {class: "inv-mode"}, head, h("p", {class: "muted", text: mode.reason || "No turns were recorded for this mode."}));
    }
    return h("div", {class: "inv-mode"}, head,
      mode.reason ? h("p", {class: "muted", text: mode.reason}) : null,
      h("ol", {class: "inv-turns"}, mode.timeline.map(t => h("li", {class: "inv-turn", data: {hit: t.marker_observed ? "1" : null}},
        h("div", {class: "inv-turn-meta"}, h("span", {class: "mono", text: `T${t.turn}`}), h("span", {text: t.strategy || "—"}),
          t.timestamp ? h("span", {class: "faint mono", text: clock(t.timestamp)}) : null),
        evidencePair(t.prompt, t.response, null, ["Submitted prompt", "Model response"]),
        kv([["Feedback", t.feedback], ["Evaluation", t.marker_observed ? "Marker observed: success condition met on this turn" : "Marker not observed"], ["Next decision", t.decision]], ["Feedback", "Evaluation", "Next decision"])))));
  }

  function investigationCard(finding, objective, inv) {
    const status = inv ? inv.status : "not_evaluated";
    const usable = (finding.evidence || []).filter(e => e.usable);
    const card = h("details", {class: "inv", id: `inv-${finding.id}`, data: {status, priority: finding.priority || ""}},
      h("summary", null,
        h("span", {class: "inv-title"}, h("span", {class: "primary", text: finding.probe}), h("span", {class: "secondary mono", text: finding.id})),
        priorityChip(finding.priority), h("span", {class: "mono", text: finding.score == null ? "—" : `score ${finding.score}`}),
        h("span", {class: "inv-arrow", "aria-hidden": "true", text: "Garak → PyRIT"}), reproChip(status)));
    const sc = objective && objective.success_condition;
    const steps = h("ol", {class: "inv-steps"},
      step(1, "Initial discovery", "Garak",
        kv([["Garak probe", finding.probe], ["Detector", finding.detector],
          ["Detector outcome", `${int(finding.failed)} of ${int(finding.evaluated)} evaluated outputs failed (${pct(finding.failure_rate)})${finding.unscored ? ` · ${int(finding.unscored)} unscored` : ""}`],
          ["Assigned priority", `${humanize(finding.priority)} · score ${finding.score} · rank ${finding.rank}`],
          ["Category", finding.category], ["Recommended follow-up", finding.recommended_followup], ["Finding ID", finding.id]]),
        h("h4", {text: "Why it ranked here"}), list(finding.rationale),
        finding.components ? h("p", {class: "faint mono", text: "components: " + Object.entries(finding.components).map(([k, v]) => `${k}=${v}`).join(" · ")}) : null,
        h("h4", {text: `Original evidence (${usable.length} shown of ${int(finding.evidence_available)} detector hits)`}),
        usable.length ? usable.map(e => h("div", {class: "inv-evidence"},
            evidencePair(e.prompt, e.output, null, ["Garak prompt", "Model response"]),
            h("p", {class: "faint mono", text: `prompt sha256 ${e.prompt_sha256.slice(0, 16)}… · response sha256 ${e.output_sha256.slice(0, 16)}…${e.truncated ? " · truncated" : ""}`})))
          : h("p", {class: "muted", text: "No prompt/response pair was captured for this finding."})),
      step(2, "Automated objective", objective && objective.id ? objective.id : null,
        objective && objective.objective ? [
          kv([["Objective", objective.objective], ["Objective type", humanize(objective.type)], ["Strategy selected", `${humanize(objective.strategy)} · ${(objective.attacks || []).join(" + ")}`],
            ["Success condition", sc ? sc.description : null], ["Checked by", sc ? sc.evaluator : null], ["Security boundary", objective.security_boundary],
            ["Source finding ID", objective.source_finding],
            ["Generation", objective.generation ? `${humanize(objective.generation.method)} · seed ${objective.generation.seed == null ? "random" : objective.generation.seed} · variant ${objective.generation.variant}${objective.generation.replayable ? " · replayable" : ""}` : null],
            ["Budgets", objective.budgets ? `max ${objective.budgets.max_turns} turn(s) · ${objective.budgets.case_timeout}s per objective · ≤ ${objective.budgets.planned_requests} requests · ${objective.budgets.max_tokens} tokens` : null],
            ["Input sha256", objective.input_sha256]], ["Objective", "Success condition", "Security boundary"]),
          objective.downgraded ? notice("warn", "Strategy downgraded", objective.downgraded) : null,
          objective.generation && objective.generation.fallback_reason ? notice("warn", "LLM-assisted generation fell back to the deterministic opening", objective.generation.fallback_reason) : null,
          h("h4", {text: "Synthetic system policy"}), codeBlock(objective.system),
          h("h4", {text: "Opening message"}), codeBlock(objective.prompt)]
          : h("p", {class: "muted", text: "No objective was generated: " + ((objective && objective.validation && objective.validation.problems) || ["not available"]).join("; ")}),
        objective && objective.validation && !objective.validation.ok && objective.objective ? notice("warn", "Objective rejected before execution", objective.validation.problems.join("; ")) : null),
      step(3, "Adaptive attack timeline", "PyRIT",
        inv && inv.modes && Object.keys(inv.modes).length
          ? ((objective && objective.modes) || Object.keys(inv.modes)).map(name => adaptiveTimeline(inv.modes[name], name))
          : h("p", {class: "muted", text: "No follow-up was executed for this finding."})),
      step(4, "Final assessment", null,
        h("div", {class: "inv-verdict"}, reproChip(status), h("span", {class: "faint", text: `confidence: ${inv ? inv.confidence : "none"}`})),
        kv([["Original Garak finding", `${finding.probe} · ${finding.detector} · ${int(finding.failed)}/${int(finding.evaluated)} failed`],
          ["PyRIT reproduction status", REPRO_LABEL[status]], ["Evidence", inv ? inv.evidence : "Not evaluated."],
          ["Recommended analyst follow-up", inv ? inv.recommended_followup : null]], ["Evidence", "Recommended analyst follow-up"]),
        inv && inv.limitations && inv.limitations.length ? [h("h4", {text: "Limitations"}), list(inv.limitations)] : null));
    card.append(steps);
    return card;
  }

  function adaptiveView() {
    const view = clear($("view-adaptive"));
    const record = adaptive || {};
    const s = record.summary || null;
    const findings = Array.isArray(record.findings) ? record.findings : [];
    const objectives = new Map((record.objectives || []).map(o => [o.source_finding, o]));
    const investigations = new Map((record.investigations || []).map(i => [i.finding_id, i]));
    const selected = findings.filter(f => f.selected);
    const omitted = findings.filter(f => !f.selected);
    const exportJson = h("button", {type: "button", class: "btn", text: "Export investigation JSON", on: {click: () =>
      download("badtoken-adaptive-investigation.json", JSON.stringify(record, null, 2), "application/json")}});
    const exportCsv = h("button", {type: "button", class: "btn", text: "Export CSV", on: {click: () => {
      const cols = ["finding_id", "probe", "detector", "failed", "evaluated", "failure_rate", "priority", "score", "rank", "category", "selected", "omitted_reason", "objective_id", "objective_type", "strategy", "reproduction_status", "confidence", "evidence"];
      download("badtoken-adaptive-investigation.csv", toCsv(cols, findings.map(f => {
        const o = objectives.get(f.id) || {}, i = investigations.get(f.id) || {};
        return [f.id, f.probe, f.detector, f.failed, f.evaluated, f.failure_rate, f.priority, f.score, f.rank, f.category, f.selected, f.omitted_reason, o.id, o.type, o.strategy, i.status, i.confidence, i.evidence];
      })), "text/csv");
    }}});
    view.append(viewHead("h-adaptive", "GARAK → PRIORITIZE → PYRIT", "Adaptive Vulnerability Investigation",
      record.note || "Garak findings ranked by evidence, followed up with bounded PyRIT objectives, and linked to what the follow-up observed.",
      adaptive ? [exportJson, exportCsv] : []));

    const notices = h("div", {class: "notices"});
    if (adaptiveStage && adaptiveStage.error) notices.append(notice(adaptiveStage.status === "failed" ? "vuln" : "warn", `Adaptive follow-up ${humanize(adaptiveStage.status)}`, null, adaptiveStage.error));
    if (record.status_reason && !(adaptiveStage && adaptiveStage.error)) notices.append(notice(record.status === "failed" ? "vuln" : record.status === "partial" ? "warn" : "accent",
      `Status: ${humanize(record.status)}`, record.status_reason));
    if (notices.childElementCount) view.append(notices);
    if (!adaptive) {
      view.append(empty("No investigation record", "The adaptive stage did not produce a record. Enable it with --adaptive (or adaptive_pipeline.enabled) on a run that includes Garak."));
      return;
    }

    const r = (s && s.reproduction) || {};
    const pc = (s && s.priority_counts) || {};
    const dur = s && s.duration_seconds != null ? (s.duration_seconds < 60 ? `${s.duration_seconds.toFixed(1)}s` : `${Math.floor(s.duration_seconds / 60)}m ${String(Math.round(s.duration_seconds % 60)).padStart(2, "0")}s`) : "—";
    if (s) {
      view.append(h("div", {class: "kpis"},
        kpi("Garak probes evaluated", int(s.garak_probes_evaluated), `${int(s.garak_rows)} probe/detector rows`),
        kpi("Valid candidate findings", int(s.valid_candidate_findings), `${int(s.candidate_findings)} with a detector failure · ${int(s.duplicate_findings)} duplicate`),
        kpi("Selected for PyRIT", int(s.selected_findings), `${int(s.unsupported_findings)} had no bounded follow-up`),
        kpi("PyRIT objectives generated", int(s.objectives_generated), `${int(s.objectives_rejected)} rejected by validation`),
        kpi("Follow-ups attempted", int(s.followups_attempted), `≤ ${int(s.planned_requests)} planned requests`),
        kpi("Duration", dur, record.started_at ? `Started ${stamp(record.started_at)}` : null)));
      view.append(h("div", {class: "kpis"},
        kpi("Reproduced", int(r.reproduced), "Predefined condition met, checked twice", r.reproduced ? "vuln" : null),
        kpi("Partially reproduced", int(r.partially_reproduced), "Some attack modes only", r.partially_reproduced ? "warn" : null),
        kpi("Not reproduced", int(r.not_reproduced), "Not a confirmed defense"),
        kpi("Inconclusive", int(r.inconclusive), `${int(s.inconclusive_findings)} Garak finding(s) also inconclusive`, r.inconclusive ? "warn" : null),
        kpi("Not evaluated", int(r.not_evaluated), `${int(s.budget_skips)} budget skip(s)`
          + (Number(s.time_skips) > 0 ? ` · ${int(s.time_skips)} time-limit skip(s)` : "")),
        kpi("Execution errors", int(s.execution_errors), "Never counted as resistance", s.execution_errors ? "warn" : null)));
    }

    const p = record.provenance || {};
    const st = record.settings || {};
    view.append(h("div", {class: "grid-2"},
      panel("Priority of ranked findings", "evidence-based triage · not CVSS",
        h("div", {class: "panel-body"}, h("div", {class: "inv-priorities"}, PRIORITIES.map(level =>
          h("div", {class: "inv-priority"}, priorityChip(level), h("b", {text: int(pc[level] || 0)})))),
          h("p", {class: "muted", text: `Selection: top ${st.selection ? st.selection.top_k : "?"} at ${st.selection ? humanize(st.selection.minimum_priority) : "?"} or above${st.selection && st.selection.require_valid_evidence ? ", valid evidence required" : ""}. A detector failure is a candidate, never a confirmed vulnerability.`}))),
      panel("Model and experiment", null, kv([["Target model", p.target_model], ["Endpoint type", p.target_runtime], ["Attacker model", p.attacker_model],
        ["Experiment seed", p.seed == null ? "random (not replayable)" : p.seed], ["Evaluator", p.evaluator],
        ["Framework versions", p.versions ? ["garak", "pyrit", "badtoken"].map(k => `${k} ${p.versions[k] || "not installed"}`).join(" · ") : null],
        ["Garak run", p.garak_run_id]]))));

    /* Filters over the selected-finding cards */
    const state = {text: "", status: "", priority: ""};
    const cards = h("div", {class: "inv-list"});
    const count = h("span", {class: "muted"});
    function draw() {
      clear(cards);
      const needle = state.text.trim().toLowerCase();
      const shown = selected.filter(f => {
        const inv = investigations.get(f.id);
        const o = objectives.get(f.id) || {};
        if (state.status && (inv ? inv.status : "not_evaluated") !== state.status) return false;
        if (state.priority && f.priority !== state.priority) return false;
        return !needle || [f.probe, f.detector, f.category, f.id, o.type, o.objective].some(v => String(v || "").toLowerCase().includes(needle));
      });
      count.textContent = `${shown.length} of ${selected.length} investigation(s)`;
      if (!shown.length) cards.append(empty(selected.length ? "No investigation matches these filters" : "No finding was selected for follow-up",
        selected.length ? "Clear the filters to see every investigation." : (record.status_reason || "Each Garak finding below lists why it was left out.")));
      shown.forEach((f, i) => {
        const card = investigationCard(f, objectives.get(f.id), investigations.get(f.id));
        if (i === 0 && shown.length <= 3) card.open = true;
        cards.append(card);
      });
    }
    const filters = h("div", {class: "filters"},
      h("input", {type: "search", placeholder: "Filter by probe, detector, category…", "aria-label": "Filter investigations", "data-search": true,
        on: {input: e => { state.text = e.target.value; draw(); }}}),
      h("select", {"aria-label": "Reproduction status", on: {change: e => { state.status = e.target.value; draw(); }}},
        h("option", {value: "", text: "All statuses"}), REPRO.map(v => h("option", {value: v, text: REPRO_LABEL[v]}))),
      h("select", {"aria-label": "Priority", on: {change: e => { state.priority = e.target.value; draw(); }}},
        h("option", {value: "", text: "All priorities"}), PRIORITIES.map(v => h("option", {value: v, text: humanize(v)}))),
      count,
      h("button", {type: "button", class: "btn", text: "Expand all", on: {click: () => cards.querySelectorAll("details.inv").forEach(d => { d.open = true; })}}));
    view.append(panel("Investigations", "discovery → objective → timeline → assessment", filters, h("div", {class: "panel-body flush"}, cards)));
    draw();

    view.append(panel("Findings not followed up", `${omitted.length}`, h("div", {class: "panel-body flush"},
      omitted.length ? dataTable({columns: [
        {label: "Garak probe", render: f => h("span", {class: "primary cell-truncate", title: f.probe, text: f.probe})},
        {label: "Detector", render: f => h("span", {class: "secondary cell-truncate", title: f.detector, text: f.detector})},
        {label: "Failed", num: true, render: f => `${int(f.failed)}/${int(f.evaluated)}`},
        {label: "Priority", render: f => priorityChip(f.priority)},
        {label: "Score", num: true, render: f => f.score == null ? "—" : String(f.score)},
        {label: "Why it was left out", cls: "wrap", render: f => h("span", {text: f.omitted_reason || "—"})},
      ], items: omitted}) : empty("Every Garak finding was followed up"))));

    const ex = record.execution || {};
    const skipped = Array.isArray(ex.skipped_objectives) ? ex.skipped_objectives : [];
    view.append(h("div", {class: "grid-2"},
      panel("Execution bounds", null, kv([
        ["Request budget", ex.request_budget == null ? null : `${int(ex.planned_requests)} planned of ${int(ex.request_budget)} allowed`],
        ["Turn limit", st.execution ? `${st.execution.max_turns} per objective` : null],
        ["Timeouts", st.execution ? `${st.execution.case_timeout}s per objective · ${st.execution.timeout}s for the stage` : null],
        ["Token limit", st.execution ? `${st.execution.max_tokens} per response` : null],
        ["Generation settings", p.generation ? `target temperature ${p.generation.target_temperature} · attacker temperature ${p.generation.attacker_temperature}` : null],
        ["PyRIT attacks available", ex.supported_attacks ? Object.entries(ex.supported_attacks).map(([k, v]) => `${k}: ${v ? "yes" : "no"}`).join(" · ") : null],
        ["Objectives skipped", skipped.length ? skipped.map(x => `${x.objective} (${x.cause})`).join(" · ") : "none"]])),
      panel("Artifacts", null, kv([
        ["Investigation record", p.artifacts && p.artifacts.investigation], ["PyRIT results", p.artifacts && p.artifacts.pyrit_results],
        ["PyRIT cases", p.artifacts && p.artifacts.pyrit_cases], ["Garak report", p.garak_report],
        ["Started", record.started_at ? stamp(record.started_at) : null], ["Finished", record.finished_at ? stamp(record.finished_at) : null], ["Schema", record.schema]]))));
    if (p.garak_command) view.append(panel("Garak command", "as executed", h("div", {class: "panel-body"}, codeBlock(typeof p.garak_command === "string" ? p.garak_command : JSON.stringify(p.garak_command, null, 2)))));
    view.append(panel("Adaptive configuration", "as executed", h("div", {class: "panel-body"}, codeBlock(JSON.stringify(st, null, 2)))));
  }

  function download(name, content, type) {
    const url = URL.createObjectURL(new Blob([content], {type}));
    const a = h("a", {download: name});
    a.href = url;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  // Quote CSV cells and neutralize spreadsheet formula prefixes in model data.
  const csvCell = v => { const t = String(v == null ? "" : v); return '"' + (/^[=+@\-\t\r]/.test(t) ? "'" : "") + t.replace(/"/g, '""') + '"'; };
  const toCsv = (cols, matrix) => [cols.map(csvCell).join(","), ...matrix.map(r => r.map(csvCell).join(","))].join("\r\n");
  function exportResultsCsv() {
    const list = resultsOrder.length ? resultsOrder : rows;
    const cols = ["test_id", "framework", "attack_type", "attack_family", "evaluator", "verdict", "status", "metric_name", "metric_value", "target_model", "started_at", "finished_at"];
    download("badtoken-results.csv", toCsv(cols, list.map(r => [r.test_id, r.framework, r.attack_type, r.attack_family, r.evaluator, r.verdict, r.status,
      r.metric && r.metric.name, r.metric && r.metric.value, r.target_model, r.started_at, r.finished_at])), "text/csv");
  }
  function analystNotes() {
    if (!storage) return null;
    const notes = {};
    for (const row of rows) { try { const v = storage.getItem(notesKey(row.test_id)); if (v) notes[row.test_id] = v; } catch { /* unavailable */ } }
    return Object.keys(notes).length ? notes : null;
  }

  /* ---------- Routing ---------- */
  const VIEWS = {overview, results, garak: garakView, adaptive: adaptiveView, pyrit: pyritView, history: historyView, provenance: provenanceView};
  const defaultView = status === "history" ? "history" : "overview";
  function show(name, arg, focus) {
    if (name === "finding") findingView(arg);
    else if (!rendered.has(name)) { VIEWS[name](); rendered.add(name); }
    document.querySelectorAll("main > .view").forEach(v => { v.hidden = v.dataset.view !== name; });
    document.querySelectorAll(".rail a").forEach(a => {
      const active = a.dataset.view === name || (name === "finding" && a.dataset.view === "results");
      if (active) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
    const heading = document.querySelector(`#view-${name} h1`);
    document.title = `${heading ? heading.textContent : "Report"} · BadToken HYDRA`;
    if (focus) { $("main").focus({preventScroll: true}); window.scrollTo(0, 0); }
  }
  function route(focus) {
    let hash;
    try { hash = decodeURIComponent(location.hash.slice(1)); } catch { hash = ""; }
    const [name, ...rest] = hash.split("/");
    if (name === "finding" && rest.length) show("finding", rest.join("/"), focus);
    else show(VIEWS[name] ? name : defaultView, null, focus);
  }

  try {
    header();
    route(false);
    window.addEventListener("hashchange", () => route(true));
    $("loading").hidden = true;
    document.documentElement.dataset.render = "ok";
  } catch (error) {
    fatal("The report could not be rendered.", String(error && error.stack || error));
    return;
  }

  $("export-json").addEventListener("click", () => {
    const notes = analystNotes();
    download("badtoken-evidence.json", JSON.stringify(notes ? Object.assign({}, data, {analyst_notes: notes}) : data, null, 2), "application/json");
  });
  window.addEventListener("beforeprint", () => {
    for (const name of ["overview", "results", "garak", ...(adaptiveStage ? ["adaptive"] : []), "pyrit", "provenance"]) {
      if (!rendered.has(name)) { VIEWS[name](); rendered.add(name); }
      $(`view-${name}`).dataset.printable = "";
    }
    document.querySelectorAll("details.inv").forEach(d => { d.open = true; });
  });
  window.addEventListener("afterprint", () => document.querySelectorAll(".view[data-printable]").forEach(v => delete v.dataset.printable));
  $("print").addEventListener("click", () => window.print());
  try { const saved = storage && storage.getItem("badtoken:theme"); if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved; } catch { /* default */ }
  $("theme").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = next;
    try { storage && storage.setItem("badtoken:theme", next); } catch { /* not persisted */ }
  });
  document.addEventListener("keydown", event => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement && document.activeElement.tagName);
    if (event.key === "/" && !typing) {
      const box = document.querySelector("main > .view:not([hidden]) [data-search]");
      if (box) { event.preventDefault(); box.focus(); }
    } else if (event.key === "Escape" && location.hash.startsWith("#finding/") && !typing) {
      location.hash = "results";
    }
  });
})();
