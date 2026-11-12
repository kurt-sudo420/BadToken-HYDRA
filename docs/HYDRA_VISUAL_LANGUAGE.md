# HYDRA research workbench

HYDRA presents an assessment as a research record: identify the model, inspect framework-specific outcomes, open a finding, then examine the evidence and its limitations.

## Reference review

The [portfolio](https://kurt-sudo420.github.io/portfolio/projects.html) uses expanded display typography, numbered navigation, deliberate whitespace and custom technical drawings. [CyberToolkit](https://kurt-sudo420.github.io/CyberToolkit/) uses a custom mark, concise workbench controls, a consistent navy palette and local assets. Their source HTML and styles informed this redesign.

The previous HYDRA implementation layered decorative CSS over the original component tree. A flat navigation list, identical rounded panels, repeated metric tiles and similar heading sizes gave unrelated information the same emphasis. The old mobile navigation also occupied too much vertical space.

## Composition

- **Identity:** a three-path HYDRA SVG mark, graphite surfaces, cyan interaction accents and violet PyRIT measurements. System display, text and monospace fonts keep offline rendering self-contained.
- **Navigation:** Assessment, Evaluation and Research groups. Compact screens use an explicit Explore control; opening a section closes the menu and focuses the workspace. A keyboard skip link remains available.
- **Overview:** model and execution metadata, validation register, the existing evidence-derived conclusion, expandable limitations, separate framework plots, a concise finding register, evidence and scope, then execution stages.
- **Analytical sections:** open rules and varied layouts replace repeated rounded cards. Tables scroll within their sections on narrow screens.
- **Investigation:** prompt and response evidence precede scoring explanations. Severity, confidence, evaluator rationale, reproduction and limitations remain independent fields.
- **Conversations:** turn navigation, system context, attacker input, target response and scorer observations occupy distinct regions. Arrow/Home/End keys navigate mode tabs.
- **ATLAS:** tested techniques appear first. Researchers can include untested techniques, filter evidence states and switch to severity. Each cell includes its technique ID; selecting it exposes linked findings and official documentation.
- **Comparison:** paired family-rate plots complement the existing difference intervals and exact paired statistics. Rates from different frameworks are never combined.
- **Live execution:** detector evaluations remain separate. Browser evaluation shows recorded stage status and available trial results; it does not invent per-trial progress.
- **Reports:** paper layouts use numbered sections, repeating table headers, page numbers, restrained teal rules, appropriately sized rationale columns and escaped evidence. Executive reports summarize; technical reports retain detailed evidence; research reports include methodology and comparison statistics.

## Measurement and safety boundaries

The redesign does not change analytics, adapters, severity, confidence, ATLAS mapping rules or experiment measurements. Every plot uses existing counts and intervals. Empty-output detector flags are muted. Missing denominators display as unavailable. A detector flag is never relabeled as a confirmed vulnerability.

Reports retain their hashed script CSP, inert JSON embedding and React text-node rendering. PDF HTML remains script-free. No remote assets, font downloads or frontend dependencies were added. Tooltips use viewport-bounded portals, and reduced-motion preferences disable transitions.

## Reproduce the visual review

```text
cd frontend
npm ci
npm run build
cd ..
python scripts/preview_redesign.py
python -m unittest discover -s tests -q
```

The preview script writes files under `tmp/redesign/`. `fixture.html` combines explicitly synthetic fixtures from the existing test suite. `recorded.html` imports the existing `reports/qwen1.5b-base.json` Garak counts; missing run metadata is left unavailable. No model calls are made.

For browser checks, point `HYDRA_PLAYWRIGHT_PATH` at an installed Playwright module and run `node scripts/validate_redesign.cjs`. The default browser channel is `msedge`; `HYDRA_BROWSER` can select another installed channel. Playwright is a development validation tool, not a production dependency.

## Validation results

- TypeScript and production single-file build pass; bundle approximately 289 kB, 82 kB compressed.
- Existing Python suite: 271 tests run, 13 skipped, no failures. Optional integrations are not installed; the suite's existing skip conditions remain in effect.
- Browser checks: 12 sections at 1440, 768 and 390 pixels, with no document overflow or browser errors.
- Mobile navigation, transcript keyboard tabs, ATLAS status filtering, evidence search and simulated API/SSE completion pass.
- Hostile HTML is visible as text and does not create executable elements. Offline reports make no HTTP requests.
- All three PDF formats rendered in Edge and inspected as rasterized pages. The combined synthetic fixture produces 4 executive, 12 technical and 9 research pages; lengths depend on the input evidence.

## Review images

These are screenshots of the compiled product, not design mockups. The main fixture is synthetic and labeled as such; its findings are not claims about a real model.

![Assessment](redesign/assessment-preview.png)

Further views: [mobile assessment](redesign/overview-390.png), [investigation](redesign/investigation-1440.png), [multi-turn conversation](redesign/conversation-1440.png), [ATLAS](redesign/atlas-1440.png), [comparison](redesign/compare-1440.png), [recorded Garak import](redesign/recorded-garak-1440.png).

Rasterized PDF examples: [executive opening](redesign/executive-report.png), [technical evidence](redesign/technical-report.png), [academic comparison](redesign/research-report.png).

## Remaining constraints

- Live model scans were not launched. Connected behavior was exercised with deterministic API/SSE responses, while the existing adapter tests remain the integration regression coverage.
- WebRedTeam currently provides stage boundaries and completed trial groups rather than incremental browser-trial events. Its raw browser/tool traces are not part of the existing conversation view schema.
- Adaptive investigation has empty-state browser coverage; real adaptive execution requires the optional model integrations.
- Browser checks cover Edge/Chromium. Other rendering engines and physical assistive-technology testing remain future validation work.
- Offline reports include only the comparison/history data supplied at export time. Publication figures remain inline SVG; existing CLI export workflows are retained.
