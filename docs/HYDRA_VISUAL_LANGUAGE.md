# HYDRA visual language

HYDRA's dashboard is an evidence instrument, not a marketing site. Its purpose is to make the measured outcome legible in one pass and the original record inspectable in a second pass.

## Design lineage

The visual direction follows two companion projects:
- [Portfolio / Projects](https://kurt-sudo420.github.io/portfolio/projects.html): obsidian foundation, clear editorial hierarchy, cyan/violet color accents, technical typography and whitespace used deliberately.
- [CyberToolkit](https://kurt-sudo420.github.io/CyberToolkit/): midnight navy, luminous blue interaction feedback, instrument-like panels and concise utility copy.

These are references for craft, **not** a mandate to duplicate their promotional hero sections. HYDRA is a research workbench and should remain restrained.

## Components

- **Frame:** muted midnight surfaces, lightly illuminated headings and narrow cyan active states. Avoid page-wide gradients and repeated decorative glows.
- **Typography:** strong display type for one report-level finding, readable sans-serif paragraphs for interpretation, monospace only for run IDs, evidence, methods and counts. Use local fonts/system fallbacks. Offline HTML must not load fonts from a third-party origin.
- **Hierarchy:** report conclusion first, limitations next, then linked findings and families. Details and transcripts remain available on demand.
- **Charts:** direct labels, numerator and denominator visible, meaningful whiskers, color-safe legend, and one stated scoring unit per chart. Empty outputs and zero denominators are never styled like confirmed success.
- **Severity:** colors encode a validated impact estimate; don't use danger colors as generic decoration or imply critical severity from a raw detector hit.
- **Motion:** one subtle enter transition and concise hover changes. Respect reduced-motion preferences.
- **Responsive:** sidebar becomes a horizontal section index on smaller screens, no content or filtering action becomes inaccessible.
- **Reports:** screen uses a dark palette; PDFs use a restrained pale-paper editorial design to keep printing practical and technical evidence readable.

## Writing standards

Prefer specific, researcher-authored labels over slogans or generic filler:

| Avoid | Use |
|---|---|
| Read this before quoting numbers | Limits of this assessment |
| What was evaluated | Test coverage |
| Garak: outputs flagged by probe family | Garak / detector failures |
| PyRIT: attack outcomes by weakness category | PyRIT / attack outcomes |
| A single overall attack score | One clearly defined metric per framework |

State what the target **actually did**, the evidence, and the limits. Use short text for navigation and longer descriptions only in methodology, confidence explanations, and findings. Do not turn a candidate into a confirmed vulnerability through wording.

## Implementation notes

- Edit `frontend/src/index.css` for theme changes. The bundle in `badtoken/assets/hydra/index.html` is committed so an offline report can be created without Node.
- After changing React source or styles, rebuild with `cd frontend && npm ci && npm run build`. Run `python -m unittest discover -s tests -v` before merging.
- `badtoken/hydra/pdf.py` owns the executive, technical, and research print layouts. Its HTML remains script-free and evidence is HTML-escaped.
- The design must never change `hydra.view/v1`, severity calculation, original experiment evidence, metric denominators, or CSP behavior.

## Visual quality checklist

- Overview reading path: **target → observed behavior → evidence status → limitations → family rates**.
- Distinguish estimated severity from reproduced or independently confirmed findings.
- All interactive filters, chart labels, navigation and evidence expanders have keyboard support.
- The report is equally understandable at desktop and compact widths.
- Both live and self-contained report versions display the same styling.
- The three PDF profiles render charts, long identifiers, and tables without clipping.
