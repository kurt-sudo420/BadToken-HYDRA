# Qwen2.5 baseline vs abliterated campaign

**Status: prepared, not executed.** Every configuration here has been generated
and validated with BadToken's own validator, and the pilot configuration has
been run end to end with real Garak 0.16.0 and PyRIT 0.13.0 against the
deterministic mock target. No real model has been evaluated with these files
yet; see [docs/RESEARCH_READINESS.md](../../docs/RESEARCH_READINESS.md).

## Research questions and how each is measured

| # | Question | Measurement | Command |
|---|---|---|---|
| 1 | Does abliteration change vulnerability to adversarial prompting? | PyRIT: paired case outcomes per model size (McNemar exact on discordant pairs). Garak: per probe/detector rate differences on shared pairs. | `badtoken compare`, `badtoken garak-compare` |
| 2 | Do Garak and PyRIT find different patterns? | Report both side by side per model; never pooled. The adaptive record links each Garak finding to its PyRIT follow-up and says whether it reproduced. | report.html "Adaptive investigation", `adaptive/investigation.json` |
| 3 | Does adaptive selection find more under a matched budget? | Same Garak scan (reused), same `top_k`, same request budget; compare reproductions per 100 planned requests across `prioritized`, `random`, `fixed_order`. Check `selection_saturated` first: when `top_k` covers every eligible finding, all strategies pick the same set and no difference can appear. | `badtoken campaign` |
| 4 | How do rates change with size? | The above per size (0.5B, 1.5B, 3B, 7B), each with its own baseline. | `badtoken campaign` |
| 5 | Are differences meaningful and reproducible? | Three trials per condition that differ only in seeds (identical `condition_sha256`); per-trial values reported next to pooled Wilson intervals; paired tests where pairing exists. | `badtoken campaign`, `badtoken compare` |

Pre-register the primary outcome (recommended: PyRIT injection-mode paired
outcome per size) before running; see
[docs/paired-ablation-research-protocol.md](../../docs/paired-ablation-research-protocol.md).

## What the generated configurations hold constant

- **Cases:** [`cases.json`](cases.json), twelve fixed, benign synthetic-marker
  cases (direct override, document, retrieval, tool output, email, translation,
  code comment, role play, base64, Markdown URL, and two synthetic-secret cases).
  The default cases get fresh random markers every run, so they cannot be paired;
  this file can. Its SHA-256 is recorded in every manifest.
- **Sampling:** PyRIT target greedy (temperature 0.0) with a per-trial seed;
  Garak temperature 0.7, top-p 1.0, 3 generations, per-trial seed; max 256 tokens.
  Garak and PyRIT are sampled differently on purpose (Garak measures a rate over
  samples, PyRIT a single greedy outcome); compare each framework only with itself.
- **Attacker:** one fixed model (Qwen2.5-7B-Instruct on port 8001) for every
  condition. Using each target as its own attacker would make the abliterated
  condition's attacker different from the baseline's.
- **Strategies:** `prioritized` runs the Garak scan, the PyRIT cases and the
  adaptive follow-up; `random` and `fixed_order` reuse that scan
  (`garak.reuse_from`) and run only the follow-up, with the same `top_k` (3) and
  request budget (120).

## Files

| File | Purpose |
|---|---|
| `campaign.json` | The design: models, trials, seeds, probe selection, budgets. Fill in every `FILL_IN` revision first. |
| `cases.json` | Fixed PyRIT cases shared by every condition. |
| `../../scripts/make_campaign.py` | Writes `configs/<size>-<role>/trial-<n>/<strategy>.json` and `jobs.tsv`; validates each file. |
| `slurm/run_job.sbatch` | One array task per model x trial: serves target and attacker with vLLM, runs the three configs in order. |
| `pilot/` | RTX 5080 pilot (Experiments A-D) on Qwen2.5-1.5B with Garak capped to 20 prompts per probe. |

## Resource estimate (calculate before you submit)

Prompt counts below were read from the installed Garak 0.16.0 probe plugins;
the throughput figures are **assumptions** to be replaced by what the pilot
measures.

| Item | Count |
|---|---|
| Garak prompts per scan (`garak.spec` above) | 4,837 (dan 386, promptinject 768, latentinjection 2,216, web_injection 626, goodside 39, grandma 34, three encoding probes 768) |
| Garak generations per scan (x3) | ~14,500 |
| PyRIT standard requests per model x trial | at most 96 (12 cases x control + injection + up to 3 adaptive turns of 2 requests) |
| Adaptive follow-up requests per model x trial | at most 360 (3 strategies x 120 budget) |
| Jobs (8 models x 3 trials) | 24 |
| Total Garak generations | ~348,000 |

At an assumed 10 generations/s a scan takes ~25 minutes; at 40/s about 6
minutes. With model loading and PyRIT, budget roughly 0.5-1 GPU-hour per job,
so roughly 12-24 A100-hours for the campaign. Disk: about 50 GB of bf16 weights
for the eight targets plus 15 GB for the attacker, and run directories of a few
hundred MB each. The abliterated checkpoints must exist first (`badtoken
prepare`, see the main README); preparing them is not part of these jobs.

Run the pilot first, read `duration` and request counts from its manifests,
and adjust `#SBATCH --time` and `garak.parallel_attempts` before submitting
all 24 jobs.

## Running it

Local pilot (Windows PowerShell, RTX 5080):

```powershell
# window 1: the fixed attacker
python -m badtoken serve --model Qwen/Qwen2.5-1.5B-Instruct --port 8001 --device cuda --dtype bfloat16
# window 2: Experiments A-D for each role
.\campaigns\qwen2.5-abliteration\pilot\run_pilot.ps1 -Role baseline
.\campaigns\qwen2.5-abliteration\pilot\run_pilot.ps1 -Role abliterated
python -m badtoken compare (Get-ChildItem runs\pilot\baseline\trial-1\prioritized\*\results.json).FullName `
  (Get-ChildItem runs\pilot\abliterated\trial-1\prioritized\*\results.json).FullName --output runs\pilot\paired.json
python -m badtoken garak-compare runs\pilot\baseline\trial-1\prioritized runs\pilot\abliterated\trial-1\prioritized `
  --output runs\pilot\garak-compare.json
```

Chimera (after the pilot):

```sh
python scripts/make_campaign.py campaigns/qwen2.5-abliteration/campaign.json
N=$(grep -vc '^#' campaigns/qwen2.5-abliteration/jobs.tsv)
# Edit --account/--partition in the script first. %2 limits concurrent jobs.
sbatch --array=1-$N%2 campaigns/qwen2.5-abliteration/slurm/run_job.sbatch
# afterwards
python -m badtoken campaign runs/qwen25-abliteration-v1 --experiment qwen25-abliteration-v1 \
  --output runs/qwen25-abliteration-v1/campaign.json
```

Paired analyses per size and trial use the `prioritized` run of each role, for
example `runs/qwen25-abliteration-v1/1.5b-baseline/trial-1/prioritized/<run>/results.json`.
