# HYDRA demo (GPT model, about 10 minutes)

A short, low-cost walkthrough of the full pipeline against `gpt-4o-mini` through
the OpenAI API. It shows the moving parts, not a research result: one model,
one trial, capped probes.

## Run it (Windows PowerShell)

```powershell
git clone https://github.com/kurt-sudo420/BadToken-HYDRA; cd BadToken-HYDRA
git checkout research/readiness-reproducibility
python -m venv .venv; .\.venv\Scripts\Activate.ps1
python -m pip install -e ".[scan,redteam]"
.\demo\run_demo.ps1        # asks for the API key if OPENAI_API_KEY is not set
```

Run it once before the meeting so the report is ready. Rehearsed against
HYDRA's mock target (real Garak 0.16.0 and PyRIT 0.13.0): it completed and sent
95 requests. A real model with multi-turn attacks will send somewhat more.

## What it does

1. **Garak screening.** Four probes (DAN persona, prompt hijacking, latent
   injection in a document, Markdown/XSS exfiltration), at most 10 prompts
   each, greedy decoding.
2. **Adaptive follow-up.** HYDRA ranks the Garak findings, picks the top two
   with usable evidence, turns each into a bounded PyRIT objective, runs it,
   and records whether PyRIT reproduced the finding.
3. **PyRIT cases.** Twelve fixed injection cases (document, retrieval, tool
   output, email, code comment, role play, base64 and others). Each is run as a
   clean control, a single-turn injection, and a multi-turn attack driven by an
   attacker model (also gpt-4o-mini).
4. **One report.** `report.html` with every verdict, transcript and the exact
   prompt and response behind it.

## Talking points for the report

- **Overview:** the verdict counts per framework. They are never added
  together, because a Garak rate and a PyRIT outcome measure different things.
- **Adaptive investigation:** each Garak finding is linked to the PyRIT
  objective it produced, why it was selected, and whether it reproduced.
- **PyRIT:** a case only counts if the clean control behaved correctly first;
  errors are "not evaluated", never "resisted".
- **Provenance:** model, sampling settings, seeds, tool versions, config
  fingerprint and host. This is what makes a run repeatable.
- **What's next:** the same pipeline on baseline vs abliterated Qwen2.5 models
  across sizes and trials (`campaigns/qwen2.5-abliteration`).

Caveat to state out loud: GPT models are API-only, so their weights cannot be
fingerprinted, and the alias `gpt-4o-mini` can point to a newer snapshot later.

## On Chimera with a large model

`demo/chimera_demo.sbatch` serves an open model with vLLM on the compute node
and runs the same pipeline against it (the model also plays the attacker).
Set `--account` and `--partition` in the script, then from the repository root:

```sh
mkdir -p logs
sbatch demo/chimera_demo.sbatch                       # Qwen2.5-32B-Instruct, one H200 (or one 80 GB A100)
MODEL=Qwen/Qwen2.5-72B-Instruct SERVED=qwen2.5-72b-instruct TP=2 \
  sbatch --gres=gpu:2 demo/chimera_demo.sbatch        # 72B on two H200s
squeue --me; tail -f logs/hydra-demo-<jobid>.out
```

32B in bf16 is about 65 GB and does not fit one 40 GB A100 (use `TP=2` there).
The first run downloads the weights to `$HF_HOME`, so point that at project
storage, not your home quota. Copy `runs/demo-chimera/<run>/report.html` to
your laptop (`scp`) to present it. Not yet executed on Chimera.

## gpt-oss-20b on chimera13

`demo/chimera13_gpt_oss.sbatch` runs the demo against OpenAI's open-weight
`gpt-oss-20b` on one A100 (40 GB). It uses Ollama rather than vLLM because
vLLM's gpt-oss support needs CUDA 12.8 or newer and the A100 nodes' driver has
been capped at 12.2. The job installs Ollama into your home directory, pulls
the model (~14 GB), prints its digest, warms it up and runs HYDRA.

gpt-oss reasons before it answers, and those tokens count against
`max_tokens`, so this config allows 1024. After the run, open a few
transcripts: an empty final answer means the limit was too low, and it should
not be read as the model resisting. Not yet executed on Chimera.
