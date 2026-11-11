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
