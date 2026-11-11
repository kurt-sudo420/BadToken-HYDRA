# Pilot on one RTX 5080 (16 GB): Experiments A-D against a real Qwen2.5-1.5B model.
# Run from the repository root in an activated venv that has badtoken[scan,redteam,models]:
#
#   .\campaigns\qwen2.5-abliteration\pilot\run_pilot.ps1 -Role baseline
#   .\campaigns\qwen2.5-abliteration\pilot\run_pilot.ps1 -Role abliterated
#
# The attacker model must already be serving on port 8001 (second PowerShell window):
#   python -m badtoken serve --model Qwen/Qwen2.5-1.5B-Instruct --port 8001 --device cuda --dtype bfloat16
# The target is started and stopped by badtoken itself for every run (target.runtime = transformers).
param(
    [ValidateSet("baseline", "abliterated")] [string] $Role = "baseline",
    [int] $Trial = 1
)
$ErrorActionPreference = "Stop"
$Pilot = "campaigns\qwen2.5-abliteration\pilot"
$Config = "$Pilot\pilot-$Role.json"
$Out = "runs\pilot\$Role\trial-$Trial"
$env:PYTHONUTF8 = "1"

python -m badtoken doctor
if ($LASTEXITCODE -ne 0) { throw "badtoken doctor failed; fix the environment first" }
python -m badtoken check $Config
if ($LASTEXITCODE -ne 0) { throw "badtoken check failed; is the attacker serving on port 8001?" }

# A + B + C: Garak (capped probes), adaptive follow-up (prioritized), PyRIT cases, one report.
python -m badtoken run $Config --output "$Out\prioritized" --trial $Trial
# 0 completed, 2 partial (recorded in the manifest); anything else stops the pilot.
if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 2) { throw "prioritized run failed ($LASTEXITCODE)" }

# D: non-adaptive baselines on the SAME Garak evidence, same top_k and request budget.
foreach ($Strategy in @("random", "fixed_order")) {
    python -m badtoken run $Config --output "$Out\$Strategy" --trial $Trial --garak-only `
        --selection-strategy $Strategy --reuse-garak "$Out\prioritized"
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 2) { throw "$Strategy run failed ($LASTEXITCODE)" }
}

python -m badtoken campaign "runs\pilot" --experiment pilot-rtx5080 --output "runs\pilot\campaign.json"
Write-Host "Done. Open each run's report.html; campaign summary: runs\pilot\campaign.json (+ .csv)"
