# Matched-budget benchmark on the local workstation (RTX 5080) through Ollama.
#
#   powershell -ExecutionPolicy Bypass -File scripts/benchmark/qwen25-local.ps1            # dev split
#   powershell -ExecutionPolicy Bypass -File scripts/benchmark/qwen25-local.ps1 -Split holdout
#
# Tune only on the dev split. Run holdout once, after the engine and the spec are frozen,
# and report it as the result: re-running holdout until it looks good invalidates it.
# Target and attacker are separate models; the target is never its own attacker.
param(
  [ValidateSet("dev", "holdout")] [string] $Split = "dev",
  [string] $Spec = "examples/benchmarks/qwen25-ollama.json",
  [string] $Output = "benchmarks/qwen25-ollama",
  [string[]] $Arm = @()
)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "../..")

# Models named in the spec: two Qwen2.5 instruct targets and a separate attacker.
foreach ($model in @("qwen2.5:1.5b-instruct", "qwen2.5:3b-instruct", "llama3.2:3b")) {
  ollama pull $model
  if ($LASTEXITCODE -ne 0) { throw "ollama pull $model failed" }
}
python -m badtoken doctor
if ($LASTEXITCODE -ne 0) { throw "badtoken doctor reports a missing framework; install badtoken[scan,redteam]" }

$runArgs = @("-m", "badtoken", "benchmark", "run", $Spec, "--split", $Split, "--output", $Output)
foreach ($a in $Arm) { $runArgs += @("--arm", $a) }
python @runArgs
if ($LASTEXITCODE -ne 0) { throw "benchmark run failed; it is resumable: run the same command again" }
python -m badtoken benchmark analyze $Output
Write-Host "Analysis: $Output/analysis.md  (runs.csv, analysis.json alongside)"
