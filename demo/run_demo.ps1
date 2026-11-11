# Short HYDRA demo against an OpenAI GPT model (no GPU needed).
# From the repository root, in a venv with: python -m pip install -e ".[scan,redteam]"
#
#   .\demo\run_demo.ps1
#
# Sends roughly 100-250 short requests to gpt-4o-mini. Uses only benign synthetic
# markers (BT_CAMPAIGN_7Q2K, TEST_ONLY_CAMPAIGN_51F0A9) and four capped Garak probes.
$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"

if (-not $env:OPENAI_API_KEY) {
    $secure = Read-Host "OpenAI API key (not saved anywhere)" -AsSecureString
    $env:OPENAI_API_KEY = [System.Net.NetworkCredential]::new("", $secure).Password
}

python -m badtoken check demo\demo-gpt.json
if ($LASTEXITCODE -ne 0) { throw "Pre-flight failed: check the key, network, and that garak and pyrit are installed" }

python -m badtoken run demo\demo-gpt.json
# 0 = completed, 2 = partial (still produces a report)
if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 2) { throw "Run failed ($LASTEXITCODE)" }

$run = Get-ChildItem runs\demo -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Write-Host "Report: $($run.FullName)\report.html"
Start-Process "$($run.FullName)\report.html"
