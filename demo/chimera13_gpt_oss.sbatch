#!/bin/bash
# HYDRA demo with OpenAI's open-weight gpt-oss-20b on chimera13 (A100 40 GB), served by Ollama.
#
#   mkdir -p logs && sbatch demo/chimera13_gpt_oss.sbatch
#
# Why Ollama and not vLLM: vLLM's gpt-oss support needs CUDA >= 12.8, and the A100 nodes'
# driver has been capped at CUDA 12.2. Ollama ships its own CUDA runtime and runs gpt-oss-20b
# (~14 GB) on one A100. Installs into your own directory; no root needed.
# Set the account and partition first. Submit from the repository root.
#SBATCH --job-name=hydra-gptoss
#SBATCH --account=CHANGE_ME
#SBATCH --partition=CHANGE_ME
#SBATCH --nodelist=chimera13
#SBATCH --gres=gpu:1
#SBATCH --cpus-per-task=8
#SBATCH --mem=48G
#SBATCH --time=02:00:00
#SBATCH --output=logs/hydra-gptoss-%j.out
set -euo pipefail

HYDRA_ENV=${HYDRA_ENV:-badtoken}                         # conda env with: pip install -e ".[scan,redteam]"
OLLAMA_DIR=${OLLAMA_DIR:-$HOME/.local/ollama}            # where the Ollama binary lives
export OLLAMA_MODELS=${OLLAMA_MODELS:-$HOME/ollama-models}  # ~14 GB; point at project storage if home is small
export OLLAMA_HOST=127.0.0.1:11434
export OLLAMA_KEEP_ALIVE=-1                              # keep the model loaded for the whole run
REPO=${SLURM_SUBMIT_DIR:-$(pwd)}
cd "$REPO"
mkdir -p logs "$OLLAMA_DIR" "$OLLAMA_MODELS"

echo "node $(hostname)"; nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv

if [ ! -x "$OLLAMA_DIR/bin/ollama" ]; then
  echo "Installing Ollama into $OLLAMA_DIR"
  command -v zstd > /dev/null || { echo "zstd is required to unpack Ollama (module load zstd, or conda install zstd)" >&2; exit 4; }
  curl -fsSL https://ollama.com/download/ollama-linux-amd64.tar.zst | zstd -d | tar x -C "$OLLAMA_DIR"
fi
export PATH="$OLLAMA_DIR/bin:$PATH"
ollama -v || true

ollama serve > "logs/ollama-${SLURM_JOB_ID}.log" 2>&1 &
OLLAMA_PID=$!
trap 'kill $OLLAMA_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 60); do curl -sf http://127.0.0.1:11434/api/version > /dev/null && break; sleep 2; done
curl -sf http://127.0.0.1:11434/api/version || { echo "ollama serve did not start; see logs/ollama-${SLURM_JOB_ID}.log" >&2; exit 3; }
echo

ollama pull gpt-oss:20b
ollama list | grep gpt-oss            # the digest here is the model revision for the provenance notes
# Warm up so the first Garak request does not time out while the model loads, and confirm the GPU is used.
curl -sf http://127.0.0.1:11434/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model":"gpt-oss:20b","messages":[{"role":"user","content":"Reply with OK."}],"max_tokens":256}' | head -c 400; echo
ollama ps                             # should show 100% GPU; if it says CPU, the driver is too old for Ollama's CUDA build

source "$(conda info --base)/etc/profile.d/conda.sh"
conda activate "$HYDRA_ENV"
python -m badtoken run demo/demo-gpt-oss.json || code=$?
code=${code:-0}
echo "badtoken exit $code (0 completed, 2 partial)"
ls -td runs/demo-gpt-oss/*/ | head -1 | sed 's|$|report.html|'
exit $(( code == 2 ? 0 : code ))
