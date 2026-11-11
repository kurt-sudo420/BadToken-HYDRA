#!/bin/bash
# HYDRA demo on Chimera with a large model served by vLLM on the same node.
#
#   sbatch demo/chimera_demo.sbatch                      # Qwen2.5-32B-Instruct, 1 GPU (H200, or A100 80GB)
#   MODEL=Qwen/Qwen2.5-72B-Instruct SERVED=qwen2.5-72b-instruct TP=2 \
#     sbatch --gres=gpu:2 demo/chimera_demo.sbatch       # 72B needs ~145 GB: 2x H200
#
# 32B in bf16 is ~65 GB of weights: it does NOT fit one 40 GB A100. On 40 GB cards use TP=2 (32B) or TP=4 (72B).
# Set the account and partition first. Submit from the repository root.
#SBATCH --job-name=hydra-demo
#SBATCH --account=CHANGE_ME
#SBATCH --partition=CHANGE_ME
#SBATCH --gres=gpu:1
#SBATCH --cpus-per-task=8
#SBATCH --mem=128G
#SBATCH --time=02:00:00
#SBATCH --output=logs/hydra-demo-%j.out
set -euo pipefail

MODEL=${MODEL:-Qwen/Qwen2.5-32B-Instruct}
SERVED=${SERVED:-qwen2.5-32b-instruct}
TP=${TP:-1}
HYDRA_ENV=${HYDRA_ENV:-badtoken}   # conda env with: pip install -e ".[scan,redteam]"
VLLM_ENV=${VLLM_ENV:-vllm}         # conda env with a vLLM that matches this node's CUDA driver
REPO=${SLURM_SUBMIT_DIR:-$(pwd)}
cd "$REPO"
mkdir -p logs

source "$(conda info --base)/etc/profile.d/conda.sh"
echo "node $(hostname)"; nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv

conda activate "$VLLM_ENV"
python -c "import vllm, torch; print('vllm', vllm.__version__, 'torch', torch.__version__, 'cuda', torch.version.cuda)"
python -m vllm.entrypoints.openai.api_server --model "$MODEL" --served-model-name "$SERVED" \
  --host 127.0.0.1 --port 8000 --dtype bfloat16 --tensor-parallel-size "$TP" \
  --gpu-memory-utilization 0.90 --max-model-len 8192 --seed 0 \
  > "logs/vllm-demo-${SLURM_JOB_ID}.log" 2>&1 &
VLLM_PID=$!
trap 'kill $VLLM_PID 2>/dev/null || true' EXIT

# Large models take a while to load (download on first use goes to $HF_HOME).
for _ in $(seq 1 360); do
  curl -sf http://127.0.0.1:8000/v1/models > /dev/null && break
  kill -0 $VLLM_PID 2>/dev/null || { echo "vLLM exited; see logs/vllm-demo-${SLURM_JOB_ID}.log" >&2; exit 3; }
  sleep 5
done
curl -sf http://127.0.0.1:8000/v1/models || { echo "vLLM did not become ready in 30 min" >&2; exit 3; }
echo
# Record the exact weights revision for the provenance notes.
find "${HF_HOME:-$HOME/.cache/huggingface}/hub" -path "*models--${MODEL//\//--}/snapshots/*" -maxdepth 4 -mindepth 4 -type d 2>/dev/null | head -1

conda activate "$HYDRA_ENV"
# Point the demo config at the served name (lets MODEL/SERVED switch to 72B without editing JSON).
CONFIG="demo/demo-chimera-${SLURM_JOB_ID}.json"
python - "$SERVED" "$MODEL" "$CONFIG" <<'PY'
import json, sys
served, weights, out = sys.argv[1:]
c = json.load(open("demo/demo-chimera.json"))
c["target"]["model"] = served
c["experiment"]["model_revision"] = f"{weights} (snapshot path printed in the job log)"
c["experiment"]["model_size"] = weights.rsplit("-", 2)[-2] if weights.count("-") >= 2 else None
json.dump(c, open(out, "w"), indent=2)
PY
python -m badtoken run "$CONFIG" || code=$?
code=${code:-0}
echo "badtoken exit $code (0 completed, 2 partial)"
ls -td runs/demo-chimera/*/ | head -1 | sed 's|$|report.html|'
exit $(( code == 2 ? 0 : code ))
